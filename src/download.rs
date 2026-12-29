//! Shared on-demand Scryfall downloads. The lock, rate limit, and refusal
//! state live alongside the cache, so separate tool invocations share them.

use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, RETRY_AFTER};
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

const USER_AGENT: &str = "card-data-downloader/1.0";
const REQUEST_INTERVAL_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheMode {
    /// Reuse a verified URL entry. A miss can make one HTTPS request.
    Reuse,
    /// Request a fresh copy even if an earlier response is in the store.
    Refresh,
    /// Use only existing, hash-verified data.
    Offline,
}

/// The calling command recorded in the request log.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadTool {
    BuildCardCatalog,
    BuildCardLegalities,
    ExtractCardSkin,
    FetchScryfallSetList,
    GenerateBodyCatalog,
    GenerateTitleCatalog,
    GenerateUuidTrie,
    MakeArtpack,
    ScanScryfallIp,
    StageSkinPreviews,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
enum DownloadResult {
    CacheHit,
    OfflineMiss,
    Paused,
    RequestStarted,
    ConnectionRefused,
    ConnectionError,
    Timeout,
    TransportError,
    HttpStatus { status: u16 },
}

#[derive(Serialize)]
struct DownloadEvent<'a> {
    time_unix_ms: u64,
    tool: DownloadTool,
    host: &'a str,
    #[serde(flatten)]
    result: DownloadResult,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct QueueState {
    next_request_ms: u64,
    paused: Option<Pause>,
}

#[derive(Debug, Deserialize, Serialize)]
enum Pause {
    Until(u64),
    UntilOperatorResumes,
}

/// Retrieve a verified local file without blocking the caller's async runtime.
pub async fn get(tool: DownloadTool, url: Url, accept: &'static str, mode: CacheMode) -> io::Result<PathBuf> {
    tokio::task::spawn_blocking(move || get_blocking(tool, &url, accept, mode))
        .await
        .map_err(io::Error::other)?
}

/// The same machine-wide download path for standalone synchronous tools.
pub fn get_blocking(tool: DownloadTool, url: &Url, accept: &str, mode: CacheMode) -> io::Result<PathBuf> {
    download(&store_root()?, tool, url, accept, mode)
}

/// Refresh the public set list for the release-date importer.
pub async fn get_set_list() -> io::Result<PathBuf> {
    let url = Url::parse("https://api.scryfall.com/sets").expect("valid Scryfall sets endpoint");
    get(
        DownloadTool::FetchScryfallSetList,
        url,
        "application/json",
        CacheMode::Refresh,
    )
    .await
}

/// Clear an indefinite refusal after an operator confirms access is restored.
/// A server-specified wait expires at the time it supplied.
pub fn resume() -> io::Result<()> {
    let root = store_root()?;
    let _lock = lock_store(&root)?;
    let state_path = root.join("queue.json");
    let mut state: QueueState = read_json(&state_path)?.unwrap_or_default();
    if matches!(state.paused, Some(Pause::UntilOperatorResumes)) {
        state.paused = None;
        write_json(&state_path, &state)?;
    }
    Ok(())
}

fn store_root() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("ProgramData")
            .ok_or_else(|| io::Error::other("ProgramData is required for the machine-wide download store"))?;
        Ok(PathBuf::from(root).join("card-data-downloader"))
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("/var/tmp/card-data-downloader"))
    }
}

fn lock_store(root: &Path) -> io::Result<File> {
    fs::create_dir_all(root)?;
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("queue.lock"))?;
    file.lock()?;
    Ok(file)
}

fn url_allowed(url: &Url) -> bool {
    #[cfg(test)]
    if url.scheme() == "http" && url.host_str() == Some("127.0.0.1") {
        return true;
    }
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.host_str().is_some_and(|host| {
            ["scryfall.com", "scryfall.io"]
                .iter()
                .any(|domain| host == *domain || host.strip_suffix(*domain).is_some_and(|prefix| prefix.ends_with('.')))
        })
}

fn download(root: &Path, tool: DownloadTool, url: &Url, accept: &str, mode: CacheMode) -> io::Result<PathBuf> {
    if !url_allowed(url) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a Scryfall HTTPS URL",
        ));
    }
    let _lock = lock_store(root)?;
    let mut log = File::options()
        .create(true)
        .append(true)
        .open(root.join("requests.jsonl"))?;
    let host = url.host_str().expect("validated download URL has a host");
    let mut record = |result| record_event(&mut log, tool, host, result);
    let url_dir = root.join("urls");
    let content_dir = root.join("objects");
    let url_key = hex_digest(&Sha256::digest(url.as_str().as_bytes()));
    let url_entry = url_dir.join(format!("{url_key}.json"));
    if mode != CacheMode::Refresh {
        if let Some(path) = cached_object(&url_entry, &content_dir)? {
            record(DownloadResult::CacheHit)?;
            return Ok(path);
        }
        if mode == CacheMode::Offline {
            record(DownloadResult::OfflineMiss)?;
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "URL is absent from the verified download store",
            ));
        }
    }

    fs::create_dir_all(&url_dir)?;
    fs::create_dir_all(&content_dir)?;
    let state_path = root.join("queue.json");
    let client = Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(600))
        .connect_timeout(Duration::from_secs(15))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(http_error)?;
    let mut state: QueueState = read_json(&state_path)?.unwrap_or_default();
    if let Err(error) = wait_for_slot(&state) {
        record(DownloadResult::Paused)?;
        return Err(error);
    }
    // Reserve the slot on disk before sending, including if this process dies.
    state.next_request_ms = unix_ms(SystemTime::now())?.saturating_add(REQUEST_INTERVAL_MS);
    state.paused = None;
    write_json(&state_path, &state)?;
    record(DownloadResult::RequestStarted)?;
    let response = client.get(url.clone()).header(ACCEPT, accept).send();
    let mut response = match response {
        Ok(response) => response,
        Err(error) => {
            if error.is_connect() || error.is_timeout() {
                state.paused = Some(Pause::UntilOperatorResumes);
                write_json(&state_path, &state)?;
            }
            record(transport_result(&error))?;
            return Err(http_error(error));
        }
    };
    // Rate-limit from the response as well as the reservation. Client setup
    // or connection establishment can delay the previous request on the wire.
    state.next_request_ms = unix_ms(SystemTime::now())?.saturating_add(REQUEST_INTERVAL_MS);
    let status = response.status();
    let pause = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(|value| parse_retry_after(value, SystemTime::now()));
    if pause.is_some() || refusal(status) {
        state.paused = Some(pause.unwrap_or(Pause::UntilOperatorResumes));
    }
    write_json(&state_path, &state)?;
    record(DownloadResult::HttpStatus {
        status: status.as_u16(),
    })?;
    if !status.is_success() {
        return Err(io::Error::other(format!("Scryfall returned HTTP {status}")));
    }

    let mut temp = NamedTempFile::new_in(&content_dir)?;
    let digest = copy_and_hash(&mut response, temp.as_file_mut())?;
    let path = content_dir.join(&digest);
    if !verified_object(&path, &digest)? {
        temp.as_file().sync_all()?;
        temp.persist(&path).map_err(|error| error.error)?;
    }
    write_json(&url_entry, &digest)?;
    Ok(path)
}

fn record_event(log: &mut File, tool: DownloadTool, host: &str, result: DownloadResult) -> io::Result<()> {
    let event = DownloadEvent {
        time_unix_ms: unix_ms(SystemTime::now())?,
        tool,
        host,
        result,
    };
    serde_json::to_writer(&mut *log, &event).map_err(io::Error::other)?;
    log.write_all(b"\n")?;
    log.sync_data()
}

fn transport_result(error: &reqwest::Error) -> DownloadResult {
    if error.is_timeout() {
        return DownloadResult::Timeout;
    }
    if !error.is_connect() {
        return DownloadResult::TransportError;
    }
    let mut cause = std::error::Error::source(error);
    while let Some(current) = cause {
        if current
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
        {
            return DownloadResult::ConnectionRefused;
        }
        cause = current.source();
    }
    DownloadResult::ConnectionError
}

fn refusal(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::SERVICE_UNAVAILABLE
    )
}

fn wait_for_slot(state: &QueueState) -> io::Result<()> {
    let now = unix_ms(SystemTime::now())?;
    match state.paused {
        Some(Pause::UntilOperatorResumes) => {
            return Err(io::Error::other(
                "download queue is paused pending operator confirmation",
            ));
        }
        Some(Pause::Until(until)) if until > now => {
            return Err(io::Error::other(format!(
                "download queue is paused for {} more ms by Retry-After",
                until - now
            )));
        }
        _ => {}
    }
    std::thread::sleep(Duration::from_millis(state.next_request_ms.saturating_sub(now)));
    Ok(())
}

fn unix_ms(time: SystemTime) -> io::Result<u64> {
    let duration = time.duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
    u64::try_from(duration.as_millis()).map_err(io::Error::other)
}

fn parse_retry_after(value: &str, now: SystemTime) -> Pause {
    let date = value
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|seconds| now.checked_add(Duration::from_secs(seconds)))
        .or_else(|| httpdate::parse_http_date(value).ok());
    match date.and_then(|time| unix_ms(time).ok()) {
        Some(until) => Pause::Until(until),
        None => Pause::UntilOperatorResumes,
    }
}

fn http_error(error: reqwest::Error) -> io::Error {
    io::Error::other(error.without_url())
}

fn cached_object(entry: &Path, content: &Path) -> io::Result<Option<PathBuf>> {
    let Some(digest) = read_json::<String>(entry)? else {
        return Ok(None);
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(io::Error::other("invalid content hash in the URL index"));
    }
    let path = content.join(&digest);
    if !verified_object(&path, &digest)? {
        return Err(io::Error::other("content hash mismatch in the download store"));
    }
    Ok(Some(path))
}

fn verified_object(path: &Path, digest: &str) -> io::Result<bool> {
    match File::open(path) {
        Ok(mut file) => Ok(copy_and_hash(&mut file, &mut io::sink())? == digest),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn copy_and_hash(input: &mut impl io::Read, output: &mut impl io::Write) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
        hash.update(&buffer[..count]);
    }
    Ok(hex_digest(&hash.finalize()))
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("writing to String is infallible");
    }
    hex
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data).map(Some).map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("download state needs a parent directory"))?;
    let mut temp = NamedTempFile::new_in(parent)?;
    serde_json::to_writer(temp.as_file_mut(), value).map_err(io::Error::other)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    fn serve(replies: Vec<&'static str>) -> (Url, thread::JoinHandle<Vec<(Instant, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let worker = thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(10);
            for reply in replies {
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "expected another local request");
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("accept local test request: {error}"),
                    }
                };
                socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut request = String::new();
                let mut headers = BufReader::new(&socket);
                loop {
                    let mut line = String::new();
                    let count = headers.read_line(&mut line).unwrap();
                    if count == 0 || line == "\r\n" {
                        break;
                    }
                    request.push_str(&line);
                }
                requests.push((Instant::now(), request));
                socket.write_all(reply.as_bytes()).unwrap();
            }
            requests
        });
        (base, worker)
    }

    const PICTURE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture";

    #[test]
    fn one_queue_serializes_tools_and_reuses_verified_bytes() {
        let root = tempfile::tempdir().unwrap();
        let (base, server) = serve(vec![PICTURE, PICTURE]);
        let first_url = base.join("one").unwrap();
        let second_url = base.join("two").unwrap();
        let (first, second) = thread::scope(|threads| {
            let first = threads.spawn(|| {
                download(
                    root.path(),
                    DownloadTool::MakeArtpack,
                    &first_url,
                    "image/*",
                    CacheMode::Reuse,
                )
            });
            let second = threads.spawn(|| {
                download(
                    root.path(),
                    DownloadTool::BuildCardCatalog,
                    &second_url,
                    "image/*",
                    CacheMode::Reuse,
                )
            });
            (first.join().unwrap().unwrap(), second.join().unwrap().unwrap())
        });
        let requests = server.join().unwrap();
        assert!(requests[1].0.duration_since(requests[0].0) >= Duration::from_millis(900));
        assert!(requests.iter().all(|(_, request)| {
            let lower = request.to_ascii_lowercase();
            lower.contains("user-agent: card-data-downloader/1.0") && lower.contains("accept: image/*")
        }));
        assert_eq!(first, second, "identical bytes have one disk object");
        assert_eq!(
            download(
                root.path(),
                DownloadTool::MakeArtpack,
                &first_url,
                "image/*",
                CacheMode::Reuse
            )
            .unwrap(),
            first,
        );
        fs::write(&first, b"changed").unwrap();
        assert!(download(
            root.path(),
            DownloadTool::MakeArtpack,
            &first_url,
            "image/*",
            CacheMode::Offline
        )
        .unwrap_err()
        .to_string()
        .contains("content hash mismatch"));
        let log = fs::read_to_string(root.path().join("requests.jsonl")).unwrap();
        let events: Vec<serde_json::Value> = log.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let attempts: Vec<_> = events
            .iter()
            .filter(|event| event["result"] == "request-started")
            .collect();
        assert_eq!(attempts.len(), 2);
        assert!(attempts.iter().any(|event| event["tool"] == "make-artpack"));
        assert!(attempts.iter().any(|event| event["tool"] == "build-card-catalog"));
        assert!(events.iter().any(|event| event["result"] == "cache-hit"));
        assert!(events.iter().all(|event| {
            event["time_unix_ms"].is_u64()
                && event["host"] == "127.0.0.1"
                && event
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|key| matches!(key.as_str(), "time_unix_ms" | "tool" | "host" | "result" | "status"))
        }));
    }

    #[test]
    fn retry_after_pauses_the_queue_without_retrying() {
        let root = tempfile::tempdir().unwrap();
        let (base, server) = serve(vec![
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        assert!(download(
            root.path(),
            DownloadTool::MakeArtpack,
            &base,
            "image/*",
            CacheMode::Reuse
        )
        .unwrap_err()
        .to_string()
        .contains("429"));
        assert_eq!(server.join().unwrap().len(), 1);
        let other = base.join("another").unwrap();
        assert!(download(
            root.path(),
            DownloadTool::MakeArtpack,
            &other,
            "application/json",
            CacheMode::Reuse
        )
        .unwrap_err()
        .to_string()
        .contains("Retry-After"));
    }

    #[test]
    fn a_connection_refusal_pauses_later_requests_until_an_operator_resumes() {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        assert!(download(
            root.path(),
            DownloadTool::MakeArtpack,
            &url,
            "image/*",
            CacheMode::Reuse
        )
        .is_err());
        assert!(download(
            root.path(),
            DownloadTool::MakeArtpack,
            &url,
            "image/*",
            CacheMode::Reuse
        )
        .unwrap_err()
        .to_string()
        .contains("operator confirmation"));
    }

    #[test]
    fn retry_after_accepts_an_http_date() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let until = now + Duration::from_secs(30);
        assert!(matches!(
            parse_retry_after(&httpdate::fmt_http_date(until), now),
            Pause::Until(ms) if ms == unix_ms(until).unwrap()
        ));
    }
}
