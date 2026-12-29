//! Scryfall bulk-data download/cache helper.
//!
//! Moved here from DeepScry's `src/cli/src/main.rs` (`fetch_scryfall_bulk`
//! and `parse_scryfall_bulk_records`) so that DeepScry's own source no
//! longer contains an `api.scryfall.com` request or a Scryfall bulk-record
//! parser — the repository boundary stated in DeepScry's
//! `ai_docs/ARTPACK_CARDSKIN_DESIGN_20260817.md`: "DeepScry does not call
//! Scryfall, does not parse Scryfall dumps, and does not carry their
//! metadata."
//!
//! The catalogue commands use the shared on-demand download store. This
//! module decodes and stamps the resulting snapshot for local consumers.

use crate::download::{self, CacheMode};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Failure modes of the bulk fetch/parse path.
///
/// Deliberately three cases rather than one string: an I/O failure, a
/// transport failure, and a protocol/shape failure are different problems
/// with different fixes, and collapsing them loses that at the call site.
#[derive(Debug)]
pub enum BulkFetchError {
    /// A local filesystem operation failed.
    Io(std::io::Error),
    /// An HTTP request failed in a caller that constructed this error directly.
    Http(reqwest::Error),
    /// The response arrived but was not the shape we require, the cache is
    /// unusable, or a record failed to deserialize. Carries a message that
    /// names what was expected and what was actually found.
    Protocol(String),
}

impl std::fmt::Display for BulkFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BulkFetchError::Io(e) => write!(f, "{e}"),
            BulkFetchError::Http(e) => write!(f, "{e}"),
            BulkFetchError::Protocol(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for BulkFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BulkFetchError::Io(e) => Some(e),
            BulkFetchError::Http(e) => Some(e),
            BulkFetchError::Protocol(_) => None,
        }
    }
}

impl From<std::io::Error> for BulkFetchError {
    fn from(e: std::io::Error) -> Self {
        BulkFetchError::Io(e)
    }
}

type Result<T> = std::result::Result<T, BulkFetchError>;

/// Provenance sidecar written next to a cached bulk dump.
///
/// Its presence is what lets a caller distinguish "this cache came from a
/// known Scryfall snapshot" from "this file appeared by other means" —
/// `build-card-catalog` and `build-card-legalities` both refuse a cache
/// with no provenance rather than stamping an unknown snapshot id into a
/// published artifact.
#[derive(serde::Serialize, serde::Deserialize)]
struct ScryfallBulkMeta {
    bulk_type: String,
    updated_at: String,
}

/// Path of the provenance sidecar for a given cache file.
///
/// Ported verbatim, including the `unwrap_or_default()` on `file_name()`:
/// a path with no final component (e.g. one ending in `..`) yields
/// `.meta.json` in the same directory rather than an error. That edge is
/// unreachable from the CLI, which always passes a real file path, and it
/// is preserved rather than "fixed" so this move changes no behaviour.
pub fn bulk_meta_path(bulk_cache: &Path) -> PathBuf {
    let mut name = bulk_cache.file_name().unwrap_or_default().to_os_string();
    name.push(".meta.json");
    bulk_cache.with_file_name(name)
}

/// Parse a Scryfall bulk-data file that [`ensure_cache`] has already
/// decompressed onto disk. Scryfall has shipped bulk dumps in two shapes
/// over time (DeepScry ds-bxy95o: they migrated `unique_artwork` from the
/// first to the second without warning):
///
/// 1. **JSON array** — the whole file is one `[ {...}, {...}, ... ]` value
///    (the historical `download_uri` format).
/// 2. **JSON Lines** — one JSON object per line, no enclosing array (the
///    `jsonl_download_uri` format now used for `unique_artwork`, and
///    possibly other bulk types in the future).
///
/// This is the SINGLE shared parse path for every bulk-data consumer so a
/// future format change (either direction) only needs a fix here.
/// Detection is by the first non-whitespace byte: `[` means array,
/// anything else is treated as JSON Lines. JSON Lines are parsed one line
/// at a time (a real streaming parse — we never require the whole file to
/// be one valid JSON document), which also means a single malformed line
/// fails loudly with its own line number rather than the whole file
/// silently losing records.
///
/// Generic over the record type so every consumer — the art index, the
/// catalog, the legality table — shares one parser rather than each
/// growing its own.
pub fn parse_bulk_records<T: serde::de::DeserializeOwned>(bulk_type: &str, data: &[u8]) -> Result<Vec<T>> {
    let first_non_ws = data.iter().find(|b| !b.is_ascii_whitespace()).copied();
    match first_non_ws {
        Some(b'[') => serde_json::from_slice::<Vec<T>>(data)
            .map_err(|e| BulkFetchError::Protocol(format!("parse {bulk_type} bulk JSON array: {e}"))),
        Some(_) => {
            // JSON Lines: one record per non-empty line.
            let text = std::str::from_utf8(data)
                .map_err(|e| BulkFetchError::Protocol(format!("parse {bulk_type} bulk JSON Lines: not UTF-8: {e}")))?;
            let mut records = Vec::new();
            for (idx, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let record: T = serde_json::from_str(line).map_err(|e| {
                    BulkFetchError::Protocol(format!(
                        "parse {bulk_type} bulk JSON Lines: line {} malformed: {e}",
                        idx + 1
                    ))
                })?;
                records.push(record);
            }
            Ok(records)
        }
        None => Err(BulkFetchError::Protocol(format!(
            "parse {bulk_type} bulk data: file is empty"
        ))),
    }
}

/// Ensure a Scryfall bulk dump of `bulk_type` is cached at `bulk_cache`,
/// (re)fetching when forced, missing, or older than `max_cache_age`. The
/// cache is always stored DECOMPRESSED on disk (plain JSON array or plain
/// JSON Lines text — see [`parse_bulk_records`]), regardless of which wire
/// format Scryfall served, so every downstream reader has one on-disk
/// contract to depend on.
///
/// Returns the snapshot's `updated_at` when it is known: `Some(..)` after
/// a fetch, or from the provenance sidecar when reusing a cache. `None`
/// means a cache exists but its provenance is unknown — the caller decides
/// how loud to be about that, and both the catalog and legality builders
/// treat it as a hard error.
///
/// ── THE ONE APPROVED `api.scryfall.com` FETCH ──────────────────────────
/// This is the sole sanctioned `api.scryfall.com` request. It is an
/// offline, on-demand build step; the bulk-list endpoint exists only on
/// `api.scryfall.com`, and there is no stable direct URL to use instead.
/// Nothing at runtime reaches this code.
pub async fn ensure_cache(
    bulk_type: &str,
    bulk_cache: &Path,
    refresh: bool,
    max_cache_age: Option<Duration>,
) -> Result<Option<String>> {
    let cache_stale = || -> bool {
        let Some(max_age) = max_cache_age else { return false };
        let Ok(meta) = std::fs::metadata(bulk_cache) else {
            return true;
        };
        let Ok(modified) = meta.modified() else { return true };
        modified.elapsed().map(|age| age > max_age).unwrap_or(true)
    };

    if refresh || !bulk_cache.exists() || cache_stale() {
        let parent = bulk_cache
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        log::info!("Fetching Scryfall bulk-data metadata…");
        let endpoint = reqwest::Url::parse("https://api.scryfall.com/bulk-data").expect("valid bulk-data endpoint");
        let meta = download::get(endpoint, "application/json", CacheMode::Refresh).await?;
        let meta: serde_json::Value = serde_json::from_reader(File::open(meta)?)
            .map_err(|e| BulkFetchError::Protocol(format!("scryfall bulk fetch ({bulk_type}): meta JSON: {e}")))?;
        let entry = meta["data"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["type"] == bulk_type))
            .ok_or_else(|| {
                BulkFetchError::Protocol(format!("scryfall bulk fetch: no {bulk_type} entry in bulk-data"))
            })?;
        // Prefer the new gzipped-JSON-Lines field; tolerate the old
        // plain-JSON-array field if Scryfall ever restores it. Fail loudly,
        // naming exactly what we looked for and what keys the entry
        // actually has, if neither is present.
        let (uri, is_jsonl_gz) = if let Some(u) = entry["jsonl_download_uri"].as_str() {
            (u, true)
        } else if let Some(u) = entry["download_uri"].as_str() {
            (u, false)
        } else {
            let known_keys: Vec<&str> = entry
                .as_object()
                .map(|o| o.keys().map(String::as_str).collect())
                .unwrap_or_default();
            return Err(BulkFetchError::Protocol(format!(
                "scryfall bulk fetch: {bulk_type} has neither jsonl_download_uri nor download_uri \
                 (expected one of those two keys with a URL; entry keys present: {known_keys:?}) — \
                 Scryfall's bulk-data API has changed shape again; this needs a code fix, not a stale-cache workaround"
            )));
        };
        let updated_at = entry["updated_at"].as_str().unwrap_or("?").to_string();
        log::info!("Preparing {bulk_type} snapshot (updated_at={updated_at}, jsonl_gz={is_jsonl_gz})…");
        let accept = if is_jsonl_gz {
            "application/octet-stream"
        } else {
            "application/json"
        };
        let uri = reqwest::Url::parse(uri)
            .map_err(|e| BulkFetchError::Protocol(format!("invalid Scryfall bulk download URL: {e}")))?;
        let mode = if refresh { CacheMode::Refresh } else { CacheMode::Reuse };
        let blob = download::get(uri, accept, mode).await?;
        let mut input = File::open(&blob)?;
        let mut out = tempfile::NamedTempFile::new_in(parent)?;
        let cached_size = if is_jsonl_gz {
            let mut decoder = flate2::read::GzDecoder::new(input);
            io::copy(&mut decoder, out.as_file_mut()).map_err(|e| {
                BulkFetchError::Protocol(format!("scryfall bulk fetch ({bulk_type}): gunzip failed: {e}"))
            })?
        } else {
            io::copy(&mut input, out.as_file_mut())?
        };
        if cached_size == 0 {
            return Err(BulkFetchError::Protocol(format!(
                "scryfall bulk fetch ({bulk_type}): decoded snapshot is empty"
            )));
        }

        let sidecar = ScryfallBulkMeta {
            bulk_type: bulk_type.to_string(),
            updated_at: updated_at.clone(),
        };
        let mut meta_out = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(meta_out.as_file_mut(), &sidecar).map_err(io::Error::other)?;
        // A failed install must never leave new card data with old provenance.
        let metadata = bulk_meta_path(bulk_cache);
        match fs::remove_file(&metadata) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        out.persist(bulk_cache).map_err(|error| error.error)?;
        meta_out.persist(metadata).map_err(|error| error.error)?;
        log::info!(
            "Cached {:.1} MB of decoded Scryfall bulk data",
            cached_size as f64 / 1e6
        );
        return Ok(Some(updated_at));
    }

    log::info!(
        "Using cached bulk dump {} (pass --refresh to re-download)",
        bulk_cache.display()
    );
    // Recover provenance from the sidecar when present; a cache produced by
    // other means has unknown provenance (caller decides how loud to be).
    match std::fs::read(bulk_meta_path(bulk_cache)) {
        Ok(bytes) => {
            let sidecar: ScryfallBulkMeta = serde_json::from_slice(&bytes)
                .map_err(|e| BulkFetchError::Protocol(format!("scryfall bulk cache sidecar unparseable: {e}")))?;
            Ok(Some(sidecar.updated_at))
        }
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Scryfall migrated bulk dumps from a single JSON-array `download_uri`
    // to a gzipped JSON-Lines `jsonl_download_uri` (the `unique_artwork`
    // bulk type stopped offering `download_uri` at all).
    // `parse_bulk_records` is the shared parse path every bulk consumer
    // uses; these tests pin both on-disk shapes plus the loud failure
    // modes, independent of any network access.
    //
    // Fixture names are synthetic, per this repository's rule that no real
    // card titles land here in any form — including test data.
    #[derive(serde::Deserialize, Debug, PartialEq)]
    struct TestRec {
        name: String,
    }

    #[test]
    fn parses_json_array_old_format() {
        let data = br#"[{"name":"Fixture Qzx One"},{"name":"Fixture Qzx Two"}]"#;
        let records: Vec<TestRec> = parse_bulk_records("unique_artwork", data).expect("parses");
        assert_eq!(
            records,
            vec![
                TestRec {
                    name: "Fixture Qzx One".to_string()
                },
                TestRec {
                    name: "Fixture Qzx Two".to_string()
                },
            ]
        );
    }

    #[test]
    fn parses_json_lines_new_format() {
        let data = b"{\"name\":\"Fixture Qzx One\"}\n{\"name\":\"Fixture Qzx Two\"}\n";
        let records: Vec<TestRec> = parse_bulk_records("unique_artwork", data).expect("parses");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].name, "Fixture Qzx Two");
    }

    #[test]
    fn json_lines_skips_blank_lines_without_losing_records() {
        let data = b"\n{\"name\":\"Fixture Qzx One\"}\n\n  \n{\"name\":\"Fixture Qzx Two\"}\n\n";
        let records: Vec<TestRec> = parse_bulk_records("unique_artwork", data).expect("parses");
        assert_eq!(records.len(), 2, "blank lines must be skipped, not counted or fatal");
    }

    #[test]
    fn empty_file_is_a_loud_error_not_an_empty_vec() {
        // The failure this guards: an empty cache once passed as success
        // and images vanished site-wide. Zero records must never be a
        // silent success.
        let err =
            parse_bulk_records::<TestRec>("unique_artwork", b"   \n  ").expect_err("an empty file must be an error");
        assert!(
            err.to_string().contains("file is empty"),
            "message should name the actual problem, got: {err}"
        );
    }

    #[test]
    fn malformed_json_line_names_its_line_number() {
        // Line 2 is malformed. The error must say so — a whole-file
        // failure would send someone hunting through 556 MB.
        let data = b"{\"name\":\"Fixture Qzx One\"}\n{\"name\":\n{\"name\":\"Fixture Qzx Three\"}\n";
        let err = parse_bulk_records::<TestRec>("default_cards", data).expect_err("malformed line must fail");
        let msg = err.to_string();
        assert!(msg.contains("line 2"), "error should name line 2, got: {msg}");
        assert!(
            msg.contains("default_cards"),
            "error should name the bulk type, got: {msg}"
        );
    }

    #[test]
    fn meta_path_is_the_cache_name_plus_suffix() {
        assert_eq!(
            bulk_meta_path(Path::new("target/scryfall/unique_artwork.json")),
            PathBuf::from("target/scryfall/unique_artwork.json.meta.json")
        );
    }
}
