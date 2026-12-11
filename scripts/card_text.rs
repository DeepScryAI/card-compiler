#!/usr/bin/env rust-script
//! ```cargo
//! [package]
//! edition = "2021"
//!
//! [dependencies]
//! anyhow = "1.0.99"
//! clap = { version = "4.5.45", features = ["derive"] }
//! reqwest = { version = "0.12.28", default-features = false, features = ["blocking", "rustls-tls"] }
//! serde_json = "1.0.143"
//! sha2 = "0.10.9"
//! ```
//!
//! Pretty-print the card text a published card skin carries: one card, many,
//! a title search, or a bulk dump.
//!
//! The text is never stored in any repository. The tool fetches the skin the
//! browser fetches — a skin manifest named by content id (CID), and the titles
//! (SS3) and rules-text bodies (SS4) tables it references — into a local cache
//! OUTSIDE every repository (`$XDG_CACHE_HOME/deepscry-skin/cas/<cid>`, default
//! `~/.cache/deepscry-skin/cas/<cid>`), verifies every object against its CID,
//! and only prints. `dump` refuses to write inside a git checkout.
//!
//! Formats are specified in `docs/CARD_SKIN_FORMATS.md` in the DeepScry
//! repository. The default manifest is the traditional universe's (`UNIV#0`)
//! skin, the same `manifestRef` DeepScry's `web/ts/card_universe.ts` names.
//!
//! ```sh
//! rust-script scripts/card_text.rs show 145 CARD#146 UNIV#0/CARD#147
//! rust-script scripts/card_text.rs search "some words" [--in-text] [--limit 20]
//! rust-script scripts/card_text.rs dump --format jsonl --out ~/.cache/deepscry-skin/cards.jsonl
//! rust-script --test scripts/card_text.rs
//! ```

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[path = "mirror/lib/body_escape.rs"]
mod body_escape;
#[path = "mirror/lib/cas.rs"]
mod cas;

/// The traditional universe's published skin manifest (DeepScry
/// `web/ts/card_universe.ts`, preset `wotc`). Override with `--manifest`.
const DEFAULT_MANIFEST_CID: &str = "bafkreifsm7rd6dsflqmh26rvgjzcfxrmzjiygxsswxqba4jwyvlxotkrey";
const DEFAULT_MANIFEST_SIZE: u64 = 2206;
const DEFAULT_MANIFEST_HINTS: &[&str] = &[
    "https://deepscry.net/ipfs/bafkreifsm7rd6dsflqmh26rvgjzcfxrmzjiygxsswxqba4jwyvlxotkrey",
    "https://ipfs.filebase.io/ipfs/bafkreifsm7rd6dsflqmh26rvgjzcfxrmzjiygxsswxqba4jwyvlxotkrey",
];
/// The only universe whose catalog ids this skin dresses.
const UNIVERSE: u32 = 0;
/// Refuse anything larger: the biggest table today is a few MB.
const MAX_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
const TITLE_KINDS: &[&str] = &["title-only-skin", "title-skin"];
const BODY_KIND: &str = "body-skin";

#[derive(Parser, Debug)]
#[command(about = "Pretty-print card titles and rules text from a published card skin")]
struct Args {
    /// Skin manifest CID (default: the traditional universe's published skin).
    #[arg(long, global = true)]
    manifest: Option<String>,
    /// Extra URL to try for the manifest (repeatable). With the default
    /// manifest, its published hints are always tried too.
    #[arg(long = "hint", global = true)]
    hints: Vec<String>,
    /// Cache directory (default: $XDG_CACHE_HOME/deepscry-skin or ~/.cache/deepscry-skin).
    #[arg(long, global = true)]
    cache: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print the named cards: `145`, `CARD#145` or `UNIV#0/CARD#145`.
    Show { ids: Vec<String> },
    /// Print every card whose title contains TEXT (case-insensitive).
    Search {
        text: String,
        /// Also match the rules text.
        #[arg(long)]
        in_text: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Write every covered card to a file outside any git checkout.
    Dump {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = DumpFormat::Text)]
        format: DumpFormat,
    },
    /// Fetch and verify the skin into the cache, then print its cache paths.
    Fetch,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum DumpFormat {
    /// The same layout `show` prints.
    Text,
    /// `handle<TAB>title<TAB>escaped body` with a header line.
    Tsv,
    /// One JSON object per card: id, handle, title, text (null when none).
    Jsonl,
}

/// One covered card. `text` is `None` for a card with no rules text (SS4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Card {
    id: u32,
    title: String,
    text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContentRef {
    cid: String,
    size: u64,
    hints: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let cache = match &args.cache {
        Some(path) => path.clone(),
        None => default_cache_dir()?,
    };
    let manifest_ref = manifest_ref(&args);
    let store = Store::new(cache)?;
    let manifest = store.fetch(&manifest_ref)?;
    let (titles_ref, bodies_ref) = parse_manifest(&manifest)?;
    let titles = store.fetch(&titles_ref)?;
    let bodies = match &bodies_ref {
        Some(reference) => Some(store.fetch(reference)?),
        None => None,
    };
    let cards = join_tables(
        &utf8(&titles, "titles")?,
        bodies.as_deref().map(|b| utf8(b, "bodies")).transpose()?,
    )?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match args.command {
        Command::Show { ids } => {
            if ids.is_empty() {
                bail!("name at least one card, e.g. `show UNIV#0/CARD#145`");
            }
            let mut missing = Vec::new();
            for raw in &ids {
                let id = parse_card_id(raw)?;
                match cards.get(&id) {
                    Some(card) => write_text(&mut out, card)?,
                    None => missing.push(handle(id)),
                }
            }
            if !missing.is_empty() {
                bail!("not covered by this skin: {}", missing.join(", "));
            }
        }
        Command::Search { text, in_text, limit } => {
            let hits = search(&cards, &text, in_text);
            for card in hits.iter().take(limit) {
                write_text(&mut out, card)?;
            }
            eprintln!(
                "{} match(es){}",
                hits.len(),
                if hits.len() > limit {
                    format!(", first {limit} shown")
                } else {
                    String::new()
                }
            );
        }
        Command::Dump { out: path, format } => {
            refuse_inside_git_checkout(&path)?;
            let mut writer =
                BufWriter::new(fs::File::create(&path).with_context(|| format!("create {}", path.display()))?);
            dump(&mut writer, cards.values(), format)?;
            writer.flush()?;
            eprintln!("wrote {} cards to {}", cards.len(), path.display());
        }
        Command::Fetch => {
            for (name, reference) in [
                ("manifest", Some(&manifest_ref)),
                ("titles", Some(&titles_ref)),
                ("bodies", bodies_ref.as_ref()),
            ] {
                if let Some(reference) = reference {
                    writeln!(out, "{name}\t{}", store.path(&reference.cid).display())?;
                }
            }
            eprintln!(
                "{} cards covered, {} with rules text",
                cards.len(),
                cards.values().filter(|c| c.text.is_some()).count()
            );
        }
    }
    Ok(())
}

fn manifest_ref(args: &Args) -> ContentRef {
    let mut hints = args.hints.clone();
    match &args.manifest {
        Some(cid) => ContentRef {
            cid: cid.clone(),
            size: MAX_OBJECT_BYTES,
            hints,
        },
        None => {
            hints.extend(DEFAULT_MANIFEST_HINTS.iter().map(|hint| hint.to_string()));
            ContentRef {
                cid: DEFAULT_MANIFEST_CID.to_string(),
                size: DEFAULT_MANIFEST_SIZE,
                hints,
            }
        }
    }
}

fn default_cache_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("deepscry-skin"));
    }
    let home = std::env::var_os("HOME").context("neither XDG_CACHE_HOME nor HOME is set; pass --cache")?;
    Ok(PathBuf::from(home).join(".cache/deepscry-skin"))
}

/// A CID-verified object cache. A cached object is re-verified on every read,
/// so a damaged file is refetched rather than trusted.
struct Store {
    root: PathBuf,
    client: Option<reqwest::blocking::Client>,
}

impl Store {
    fn new(root: PathBuf) -> Result<Self> {
        refuse_inside_git_checkout(&root.join("cas").join("probe"))
            .context("the skin cache holds third-party card text and must live outside every repository")?;
        fs::create_dir_all(root.join("cas")).with_context(|| format!("create cache {}", root.display()))?;
        Ok(Self { root, client: None })
    }

    fn path(&self, cid: &str) -> PathBuf {
        self.root.join("cas").join(cid)
    }

    fn fetch(&self, reference: &ContentRef) -> Result<Vec<u8>> {
        if !reference.cid.starts_with("bafkrei") || reference.cid.contains(['/', '.']) {
            bail!("{} is not a raw sha2-256 CID", reference.cid);
        }
        let path = self.path(&reference.cid);
        if let Ok(bytes) = fs::read(&path) {
            if verify(&bytes, reference).is_ok() {
                return Ok(bytes);
            }
            eprintln!("cached {} failed verification; refetching", path.display());
        }
        let client = match &self.client {
            Some(client) => client.clone(),
            None => reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(120))
                .build()?,
        };
        let mut failures = Vec::new();
        for url in candidate_urls(reference) {
            match fetch_url(&client, &url, reference.size).and_then(|bytes| verify(&bytes, reference).map(|()| bytes)) {
                Ok(bytes) => {
                    let partial = path.with_extension("partial");
                    fs::write(&partial, &bytes)?;
                    fs::rename(&partial, &path)?;
                    return Ok(bytes);
                }
                Err(error) => failures.push(format!("{url}: {error:#}")),
            }
        }
        bail!(
            "cannot fetch a verified copy of {}:\n  {}",
            reference.cid,
            failures.join("\n  ")
        )
    }
}

/// The hints first, then the public gateways that serve raw single-block CIDs.
fn candidate_urls(reference: &ContentRef) -> Vec<String> {
    let mut urls = reference.hints.clone();
    for gateway in ["https://deepscry.net", "https://ipfs.filebase.io"] {
        let url = format!("{gateway}/ipfs/{}", reference.cid);
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls
}

fn fetch_url(client: &reqwest::blocking::Client, url: &str, limit: u64) -> Result<Vec<u8>> {
    let response = client.get(url).send()?.error_for_status()?;
    let bytes = response.bytes()?;
    if bytes.len() as u64 > limit {
        bail!("{} bytes exceeds the {limit}-byte limit", bytes.len());
    }
    Ok(bytes.to_vec())
}

fn verify(bytes: &[u8], reference: &ContentRef) -> Result<()> {
    let exact_size = reference.size != MAX_OBJECT_BYTES;
    if exact_size && bytes.len() as u64 != reference.size {
        bail!("{} bytes, expected {}", bytes.len(), reference.size);
    }
    let actual = cas::cid_for_bytes(bytes);
    if actual != reference.cid {
        bail!("content hashes to {actual}, expected {}", reference.cid);
    }
    Ok(())
}

fn content_ref(value: &Value, member: &str) -> Result<ContentRef> {
    let cid = value["cid"]
        .as_str()
        .with_context(|| format!("manifest `{member}` has no cid"))?;
    let size = value["size"]
        .as_u64()
        .with_context(|| format!("manifest `{member}` has no size"))?;
    if size > MAX_OBJECT_BYTES {
        bail!("manifest `{member}` declares {size} bytes, over the {MAX_OBJECT_BYTES}-byte limit");
    }
    let hints = match value.get("hints") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    };
    Ok(ContentRef {
        cid: cid.to_string(),
        size,
        hints,
    })
}

/// The titles reference (required) and the bodies reference (optional, SS2.6).
fn parse_manifest(bytes: &[u8]) -> Result<(ContentRef, Option<ContentRef>)> {
    let manifest: Value = serde_json::from_slice(bytes).context("skin manifest is not JSON")?;
    if manifest["format"] != json!("deepscry-card-skin") {
        bail!("not a deepscry-card-skin manifest");
    }
    let titles = content_ref(&manifest["titles"], "titles")?;
    let bodies = match manifest.get("bodies") {
        Some(value) => Some(content_ref(value, "bodies")?),
        None => None,
    };
    Ok((titles, bodies))
}

fn utf8<'a>(bytes: &'a [u8], name: &str) -> Result<&'a str> {
    std::str::from_utf8(bytes).with_context(|| format!("{name} table is not UTF-8"))
}

/// Parse one SS3/SS4 table: header `#id<TAB>column<TAB>metadata: …`, then
/// `id<TAB>value` rows. Returns the header's metadata tokens and the rows.
fn parse_table<'a>(
    text: &'a str,
    column: &str,
    kinds: &[&str],
) -> Result<(BTreeMap<&'a str, &'a str>, Vec<(u32, &'a str)>)> {
    let mut lines = text.lines();
    let header = lines.next().context("empty table")?;
    let mut fields = header.splitn(3, '\t');
    if fields.next() != Some("#id") || fields.next() != Some(column) {
        bail!("header does not start `#id<TAB>{column}`");
    }
    let metadata = fields
        .next()
        .and_then(|m| m.strip_prefix("metadata: "))
        .context("header has no metadata")?;
    let tokens: BTreeMap<&str, &str> = metadata
        .split_whitespace()
        .filter_map(|token| token.split_once('='))
        .collect();
    let kind = tokens.get("kind").copied().unwrap_or("");
    if !kinds.contains(&kind) {
        bail!("{column} table kind `{kind}`, expected one of {kinds:?}");
    }
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let (id, value) = line
            .split_once('\t')
            .with_context(|| format!("{column} row {} has no value", index + 1))?;
        let id = id
            .parse()
            .with_context(|| format!("{column} row {} has a non-numeric id", index + 1))?;
        rows.push((id, value));
    }
    if let Some(declared) = tokens.get("cards").and_then(|c| c.parse::<usize>().ok()) {
        if declared != rows.len() {
            bail!("{column} table declares {declared} rows but has {}", rows.len());
        }
    }
    Ok((tokens, rows))
}

/// Join the titles table (the sole oracle of coverage, SS4.1) with the bodies.
fn join_tables(titles: &str, bodies: Option<&str>) -> Result<BTreeMap<u32, Card>> {
    let (title_meta, title_rows) = parse_table(titles, "title", TITLE_KINDS)?;
    let mut cards = BTreeMap::new();
    for (id, title) in title_rows {
        if cards
            .insert(
                id,
                Card {
                    id,
                    title: title.to_string(),
                    text: None,
                },
            )
            .is_some()
        {
            bail!("titles table repeats {}", handle(id));
        }
    }
    if let Some(bodies) = bodies {
        let (body_meta, body_rows) = parse_table(bodies, "body", &[BODY_KIND])?;
        if title_meta.get("catalog_identity") != body_meta.get("catalog_identity") {
            bail!("titles and bodies tables are stamped for different catalogs");
        }
        for (id, encoded) in body_rows {
            let card = cards
                .get_mut(&id)
                .with_context(|| format!("body row for uncovered {} (SS4.2)", handle(id)))?;
            card.text = Some(body_escape::unescape_body(encoded).with_context(|| handle(id))?);
        }
    }
    Ok(cards)
}

fn handle(id: u32) -> String {
    format!("UNIV#{UNIVERSE}/CARD#{id}")
}

/// Accept `145`, `CARD#145` and `UNIV#0/CARD#145`; any other universe is an error.
fn parse_card_id(raw: &str) -> Result<u32> {
    let rest = match raw.split_once('/') {
        Some((universe, rest)) => {
            let number = universe
                .strip_prefix("UNIV#")
                .with_context(|| format!("`{raw}`: expected UNIV#<u>/CARD#<id>"))?;
            if number != UNIVERSE.to_string() {
                bail!("`{raw}`: this skin dresses UNIV#{UNIVERSE} only");
            }
            rest.strip_prefix("CARD#")
                .with_context(|| format!("`{raw}`: expected CARD#<id> after the universe"))?
        }
        None => raw.strip_prefix("CARD#").unwrap_or(raw),
    };
    rest.parse().with_context(|| format!("`{raw}` is not a card id"))
}

fn search<'a>(cards: &'a BTreeMap<u32, Card>, needle: &str, in_text: bool) -> Vec<&'a Card> {
    let needle = needle.to_lowercase();
    cards
        .values()
        .filter(|card| {
            card.title.to_lowercase().contains(&needle)
                || (in_text
                    && card
                        .text
                        .as_deref()
                        .is_some_and(|text| text.to_lowercase().contains(&needle)))
        })
        .collect()
}

fn write_text(out: &mut impl Write, card: &Card) -> Result<()> {
    writeln!(out, "{}  {}", handle(card.id), card.title)?;
    match &card.text {
        Some(text) => {
            for line in text.lines() {
                writeln!(out, "    {line}")?;
            }
        }
        None => writeln!(out, "    (no rules text)")?,
    }
    writeln!(out)?;
    Ok(())
}

fn dump<'a>(out: &mut impl Write, cards: impl Iterator<Item = &'a Card>, format: DumpFormat) -> Result<()> {
    if format == DumpFormat::Tsv {
        writeln!(out, "#handle\ttitle\ttext")?;
    }
    for card in cards {
        match format {
            DumpFormat::Text => write_text(out, card)?,
            DumpFormat::Tsv => writeln!(
                out,
                "{}\t{}\t{}",
                handle(card.id),
                card.title,
                card.text.as_deref().map(body_escape::escape_body).unwrap_or_default()
            )?,
            DumpFormat::Jsonl => writeln!(
                out,
                "{}",
                json!({"id": card.id, "handle": handle(card.id), "title": card.title, "text": card.text})
            )?,
        }
    }
    Ok(())
}

/// Third-party card text must never be written where it could be committed:
/// refuse any path whose nearest existing ancestor sits inside a git checkout.
fn refuse_inside_git_checkout(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut probe = absolute.as_path();
    while !probe.exists() {
        probe = probe.parent().context("path has no existing ancestor")?;
    }
    let canonical = probe.canonicalize()?;
    for ancestor in canonical.ancestors() {
        if ancestor.join(".git").exists() {
            bail!(
                "{} is inside the git checkout {}; write card text outside every repository",
                path.display(),
                ancestor.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Invented fixtures only: no real card title or rules text, ever.
    const TITLES: &str = "#id\ttitle\tmetadata: v=1 kind=title-only-skin catalog_identity=abc cards=3\n\
                          1\tFixture Qzx One\n2\tFixture Qzx Two\n7\tVanilla Wobblefrond\n";
    const BODIES: &str = "#id\tbody\tmetadata: v=1 kind=body-skin catalog_identity=abc cards=2\n\
                          1\tZorp the blint.\\nThen glorp.\n2\tTab\\there and a \\\\ slash.\n";

    #[test]
    fn joins_titles_and_bodies_with_coverage_from_titles() {
        let cards = join_tables(TITLES, Some(BODIES)).unwrap();
        assert_eq!(cards.len(), 3);
        assert_eq!(cards[&1].text.as_deref(), Some("Zorp the blint.\nThen glorp."));
        assert_eq!(cards[&2].text.as_deref(), Some("Tab\there and a \\ slash."));
        assert_eq!(
            cards[&7].text, None,
            "a covered card with no body row has no rules text"
        );
    }

    #[test]
    fn rejects_inconsistent_tables() {
        let orphan = BODIES.replace("2\tTab", "9\tTab");
        assert!(join_tables(TITLES, Some(&orphan))
            .unwrap_err()
            .to_string()
            .contains("uncovered"));
        let other_catalog = BODIES.replace("catalog_identity=abc", "catalog_identity=def");
        assert!(join_tables(TITLES, Some(&other_catalog)).is_err());
        let wrong_count = TITLES.replace("cards=3", "cards=4");
        assert!(join_tables(&wrong_count, None).is_err());
        let wrong_kind = BODIES.replace("kind=body-skin", "kind=title-only-skin");
        assert!(join_tables(TITLES, Some(&wrong_kind)).is_err());
        let bad_escape = BODIES.replace("\\nThen", "\\qThen");
        assert!(join_tables(TITLES, Some(&bad_escape)).is_err());
    }

    #[test]
    fn parses_card_handles() {
        assert_eq!(parse_card_id("145").unwrap(), 145);
        assert_eq!(parse_card_id("CARD#145").unwrap(), 145);
        assert_eq!(parse_card_id("UNIV#0/CARD#145").unwrap(), 145);
        assert!(parse_card_id("UNIV#3/CARD#145").is_err());
        assert!(parse_card_id("UNIV#0/145").is_err());
        assert!(parse_card_id("Fixture Qzx One").is_err());
    }

    #[test]
    fn searches_titles_and_optionally_text() {
        let cards = join_tables(TITLES, Some(BODIES)).unwrap();
        let ids = |hits: Vec<&Card>| hits.iter().map(|c| c.id).collect::<Vec<_>>();
        assert_eq!(ids(search(&cards, "qzx", false)), vec![1, 2]);
        assert_eq!(ids(search(&cards, "GLORP", false)), Vec::<u32>::new());
        assert_eq!(ids(search(&cards, "GLORP", true)), vec![1]);
    }

    #[test]
    fn formats_every_dump_layout() {
        let cards = join_tables(TITLES, Some(BODIES)).unwrap();
        let render = |format| {
            let mut out = Vec::new();
            dump(&mut out, cards.values(), format).unwrap();
            String::from_utf8(out).unwrap()
        };
        let text = render(DumpFormat::Text);
        assert!(text.starts_with("UNIV#0/CARD#1  Fixture Qzx One\n    Zorp the blint.\n    Then glorp.\n\n"));
        assert!(text.contains("UNIV#0/CARD#7  Vanilla Wobblefrond\n    (no rules text)\n"));
        let tsv = render(DumpFormat::Tsv);
        assert!(tsv.contains("UNIV#0/CARD#2\tFixture Qzx Two\tTab\\there and a \\\\ slash.\n"));
        let jsonl = render(DumpFormat::Jsonl);
        let last: Value = serde_json::from_str(jsonl.lines().last().unwrap()).unwrap();
        assert_eq!(
            last,
            json!({"id": 7, "handle": "UNIV#0/CARD#7", "title": "Vanilla Wobblefrond", "text": null})
        );
    }

    #[test]
    fn verifies_content_against_its_cid() {
        let bytes = b"fixture object";
        let good = ContentRef {
            cid: cas::cid_for_bytes(bytes),
            size: bytes.len() as u64,
            hints: vec![],
        };
        assert!(verify(bytes, &good).is_ok());
        assert!(verify(
            b"tampered object",
            &ContentRef {
                size: 15,
                ..good.clone()
            }
        )
        .is_err());
        assert!(verify(bytes, &ContentRef { size: 99, ..good }).is_err());
    }

    #[test]
    fn reads_manifest_members() {
        let manifest = json!({
            "format": "deepscry-card-skin", "version": 2,
            "titles": {"cid": "bafkreititles", "size": 10, "hints": ["https://example.invalid/t"]},
        });
        let (titles, bodies) = parse_manifest(manifest.to_string().as_bytes()).unwrap();
        assert_eq!(titles.hints, vec!["https://example.invalid/t".to_string()]);
        assert!(bodies.is_none());
        assert!(parse_manifest(br#"{"format":"other"}"#).is_err());
    }

    #[test]
    fn refuses_to_write_inside_a_git_checkout() {
        let root = std::env::temp_dir().join(format!("card-text-guard-{}", std::process::id()));
        let repo = root.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(refuse_inside_git_checkout(&repo.join("nested/new/cards.txt")).is_err());
        assert!(refuse_inside_git_checkout(&root.join("outside/cards.txt")).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }
}
