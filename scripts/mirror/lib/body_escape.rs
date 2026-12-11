//! The SS4 body-table cell escape (`docs/CARD_SKIN_FORMATS.md` in the DeepScry
//! repository): `\n`, `\t` and `\\` in the value column only, so a multi-line
//! rules text fits one TSV cell. One copy, shared by the producer
//! (`generate_body_catalog.rs`) and the reader (`card_text.rs`).
//!
//! Host scripts must declare `anyhow` and include this file with
//! `#[path = "…/lib/body_escape.rs"] mod body_escape;`.

// Each host uses a different subset.
#![allow(dead_code)]
use anyhow::{bail, Context, Result};

/// Escape one body for a TSV cell.
pub fn escape_body(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Decode one TSV cell; any escape other than the three is an error.
pub fn unescape_body(value: &str) -> Result<String> {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        match chars.next().context("body ends with an incomplete escape")? {
            'n' => decoded.push('\n'),
            't' => decoded.push('\t'),
            '\\' => decoded.push('\\'),
            other => bail!("body contains unsupported escape \\{other}"),
        }
    }
    Ok(decoded)
}
