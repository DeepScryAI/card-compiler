# card-compiler

Index-compiling machinery over open Forge card scripts and open Scryfall
data. This repository contains **no third-party card data or other
third-party intellectual property** — no card titles, no rules text, no
images.

That claim is the reason this repository exists, and it is a constraint,
not a description. Anyone contributing here must keep it true:

- **No card titles or rules text land in this repo, ever, in any form** —
  not as test fixtures, not as example data, not in a comment, not as a
  cached download artifact committed by mistake. Test fixtures use
  synthetic names (`"Fixture Qzx One"`, not a real card name).
- **This repo does not hold card data.** The durable, version-controlled
  record of stripped-down (title-free, oracle-text-free) Forge card
  scripts lives in the sibling repository
  [`card-scripts-mirror`](https://github.com/DeepScryAI/card-scripts-mirror)
  — a data-only repository with no build machinery of its own. This
  repository is the reverse: code only, no data.
- **Anything that touches Scryfall's data, or DeepScry's art-pack
  handling, belongs here** — not in the DeepScry engine repository, and
  not (currently) in `card-scripts-mirror` either, though the mirror
  still holds some of that code as of this writing; migrating it here is
  a planned, sequenced, NOT-YET-STARTED second phase (see
  `ai_docs/transient/SCRYFALL_CRATE_PLAN_20260819.md` in the DeepScry
  repository, section 6).

## Deliberate downloads

Catalogue tools use one on-machine queue and cache. The store is under
`/var/tmp/card-data-downloader` on Unix and `%ProgramData%\card-data-downloader`
on Windows. Tool invocations share the same store path. The lock admits one
request at a time, with a one-second wait after a response. A URL index points
to content objects by their SHA-256 digest, and reads verify that digest.

An access refusal stops later requests. If the server supplies Retry-After,
the next deliberate invocation can proceed after that time. For an indefinite
hold, an operator who has verified access can run `deepscry resume-card-downloads`.
The client makes a single attempt with the generic program name
`card-data-downloader/1.0`. A local cache hit is available during a hold.

The store's `requests.jsonl` records the time in Unix milliseconds, calling
tool, host and result. Count `request-started` rows for attempts. Later rows
record the HTTP status or a transport error. Cache hits and refused queue
entries have their own results. The log excludes request paths and card data.

## What's here

The `cardskin` crate:

- **`wire`** — the SCDT binary format: the compact card-lookup table
  DeepScry ships as a content-addressed asset, mapping a card's lookup key
  to `(Scryfall UUID, image version, double-faced flag)` so a client can
  reconstruct an immutable Scryfall CDN image URL without shipping the URL
  itself. Zero dependencies beyond `std`; compiles to `wasm32` unmodified,
  because the DECODER runs in a browser at runtime. The encoder and
  decoder are kept in this one file deliberately — see the module's own
  doc comment for why splitting them across files or repos is the one
  thing this crate must never do.
- **`builder`** (behind the `builder` feature) — the build-time generator
  that turns raw Scryfall `unique_artwork` bulk-data records into the
  entries `wire::encode_card_lookup` serializes. Needs `serde` to
  deserialize Scryfall's JSON record shape.
- **`bulk_fetch`** (behind `builder`) installs and parses the bulk snapshot
  used by the catalogue tools.
- **`download`** (behind `builder`) handles the shared queue, cache and
  pause state for explicit downloads.

Both `wire.rs` and `builder.rs` were moved from DeepScry's
`src/engine/src/scryfall.rs` and `src/engine/src/scryfall_table.rs`
verbatim (module-path renames only — no logic changes), including their
existing test suites (9 + 8 = 17 tests at move time). Confirmed by direct diff
against the DeepScry source at move time: identical apart from the
`crate::scryfall::` -> `crate::wire::` path rename.

DeepScry consumes this crate: it pins this repository as its
`card-compiler` submodule and takes `cardskin` as an ordinary Cargo path
dependency from its engine, wasm web-client, and CLI crates, and its
original `scryfall.rs`/`scryfall_table.rs` are deleted (the ds-1zoywb
move in the DeepScry repository).

## Reading card text: `scripts/card_text.rs`

A small command-line tool that pretty-prints the titles and rules text a
published card skin carries, by catalog id (`UNIV#0/CARD#145`), by title
search, or as a bulk dump (`text`, `tsv` or `jsonl`). It downloads the skin
manifest the DeepScry browser loads, and the titles and bodies tables that
manifest references, into a cache outside every repository
(`~/.cache/deepscry-skin/cas/<cid>`), verifies each object against its
content id, and only prints. It holds no card text itself, `dump` refuses an
output path inside any git checkout, and its tests use invented fixtures.

```sh
rust-script scripts/card_text.rs show 145 CARD#146 UNIV#0/CARD#147
rust-script scripts/card_text.rs search "some words" --in-text --limit 20
rust-script scripts/card_text.rs dump --format jsonl --out ~/.cache/deepscry-skin/cards.jsonl
rust-script --test scripts/card_text.rs
```

## What's NOT here yet

- **Distribution.** No tarballs, no release artifacts, no packaging. The
  parent DeepScry checkout keeps its `cardsfolder` symlink and its web
  build keeps reading scripts directly; this crate is consumed as an
  ordinary Cargo path dependency, nothing more, for now.
- **The mirror's remaining Scryfall-touching producer scripts.** The IP
  scanner and its shared Scryfall bulk-data helper are here now; moving the
  other producers, including `generate_uuid_trie.rs`, remains planned and
  sequenced. See the plan document's section 6.

## Building and testing

```sh
cargo test                  # wire.rs only — 9 tests, zero external deps
cargo test --features builder   # + builder.rs and bulk_fetch.rs — 23 tests total
cargo build --target wasm32-unknown-unknown   # wire.rs alone, browser target
```

## License

This repository is licensed under the BSD 3-Clause License; see `LICENSE`.

The IP scanner, `scripts/lib/scryfall_bulk.rs`, and `ip_allowlist.tsv` first
appeared in the root commit of DeepScryAI's CardScriptsMirror numeric-pipeline
history and were authored by DeepScryAI contributors. Card-compiler adopted
those files from that repository; they were not derived from Forge source
code. CardScriptsMirror is GPL-3.0 because it carries stripped Forge-derived
card data, but that data provenance does not attach to these independently
authored tools. Their copyright holder releases them here under BSD-3-Clause.

## Single-threaded development policy

Owner ruling, 2026-08-22: this repository is used only by the DeepScry
workstream and is developed **single-threaded, landing to `main` with no
side tracks**.

- Commit directly to `main`, in small commits; history stays linear (plain
  fast-forward only, never force-push).
- Do **not** create side branches or long-lived PR branches. Work that is
  not ready to land on `main` stays local.
- Every commit that an external repository pins (a DeepScry submodule
  gitlink) is anchored by an annotated tag under `pin/` so the pinned
  commit stays fetchable regardless of how `main` moves.

## IP scanning lives here

This repository owns the intellectual-property scanning tooling and the
reviewed allowlist that goes with it:

* `scripts/scan_scryfall_ip.rs` — the one scanner for card-compiler,
  DeepScry, and CardScriptsMirror.
* `ip_allowlist.tsv` — the canonical reviewed policy. Global rows cover
  ordinary language; optional component scopes cover mirror mechanic/API
  vocabulary. Each entry has a plain-language reason.

They live here, and not in `cardsfolder-mirror`, because the mirror is moving
toward being purely a data repository: an up-to-date but anonymized copy of the
Forge card scripts, kept as the record of the extraction. Tooling belongs with
the compiler that consumes that data, not inside the data itself.

The scanner takes an explicit target and root so every report states which of
the three repositories it measured. A typical invocation is:

```sh
rust-script scripts/scan_scryfall_ip.rs \
  --target card-compiler --root . \
  --cache .cache/scryfall/default_cards.json \
  --report .cache/reports/card-compiler-ip-scan.json
```

For DeepScry only, pass its checked-in local-exception file with
`--local-exceptions`. That file is for a confirmed false positive unique to
DeepScry; it cannot redefine whether a title is ordinary English. An entry
duplicated in the global allowlist is a loud error. Card-compiler and
CardScriptsMirror intentionally have no local exception input.

The master policy supports an optional third tab-separated column containing
comma-separated mirror component scopes. A two-column row is a global ordinary
language decision. A scoped row leaves the pattern active and applies only to
`--target card-scripts-mirror` inside the specified executable record components.
It never exempts DeepScry, prose files, or display parameter values. Each row
records why its exact mechanic/API vocabulary is required. The report records
the number of configured component rules and whether mirror scopes were applied.

Scopes include `mirror/types`, `mirror/keyword/<opcode>`, `mirror/svar-label`,
`mirror/svar-value/<identifier>`, `mirror/parameter/<key>`,
`mirror/parameter-key`, and `mirror/record-key`. Keyword scopes name an exact opcode; sentence-shaped legacy opcodes use
`sha256-<digest>` of that exact opcode. Flavor tails stay scanned. Display-capable parameter scopes
are rejected. A sacrifice cost's optional display label stays scanned even when
its type/filter operand has a scoped rule. Unknown scopes and duplicate rules
fail closed. Existing global-policy consumers must select only two-column rows;
scoped mechanics are not ordinary-language exemptions in another repository.

### Why the allowlist is not optional

A card title can be an ordinary English word. An unallowlisted scan can flag
ordinary source language, including terms such as these:

| matched | where it actually appears |
| --- | --- |
| `Clone` | `#[derive(Debug, Clone, ...)]` |
| `Index` | "Index-compiling machinery" |
| `Rust` | "one implementation, no Rust/JS drift" |
| `Mask` | "Mask isolating the version timestamp" |
| `Extract`, `Recover`, `Deliberate` | ordinary verbs in doc comments |
| `Oracle` | "Oracle text", the standard term for a card's rules text |

That last row is the one to remember: **an unallowlisted scan can flag an
ordinary technical disclaimer even when the repository contains no card data.**
A raw hit count is not a measurement until the allowlist is applied. Single-word
titles are included deliberately and reviewed through that allowlist; silently
discarding them would make the headline count depend on which scanner happened
to run.

The scanner reports three independent semantic buckets:

* `full_title` matches complete normalized Scryfall card or face titles;
* `distinctive_title_word` is computed live by tokenizing every title,
  normalizing only grammatical possessive suffixes, subtracting Aspell's fully
  expanded `en_US` dictionary, and then subtracting exact reviewed single-word
  entries from `ip_allowlist.tsv`;
* `full_oracle_text` matches a complete normalized Oracle-text body. It does
  **not** generate Oracle-text n-grams; adding those would be a separate scanner
  policy because it greatly expands both the candidate set and ordinary rules
  vocabulary that requires review.

Counts for patterns, active patterns, and file/pattern hits are broken down by
those buckets in the JSON report. A normalized pattern can belong to more than
one bucket and is counted once in each applicable bucket. The report also
contains the sorted distinctive-word review list plus the Aspell version,
normalized dictionary digest, and candidate digest that produced it.

No generated title vocabulary is checked into this code-only repository. The
Scryfall snapshot, expanded dictionary result, vocabulary, and reports stay in
the gitignored `.cache/` tree. If Aspell or its `en_US` dictionary is absent,
the scan fails loudly instead of silently reverting to a stem dictionary or an
incomplete word list. Internal apostrophes are retained, while synthetic forms
such as `Fixture's`, `Fixture’s`, and `Fixtures'` normalize to their grammatical
base forms without using character-set stripping.

The old README recorded a 23-hit figure without a runnable scanner in this
repository and without the input snapshot and exact command needed to reproduce
it, so that figure has been removed. Publish future counts only with the exact
command, Scryfall cache identity, scanned Git revision, target, and resulting
report.

The scanner's focused tests, including the shared bulk-data parser, run with:

```sh
rust-script --test scripts/scan_scryfall_ip.rs
```

## Continuous integration

Every push to `main` runs formatting, the dependency-free WebAssembly wire
build, builder tests, strict Clippy, and the scanner's and card-text tool's focused
tests. The
scanner and compiler are therefore checked before CardScriptsMirror's nightly
job is permitted to consume the moving `main` revision.

## Mirror production migration

CardScriptsMirror remains the committed anonymous data repository. Its
production programs are moving here additively, one focused, parity-tested
piece at a time; no producer or presentation artifact is removed from the
mirror until a fixed fixture proves byte-identical output. The initial ports
are `scripts/mirror/extract_catalog_ids.rs`, `pack_cardset.rs`,
`make_artpack.rs`, `make_skin_manifest.rs`, and `make_provenance.rs`, sharing
the deterministic CAS helper. `extract_card_skin.rs` and
`make_wotc_test_skin.rs` are also ported; both create only local presentation
output. They write
generated output only to explicitly selected local paths; they do not add card
data, Scryfall downloads, skins, or cardsets to this repository.

`extract_catalog_ids.rs` deliberately accepts a caller-supplied, title-bearing
catalog and emits only one-way digests. The current anonymized DeepScry catalog
is not that input and must fail loudly rather than manufacture a different
identity table. Parity is established against the immutable historical catalog
revision that produced the mirror's checked-in tables; the compiler stores
neither that source catalog nor its generated output.

`extract_card_skin.rs` is proven on a synthetic catalog and synthetic Scryfall
fixture: the original and migrated programs produce byte-identical local JSON.
That proves the portable generator behavior, not reproduction of a historical
mirror artifact; no such skin output is committed and no historical named
fixture is required for this producer.

`generate_body_catalog.rs` is proven through its synthetic card-only generation
path, where the original and migrated scripts produce byte-identical output.
The frozen token-generation success path is intentionally not claimed without
the historical named token source: the imported `token_genesis` guard rejects a
substitute source rather than guessing what that source should contain.

`generate_title_catalog.rs` has the same bounded proof: its focused tests and
synthetic card-only original-versus-migrated output parity establish the
generator contract without claiming historical token output reproduction.
Its test fixtures use synthetic titles so this code-only repository does not
retain card titles while testing title-table structure and determinism.
