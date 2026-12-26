//! The files a release is made from agree with each other.

use std::fs;
use std::path::Path;

fn read(name: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap().replace("\r\n", "\n")
}

#[test]
fn the_release_workflow_pins_its_rust_version() {
    let y = read(".github/workflows/release.yml");
    let v = y.lines().find_map(|l| l.trim().strip_prefix("RUST_VERSION: ")).expect("RUST_VERSION in the workflow").trim_matches('\'');
    let n: Vec<u32> = v.split('.').map(|p| p.parse().expect("an exact version")).collect();
    assert!(n.len() == 3 && (n[0], n[1]) >= (1, 85), "{v}");
    let calls: Vec<&str> = y.lines().map(str::trim).filter(|l| l.starts_with("rustup toolchain") || l.starts_with("rustup default")).collect();
    assert!(calls.len() == 2 && calls.iter().all(|l| l.contains("\"$RUST_VERSION\"")), "{calls:?}");
}

#[test]
fn the_changelog_and_the_readme_name_this_version() {
    let v = env!("CARGO_PKG_VERSION");
    let log = read("CHANGELOG.md");
    let newest = log.lines().find(|l| l.starts_with("## ")).unwrap();
    assert!(newest.starts_with(&format!("## {v} (")), "{newest}");
    let readme = read("README.md");
    for part in readme.split("backupbase-restore-").skip(1).filter(|p| p.starts_with(|c: char| c.is_ascii_digit())) {
        assert!(part.starts_with(&format!("{v}-")), "README.md names another version: {}", part.lines().next().unwrap());
    }
}

/// The repository has immutable releases, so the workflow must leave a draft: the signatures
/// are added to it before it is published.
#[test]
fn the_release_workflow_leaves_a_draft() {
    let y = read(".github/workflows/release.yml");
    assert_eq!(y.matches("gh release create").count(), 1);
    assert!(y.contains("--verify-tag --draft \\\n"), "the release is created as a draft");
    assert!(!y.contains("--draft=false") && !y.contains("gh release edit"), "the workflow must not publish it");
    for name in ["SHA256SUMS.minisig", "SHA256SUMS.mldsa87.sig"] {
        assert!(y.contains(name), "the release notes name {name}");
    }
}

/// The attestation command names the workflow and the tag, not only the repository.
#[test]
fn the_attestation_command_is_pinned() {
    let tag = format!("--signer-workflow backupbase/recovery/.github/workflows/release.yml --source-ref refs/tags/v{}\n", env!("CARGO_PKG_VERSION"));
    assert!(read("README.md").contains(&tag), "README.md: {tag}");
    assert!(read(".github/workflows/release.yml").contains("--signer-workflow $GITHUB_REPOSITORY/.github/workflows/release.yml --source-ref $GITHUB_REF "));
}

/// The README states the SHA-256 of the ML-DSA-87 key file, and the file is one such key.
#[test]
fn the_second_public_key() {
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let pem = read("backupbase-release-mldsa87.pem");
    let sha: String = Sha256::digest(pem.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert!(read("README.md").contains(&sha), "{sha}");
    let b64: String = pem.strip_prefix("-----BEGIN PUBLIC KEY-----\n").and_then(|p| p.strip_suffix("-----END PUBLIC KEY-----\n")).unwrap().split('\n').collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
    // 22 bytes of header with the algorithm (2.16.840.1.101.3.4.3.19), then the raw 2592 bytes.
    assert!(der.len() == 22 + 2592 && der[6..17] == [6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19], "{:02x?}", &der[..22]);
}

/// The crate says which versions of the format it reads, and FORMAT.md describes them.
#[test]
fn the_description_names_the_versions_of_the_format() {
    assert!(env!("CARGO_PKG_DESCRIPTION").ends_with("(vault format versions 1, 2 and 3)"));
    let f = read("FORMAT.md");
    assert!(f.contains("\n# Backup Base vault format (versions 1, 2 and 3)\n"));
    assert!(f.contains("\n## Format v3: versions that hold only what changed\n"));
}

/// The texts say what the tool does. What it does is tested in tests/hostile.rs
/// (damage_in_the_middle_of_the_complete_copy, a_missing_complete_copy,
/// an_index_of_another_version_is_refused, a_path_listed_twice,
/// two_different_entries_of_one_path_keep_both_files) and in src/restore.rs and src/tar.rs (read errors,
/// failed writes).
#[test]
fn the_texts_say_what_the_tool_does() {
    let says = |name: &str, text: &str| {
        let all = read(name).split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(all.contains(text), "{name} does not say: {text}");
    };
    for name in ["README.md", "CHANGELOG.md", "src/main.rs"] {
        says(name, "Damage inside an archive is found only while it is read: the files before it are restored, the rest is listed, and the exit code is 5.");
    }
    says("README.md", "`--partial` was needed because part of the version was missing, damaged or not readable");
    says("CHANGELOG.md", "An index in `archives` whose `snapshot_id` is missing or is not its file name is refused as damaged (exit code 5).");
    says("CHANGELOG.md", "A read error part way through an archive (a disk or network problem) is reported as \"could not be read\", and `restore` then ends with exit code 1.");
    says("CHANGELOG.md", "the archive is no longer reported as damaged at the next file");
    says("CHANGELOG.md", "When a version that holds only what changed lists a file of its complete copy twice (same path, size and content), the file is restored and counted once, and this is not reported as damage. Any other two files listed under one path are both restored, one of them under another name.");
    says("FORMAT.md", "and so does the published recovery tool from 0.2.0, for indexes in `archives/`.");
}

/// The places where FORMAT.md differs from the app's own copy of the format document, in order:
/// the text right before the place, and what FORMAT.md says there (often nothing).
const KNOWN_PLACES: [(&str, &str); 9] = [
    ("Change it only by adding a new `version` and keeping the reader for old ones.", ""),
    ("- **Version 2, archive layout** (app 1.1.0 and later", ""),
    ("\nReader error codes (", "the names the app uses"),
    ("## Format v2: one archive per run\n\nVersion 2", ""),
    ("instead of thousands of small ones", ""),
    ("because by default every archive is a complete copy (", "7"),
    ("path validation, Original-location guard (", "see \"Restore\" above"),
    ("### Known-answer vectors\n\n", "`tests/fixtures/vault-test-vectors.json` (the vectors published with this format)"),
    (
        "(tar stream, stored zstd bytes, encrypted file) and its index. ",
        "The app checks them with its own engine and with a separate Node.js implementation; backupbase-restore checks them in `tests/vectors.rs`.",
    ),
];

/// FORMAT.md is the app's docs/VAULT-FORMAT.md without what only the app's developers need.
/// Everything else is the same text. The other document is not part of the public repository, so
/// there only the places themselves are checked.
#[test]
fn the_two_format_documents_differ_only_in_the_known_places() {
    let ours = read("FORMAT.md");
    for private in ["DECISIONS", "docs/", "app/"] {
        assert!(!ours.contains(private), "FORMAT.md: {private}");
    }
    let (first, ours) = ours.split_once("\n\n").unwrap();
    assert!(first.starts_with("<!-- ") && first.ends_with(" -->") && !first.contains('\n'), "{first}");

    // The text between the known places.
    let mut same = Vec::new();
    let mut rest = ours;
    for (before, here) in KNOWN_PLACES {
        let end = rest.find(before).unwrap_or_else(|| panic!("FORMAT.md: {before:?} is not there")) + before.len();
        same.push(&rest[..end]);
        rest = rest[end..].strip_prefix(here).unwrap_or_else(|| panic!("FORMAT.md: after {before:?} comes {:?}", start(&rest[end..])));
    }
    same.push(rest);

    let product = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let path = product.join("docs/VAULT-FORMAT.md");
    if !path.exists() {
        assert!(!product.join("app/core").exists(), "docs/VAULT-FORMAT.md is missing");
        return;
    }
    let theirs = fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    let mut rest = theirs.as_str();
    for (i, part) in same.iter().enumerate() {
        if i > 0 {
            // What the app's document says at this place: within one line, and about the app.
            let line = rest.split('\n').next().unwrap();
            let next = start(part);
            let more = if next.is_empty() { line.len() } else { line.find(next).unwrap_or(line.len()) };
            let extra = &line[..more];
            assert!(
                ["DECISIONS #", "docs/", "app/", "Settings.", "170,000 files"].iter().any(|w| extra.contains(w)),
                "VAULT-FORMAT.md, place {i}: {extra:?}"
            );
            rest = &rest[more..];
        }
        if !rest.starts_with(part) {
            let n = part.bytes().zip(rest.bytes()).take_while(|(a, b)| a == b).count();
            let around = |s: &str| String::from_utf8_lossy(&s.as_bytes()[n.saturating_sub(60)..s.len().min(n + 60)]).into_owned();
            panic!("the documents differ outside the known places:\n  FORMAT.md:       {:?}\n  VAULT-FORMAT.md: {:?}", around(part), around(rest));
        }
        rest = &rest[part.len()..];
    }
    assert!(rest.is_empty(), "VAULT-FORMAT.md goes on: {:?}", start(rest));
}

/// The first 30 characters of a text, but no further than its line.
fn start(s: &str) -> &str {
    let line = s.split('\n').next().unwrap();
    line.char_indices().nth(30).map_or(line, |(i, _)| &line[..i])
}
