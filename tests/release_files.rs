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
