//! Versions that hold only what changed since a complete copy (format version 3), in the normal
//! case: restore, list, files, verify. The damaged and hostile ones are in hostile.rs.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use bbrestore::error::Kind;
use bbrestore::vault::VaultHeader;
use bbrestore::verify::{verify, Checked};
use common::*;
use serde_json::json;

const C1: &str = "20260925T150000Z-00000001";
const D2: &str = "20260926T150000Z-00000002";
const D3: &str = "20260927T150000Z-00000003";

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A complete copy and two versions made from it: D2 with an edit, an addition, a deletion, a
/// new mode and time, a link; D3 where files were only deleted (its archive holds no file).
fn vault(version: u8) -> (tempfile::TempDir, PathBuf, TestVault) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let v = TestVault::create(&root.join("dest").join("Documents"), version);
    v.v2_version(C1, &[file("edited.txt", b"before"), file("gone.txt", b"gone"), dir("sub"), file("sub/mode.txt", b"same content"), file("same.txt", b"same")]);
    let mut mode = file_entry("sub/mode.txt", b"same content");
    mode["u"] = json!(true);
    mode["mode"] = json!(0o600);
    mode["m"] = json!(1758900000000i64);
    v.changes_version(D2, C1, &[file("edited.txt", b"after"), link("link", "same.txt"), file("new.txt", b"new"), dir("sub"), Item::Raw(mode), same("same.txt", b"same")]);
    v.changes_version(D3, C1, &[dir("sub"), same("same.txt", b"same")]);
    (tmp, root, v)
}

/// Also under a version 2 header: a sync app can bring back an older vault.bbv.
#[test]
fn a_version_with_only_what_changed_restores() {
    for version in [3u8, 2] {
        let (_tmp, root, v) = vault(version);
        let to = root.join("out");
        let o = run(&["restore", s(&v.dir), "--to", s(&to), "--version", D2]);
        assert_eq!(o.status.code(), Some(0), "v{version}: {}{}", stdout(&o), stderr(&o));
        let d = to.join("Documents");
        for (p, want) in [("edited.txt", "after"), ("new.txt", "new"), ("sub/mode.txt", "same content"), ("same.txt", "same")] {
            assert_eq!(fs::read_to_string(d.join(p)).unwrap(), want, "{p}");
        }
        assert!(!d.join("gone.txt").exists());
        // Time and mode are those of this version, not of the complete copy.
        let md = fs::metadata(d.join("sub/mode.txt")).unwrap();
        assert_eq!(filetime::FileTime::from_last_modification_time(&md).unix_seconds(), 1758900000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(md.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::read_link(d.join("link")).unwrap().to_str().unwrap(), "same.txt");
        }
        assert!(stdout(&o).contains("Files:    4 "), "{}", stdout(&o));
        let to = root.join("out3");
        let o = run(&["restore", s(&v.dir), "--to", s(&to), "--partial"]);
        assert_eq!(o.status.code(), Some(0), "--partial changes nothing when all is there: {}{}", stdout(&o), stderr(&o));
        assert_eq!(fs::read(to.join("Documents/same.txt")).unwrap(), b"same");
        assert!(!to.join("Documents/edited.txt").exists());
    }
}

#[test]
fn list_files_and_verify() {
    let (_tmp, root, v) = vault(3);
    let l = run(&["list", s(&root.join("dest"))]);
    assert_eq!(l.status.code(), Some(0), "{}", stdout(&l));
    let out = stdout(&l);
    assert!(out.contains("Format:    version 3 (encrypted archives, some with only what changed)"), "{out}");
    let line = |id: &str| out.lines().find(|l| l.trim_start().starts_with(id)).unwrap_or_else(|| panic!("no {id} in {out}"));
    for id in [D2, D3] {
        assert!(line(id).ends_with(&format!("  (only what changed since {C1})")), "{out}");
    }
    assert!(!line(C1).contains('('), "{out}");

    let f = run(&["files", s(&v.dir), "--version", D2]);
    let out = stdout(&f);
    assert_eq!(f.status.code(), Some(0), "{out}");
    assert!(out.contains("Documents/same.txt\n") && out.contains("Documents/edited.txt\n") && !out.contains("gone.txt") && !out.contains("not stored"), "{out}");
    assert!(out.contains("4 files (24 B), 2 folders, 1 link"), "{out}");

    let a = run(&["verify", s(&v.dir), "--all"]);
    let out = stdout(&a);
    assert_eq!(a.status.code(), Some(0), "{out}");
    let ok: Vec<&str> = out.lines().filter(|l| l.contains("OK:")).collect();
    assert!(ok.len() == 3 && ok[0].contains("OK: 1 file (4 B)") && ok[1].contains("OK: 4 files (24 B)") && ok[2].contains("OK: 4 files (26 B)"), "{out}");
    let o = run(&["verify", s(&v.dir), "--partial"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("--partial does not apply to \"verify\""), "{}", stderr(&o));
    let h = run(&["help", "restore"]);
    assert!(stdout(&h).contains("[--partial]") && stdout(&h).replace('\n', " ").contains("restore what is in the folder when part of the version is missing"), "{}", stdout(&h));
}

/// Verifying every version reads each complete copy once, and what is wrong in it is told for
/// every version that needs it. A damaged file that a version does not use still counts, since
/// the complete copy is read in full.
#[test]
fn verify_all_reads_each_complete_copy_once() {
    let (_tmp, _root, v) = vault(3);
    let h = VaultHeader::read(&v.dir).unwrap();
    let keys = h.unlock(PASS).unwrap();
    let all = || {
        let mut checked = Checked::default();
        let reports: Vec<_> = [D3, D2, C1].iter().map(|id| verify(&h, &keys, &h.read_index(&keys, id, true).unwrap(), false, &mut checked)).collect();
        (checked.archives_read, reports)
    };
    let (read, reports) = all();
    assert_eq!(read, 3, "D3, the complete copy, D2, and not the complete copy again");
    assert!(reports.iter().all(|r| r.problems.is_empty()), "{reports:?}");
    assert_eq!(reports.iter().map(|r| r.files).collect::<Vec<_>>(), [1, 4, 4]);

    // The same archive bytes, but the index of the complete copy states another hash for gone.txt.
    let mut idx = v.v2_version(C1, &[file("edited.txt", b"before"), file("gone.txt", b"gone"), dir("sub"), file("sub/mode.txt", b"same content"), file("same.txt", b"same")]);
    idx["entries"][2]["h"] = json!("ab".repeat(32));
    v.write_index(C1, &idx, true);
    let (read, reports) = all();
    assert_eq!(read, 3);
    for (r, prefix) in reports.iter().zip([format!("The complete copy {C1}: "), format!("The complete copy {C1}: "), String::new()]) {
        assert_eq!(r.problems, [format!("{prefix}Documents/gone.txt: its stored content does not match its SHA-256")]);
    }
    assert_eq!(reports.iter().map(|r| r.files).collect::<Vec<_>>(), [1, 4, 3]);
    let o = run(&["verify", s(&v.dir), "--all"]);
    assert_eq!(o.status.code(), Some(5), "{}", stdout(&o));
}

/// Only single files are backed up and none was stored: the archive is just the two zero blocks.
#[test]
fn an_archive_without_any_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let v = TestVault::create(&tmp.path().join("dest").join("Documents"), 3);
    let mut tar = TarW::default();
    tar.file("r0/one.txt", b"one");
    v.v2_raw(C1, vec![file_entry("one.txt", b"one")], encrypt(&v.k_data, 3, true, 16, [3; 24], &zstd(&tar.finish())));
    let mut e = file_entry("one.txt", b"one");
    e["u"] = json!(true);
    v.changes_raw(D2, v.base_of(C1), vec![e], encrypt(&v.k_data, 3, true, 16, [4; 24], &zstd(&TarW::default().finish())));
    let o = run(&["verify", s(&v.dir)]);
    assert_eq!(o.status.code(), Some(0), "{}{}", stdout(&o), stderr(&o));
    let to = tmp.path().join("out");
    let o = run(&["restore", s(&v.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(0), "{}{}", stdout(&o), stderr(&o));
    assert_eq!(fs::read(to.join("Documents/one.txt")).unwrap(), b"one");
    // A changes index is refused when it is asked to be another version's.
    let h = VaultHeader::read(&v.dir).unwrap();
    let keys = h.unlock(PASS).unwrap();
    fs::copy(v.index_dir().join(format!("{D2}.bbs")), v.index_dir().join(format!("{D3}.bbs"))).unwrap();
    assert_eq!(h.read_index(&keys, D3, false).unwrap_err().kind, Kind::Corrupt);
}
