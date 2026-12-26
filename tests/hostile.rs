//! Damaged and hostile vaults: every case ends in a clean message and the right exit code,
//! and nothing is ever written outside the target folder.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use bbrestore::error::Kind;
use bbrestore::vault::VaultHeader;
use common::*;
use serde_json::json;

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(len + 8);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Every path under `root` (relative, `/`-separated).
fn tree(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn rec(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for d in rd.flatten() {
            let p = d.path();
            out.push(p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
            if d.file_type().unwrap().is_dir() {
                rec(root, &p, out);
            }
        }
    }
    rec(root, root, &mut out);
    out.sort();
    out
}

struct Case {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    vault: TestVault,
}

fn case(version: u8) -> Case {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let vault = TestVault::create(&root.join("dest").join("Documents"), version);
    Case { _tmp: tmp, root, vault }
}

const ID1: &str = "20260925T150000Z-00000001";
const ID2: &str = "20260926T150000Z-00000002";

#[test]
fn traversal_and_absolute_paths_are_refused() {
    for version in [1u8, 2] {
        let c = case(version);
        let items = [file("../evil.txt", b"evil"), file("a/../../evil2.txt", b"evil"), dir("ok"), file("ok/./x.txt", b"evil"), file("ok/good.txt", b"good")];
        if version == 1 {
            c.vault.v1_version(ID1, &items);
        } else {
            c.vault.v2_version(ID1, &items);
        }
        let to = c.root.join("restore").join("here");
        let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
        assert_eq!(o.status.code(), Some(6), "v{version}: {}{}", stdout(&o), stderr(&o));
        let out = stdout(&o);
        assert!(out.contains("../evil.txt: not restored, its path is not a safe relative path"), "{out}");
        assert!(out.contains("ok/./x.txt: not restored"), "{out}");
        assert_eq!(tree(&c.root.join("restore")), vec!["here", "here/Documents", "here/Documents/ok", "here/Documents/ok/good.txt"], "v{version}");
        assert!(!c.root.join("evil.txt").exists() && !c.root.join("restore/evil.txt").exists() && !c.root.join("restore/evil2.txt").exists());
    }
}

#[test]
fn absolute_entry_path_is_refused() {
    let c = case(1);
    let (h, b) = c.vault.write_blob(b"abs");
    c.vault.v1_version(ID1, &[Item::Raw(json!({"r":0,"p":"/tmp/abs.txt","k":"f","s":3,"m":0,"h":h,"b":b})), file("fine.txt", b"fine")]);
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(6), "{}", stdout(&o));
    assert!(stdout(&o).contains("Documents//tmp/abs.txt: not restored"), "{}", stdout(&o));
    assert_eq!(tree(&to), vec!["Documents", "Documents/fine.txt"]);
}

#[cfg(unix)]
#[test]
fn links_are_created_last_and_only_inside_the_target() {
    for version in [1u8, 2] {
        let c = case(version);
        let items = [
            dir("sub"),
            link("sub/inside", "../top.txt"),
            link("sub/outside", "../../../etc/passwd"),
            link("sub/absolute", "/etc/passwd"),
            // A link and then a file "through" it: the file lands in a real folder.
            link("tricky", "sub"),
            file("tricky/f.txt", b"f"),
            file("top.txt", b"top"),
        ];
        if version == 1 {
            c.vault.v1_version(ID1, &items);
        } else {
            c.vault.v2_version(ID1, &items);
        }
        let to = c.root.join("out");
        let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
        assert_eq!(o.status.code(), Some(0), "v{version}: {}{}", stdout(&o), stderr(&o));
        let out = stdout(&o);
        assert!(out.contains("Documents/sub/outside: it points outside the restore folder (../../../etc/passwd)"), "{out}");
        assert!(out.contains("Documents/sub/absolute: it points outside the restore folder (/etc/passwd)"), "{out}");
        assert!(out.contains("Documents/tricky  saved as  tricky (restored)"), "{out}");
        let d = to.join("Documents");
        assert_eq!(fs::read(d.join("sub/inside")).unwrap(), b"top");
        assert!(fs::symlink_metadata(d.join("tricky")).unwrap().is_dir());
        assert_eq!(fs::read(d.join("tricky/f.txt")).unwrap(), b"f");
        assert_eq!(fs::read_link(d.join("tricky (restored)")).unwrap().to_str().unwrap(), "sub");
        assert!(fs::symlink_metadata(d.join("sub/outside")).is_err());
    }
}

#[test]
fn not_stored_and_incomplete_entries_are_reported() {
    let c = case(2);
    c.vault.v2_version(
        ID1,
        &[
            file("a.txt", b"aaa"),
            Item::Raw(json!({"r":0,"p":"locked.xlsx","k":"f","s":10,"m":1758812401000i64,"mode":420})),
            file("z.txt", b"zzz"),
        ],
    );
    // Mark z.txt as possibly incomplete: rewrite the index with "c": true.
    let v = {
        let mut tar = TarW::default();
        tar.dir("r0/");
        tar.file("r0/a.txt", b"aaa");
        tar.file("r0/z.txt", b"zzz");
        let archive = encrypt(&c.vault.k_data, 3, true, 16, [3; 24], &zstd(&tar.finish()));
        let entries = vec![
            json!({"r":0,"p":"","k":"d","m":1758812400000i64,"mode":493}),
            json!({"r":0,"p":"a.txt","k":"f","s":3,"m":1758812401000i64,"mode":420,"h":bbrestore::crypto::hex(&bbrestore::crypto::sha256(b"aaa"))}),
            json!({"r":0,"p":"locked.xlsx","k":"f","s":10,"m":1758812401000i64,"mode":420}),
            json!({"r":0,"p":"z.txt","k":"f","s":3,"m":1758812401000i64,"mode":420,"c":true,"h":bbrestore::crypto::hex(&bbrestore::crypto::sha256(b"zzz"))}),
        ];
        c.vault.v2_raw(ID1, entries, archive)
    };
    assert_eq!(v["entries"].as_array().unwrap().len(), 4);
    let files = run(&["files", s(&c.vault.dir)]);
    let out = stdout(&files);
    assert!(out.contains("Documents/locked.xlsx  [not stored in this version]") && out.contains("Documents/z.txt  [may be incomplete]"), "{out}");
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("1 file was not restored because this version lists it without content") && out.contains("  Documents/locked.xlsx"), "{out}");
    assert!(out.contains("1 file was restored, but may be incomplete") && out.contains("  Documents/z.txt"), "{out}");
    assert_eq!(tree(&to), vec!["Documents", "Documents/a.txt", "Documents/z.txt"]);
    let ver = run(&["verify", s(&c.vault.dir)]);
    assert!(ver.status.success(), "{}", stdout(&ver));
    assert!(stdout(&ver).contains("Note: 1 file is listed without content"));
}

#[test]
fn damaged_archive_restores_what_comes_before_the_damage() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a-first.txt", b"first"), file("b-big.bin", &noise(300_000, 1)), file("c-last.txt", b"last")]);
    let bba = c.vault.index_dir().join(format!("{ID1}.bba"));
    let mut bytes = fs::read(&bba).unwrap();
    let n = bytes.len();
    bytes[n - 40] ^= 0x55; // inside the final segment
    fs::write(&bba, &bytes).unwrap();
    let ver = run(&["verify", s(&c.vault.dir)]);
    assert_eq!(ver.status.code(), Some(5), "{}", stdout(&ver));
    assert!(stdout(&ver).contains("is damaged at"), "{}", stdout(&ver));
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(5), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("Damage: The archive") && out.contains("Documents/c-last.txt: not restored"), "{out}");
    assert_eq!(fs::read(to.join("Documents/a-first.txt")).unwrap(), b"first");
    assert!(!to.join("Documents/c-last.txt").exists());
    // No temp files left behind.
    assert!(tree(&to).iter().all(|p| !p.contains(".bbrestore-")), "{:?}", tree(&to));
}

#[test]
fn archive_checks_end_size_and_hash() {
    let c = case(2);
    let mut tar = TarW::default();
    tar.dir("r0/");
    tar.file("r0/a.txt", b"aaa");
    let mut t = tar.finish();
    t.extend_from_slice(&[0u8; 512]); // data after the two end blocks
    let archive = encrypt(&c.vault.k_data, 3, true, 16, [3; 24], &zstd(&t));
    let entries = vec![json!({"r":0,"p":"","k":"d","m":0,"mode":493}), json!({"r":0,"p":"a.txt","k":"f","s":3,"m":0,"mode":420,"h":bbrestore::crypto::hex(&bbrestore::crypto::sha256(b"aaa"))})];
    c.vault.v2_raw(ID1, entries, archive);
    let ver = run(&["verify", s(&c.vault.dir)]);
    assert_eq!(ver.status.code(), Some(5));
    assert!(stdout(&ver).contains("data after its end"), "{}", stdout(&ver));
    // Restoring stops after the last file it needs, so it succeeds (every file is still checked).
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.root.join("out"))]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
}

#[test]
fn zstd_window_over_the_limit_is_refused() {
    let c = case(2);
    // A frame asking for a 2^25 byte window (the limit is 2^24), then an empty last block.
    let frame = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 15 << 3, 0x01, 0x00, 0x00];
    let archive = encrypt(&c.vault.k_data, 3, true, 16, [3; 24], &frame);
    let entries = vec![json!({"r":0,"p":"","k":"d","m":0,"mode":493}), json!({"r":0,"p":"a.txt","k":"f","s":3,"m":0,"mode":420,"h":bbrestore::crypto::hex(&bbrestore::crypto::sha256(b"aaa"))})];
    c.vault.v2_raw(ID1, entries, archive);
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.root.join("out"))]);
    assert_eq!(o.status.code(), Some(5), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("compressed data is damaged"), "{}", stdout(&o));
}

#[test]
fn oversized_index_is_refused() {
    let c = case(1);
    c.vault.v1_version(ID1, &[file("a.txt", b"a")]);
    // Newer version: a tiny .bbs that decompresses past 64 MB + 256 x its size.
    let pad = " ".repeat(70 << 20);
    let v = json!({"v":1,"vault_id":c.vault.id,"snapshot_id":ID2,"roots":[{"id":0,"path":"/x","name":"Documents"}],"entries":[],"pad":pad});
    c.vault.write_index(ID2, &v, true);
    let h = VaultHeader::read(&c.vault.dir).unwrap();
    let keys = h.unlock(PASS).unwrap();
    let e = h.read_index(&keys, ID2, false).unwrap_err();
    assert_eq!(e.kind, Kind::Corrupt, "{}", e.message);
    assert!(e.message.contains("larger than this reader allows"), "{}", e.message);
    // "latest" passes over it to the version before, warns, and ends with exit code 5.
    let o = run(&["files", s(&c.vault.dir)]);
    assert_eq!(o.status.code(), Some(5));
    assert!(stderr(&o).contains(&format!("Warning: version {ID2} could not be read")), "{}", stderr(&o));
    assert!(stdout(&o).contains(ID1));
    let l = run(&["list", s(&c.vault.dir)]);
    assert_eq!(l.status.code(), Some(5), "{}", stdout(&l));
    assert!(stdout(&l).contains("Ignored:   1 file") && stdout(&l).contains(&format!("{ID2}.bbs")), "{}", stdout(&l));
}

#[test]
fn headers_that_are_wrong_or_newer() {
    let c = case(1);
    c.vault.v1_version(ID1, &[file("a.txt", b"a")]);
    let path = c.vault.dir.join("vault.bbv");
    let orig: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let check = |edit: &dyn Fn(&mut serde_json::Value), code: i32, text: &str| {
        let mut v = orig.clone();
        edit(&mut v);
        fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        let o = run(&["files", s(&c.vault.dir)]);
        assert_eq!(o.status.code(), Some(code), "{text}: {}", stderr(&o));
        assert!(stderr(&o).contains(text), "{text}: {}", stderr(&o));
    };
    check(&|v| v["version"] = json!(4), 4, "newer version of Backup Base");
    check(&|v| { v["version"] = json!(4); v["layout"] = json!("archive") }, 4, "newer version of Backup Base");
    check(&|v| v["version"] = json!(3), 5, "a version 3 header without a layout");
    check(&|v| { v["version"] = json!(3); v["layout"] = json!("changes") }, 4, "newer version");
    check(&|v| v["version"] = json!(2), 5, "a version 2 header without a layout");
    check(&|v| v["layout"] = json!("files2"), 5, "unknown layout");
    check(&|v| { v["version"] = json!(2); v["layout"] = json!("blocks") }, 4, "newer version");
    check(&|v| v["kdf"]["m_kib"] = json!(2_000_000), 5, "outside the allowed bounds");
    check(&|v| v["kdf"]["alg"] = json!("scrypt"), 4, "newer version");
    check(&|v| v["kdf"]["salt"] = json!("AAAA"), 5, "shorter than 8 bytes");
    check(&|v| v["wrapped_key"]["ct"] = json!("AAAA"), 5, "not 48 bytes");
    check(&|v| v["vault_id"] = json!("not-a-uuid"), 5, "not a UUID");
    check(&|v| v["format"] = json!("other"), 4, "is not a Backup Base backup folder");
    fs::write(&path, b"not json").unwrap();
    let o = run(&["files", s(&c.vault.dir)]);
    assert_eq!(o.status.code(), Some(4));
    fs::write(&path, serde_json::to_vec(&orig).unwrap()).unwrap();
    let o = run_with(&["files", s(&c.vault.dir)], "wrong");
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("The passcode does not open the backup \"Documents\"."));
    let o = run(&["files", s(&c.root)]);
    assert_eq!(o.status.code(), Some(0), "a folder holding one backup: {}", stderr(&o));
    let o = run(&["files", s(&c.root.join("nothing-here"))]);
    assert_eq!(o.status.code(), Some(4));
}

#[test]
fn v1_missing_and_tampered_blobs() {
    let c = case(1);
    c.vault.v1_version(ID1, &[file("a.txt", b"first file with some text in it, over 64 bytes long to be compressed"), file("b.txt", b"second"), file("c.txt", b"third")]);
    let blob = |data: &[u8]| {
        let id = bbrestore::crypto::blob_id(&c.vault.k_name, &bbrestore::crypto::sha256(data));
        c.vault.dir.join("data").join(&id[..2]).join(format!("{id}.bbk"))
    };
    fs::remove_file(blob(b"second")).unwrap();
    let p = blob(b"third");
    let mut bytes = fs::read(&p).unwrap();
    bytes[33] ^= 1;
    fs::write(&p, bytes).unwrap();
    let ver = run(&["verify", s(&c.vault.dir)]);
    assert_eq!(ver.status.code(), Some(5));
    let out = stdout(&ver);
    assert!(out.contains("Documents/b.txt: its stored file is missing") && out.contains("Documents/c.txt: the stored file") && out.contains("damaged"), "{out}");
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(5));
    assert_eq!(tree(&to), vec!["Documents", "Documents/a.txt"]);
}

#[test]
fn target_rules() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"new"), file("b.txt", b"same")]);
    let to = c.root.join("out");
    fs::create_dir_all(to.join("Documents")).unwrap();
    fs::write(to.join("Documents/a.txt"), b"old").unwrap();
    fs::write(to.join("Documents/b.txt"), b"same").unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("is not empty"));
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), b"old");
    assert_eq!(fs::read(to.join("Documents/a (restored).txt")).unwrap(), b"new");
    assert!(!to.join("Documents/b (restored).txt").exists());
    assert!(stdout(&o).contains("Already there with the same content: 1 file"));
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    assert!(o.status.success());
    assert_eq!(fs::read(to.join("Documents/a (restored 2).txt")).unwrap(), b"new");
    // Never into the backup folder itself.
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.vault.dir.join("x"))]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("outside the backup folder"));
    // A file where the target folder should be.
    fs::write(c.root.join("file"), b"x").unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.root.join("file"))]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn a_file_in_the_way_of_a_folder() {
    let c = case(2);
    c.vault.v2_version(ID1, &[dir("sub"), file("sub/a.txt", b"a"), file("top.txt", b"t")]);
    let to = c.root.join("out");
    fs::create_dir_all(to.join("Documents")).unwrap();
    fs::write(to.join("Documents/sub"), b"in the way").unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    assert_eq!(o.status.code(), Some(6), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("Documents/sub: the folder could not be created") && out.contains("1 item inside folders that could not be restored was skipped"), "{out}");
    assert_eq!(fs::read(to.join("Documents/top.txt")).unwrap(), b"t");
}

#[test]
fn paths_versions_and_passcode_files() {
    let c = case(2);
    c.vault.v2_version(ID1, &[dir("Café"), file("Café/menu.txt", b"old"), file("other.txt", b"o")]);
    c.vault.v2_version(ID2, &[dir("Café"), file("Café/menu.txt", b"new"), file("other.txt", b"o")]);
    // NFD spelling of the path matches the NFC name in the index.
    let nfd = "Documents/Cafe\u{301}";
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--path", nfd, "--version", "20260925"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert_eq!(tree(&to), vec!["Documents", "Documents/Café", "Documents/Café/menu.txt"]);
    assert_eq!(fs::read(to.join("Documents/Café/menu.txt")).unwrap(), b"old");
    // Passcode file with a byte order mark and a Windows line ending; BB_PASSCODE unset.
    let pf = c.root.join("pass.txt");
    fs::write(&pf, format!("\u{feff}{PASS}\r\n")).unwrap();
    let o = std::process::Command::new(bin()).args(["files", s(&c.vault.dir), "--passcode-file", s(&pf), "--path", "Documents/Café/menu.txt"]).env_remove("BB_PASSCODE").output().unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains(ID2));
    let o = run(&["files", s(&c.vault.dir), "--version", "2026"]);
    assert_eq!(o.status.code(), Some(2), "ambiguous");
    let o = run(&["files", s(&c.vault.dir), "--version", "20270101T000000Z-00000000"]);
    assert_eq!(o.status.code(), Some(4));
    let o = run(&["verify", s(&c.vault.dir), "--all"]);
    assert!(o.status.success(), "{}", stdout(&o));
    assert_eq!(stdout(&o).matches("OK: 2 files").count(), 2);
    let o = run(&["restore", s(&c.vault.dir)]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&["frobnicate"]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&["verify", s(&c.vault.dir), "--keep-both"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn missing_archive() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    fs::remove_file(c.vault.index_dir().join(format!("{ID1}.bba"))).unwrap();
    let l = run(&["list", s(&c.vault.dir)]);
    assert!(stdout(&l).contains("(archive missing)"), "{}", stdout(&l));
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert_eq!(o.status.code(), Some(4));
    assert!(stderr(&o).contains("is not in the backup folder. If the folder is still syncing"), "{}", stderr(&o));
    assert!(!to.exists(), "nothing is created before the archive is found");
    let v = run(&["verify", s(&c.vault.dir)]);
    assert_eq!(v.status.code(), Some(5));
}

/// The newest index has arrived but its archive has not (the folder is still syncing): nothing
/// is restored, and the message names the newest older version that can be restored now.
#[test]
fn missing_archive_names_the_older_version_to_use() {
    const ID3: &str = "20260927T150000Z-00000003";
    let c = case(2);
    for id in [ID1, ID2, ID3] {
        c.vault.v2_version(id, &[file("a.txt", id.as_bytes())]);
    }
    let bba = |id: &str| c.vault.index_dir().join(format!("{id}.bba"));
    fs::remove_file(bba(ID3)).unwrap();
    let to = c.root.join("out");
    let restore = || run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    let o = restore();
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(stderr(&o).contains("still syncing") && stderr(&o).contains(&format!("from 2026-09-26 15:00:00 UTC, can be restored now: add --version {ID2}")), "{}", stderr(&o));
    // One that is only partly there is not offered.
    let part = fs::read(bba(ID2)).unwrap();
    fs::write(bba(ID2), &part[..part.len() - 1]).unwrap();
    let o = restore();
    assert_eq!(o.status.code(), Some(4));
    assert!(stderr(&o).contains(&format!("add --version {ID1}")), "{}", stderr(&o));
    assert!(!to.exists());
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--version", ID1]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), ID1.as_bytes());
    fs::remove_file(bba(ID1)).unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.root.join("out2"))]);
    assert_eq!(o.status.code(), Some(4));
    assert!(stderr(&o).contains("No older version in the folder can be restored now.") && !stderr(&o).contains("--version"), "{}", stderr(&o));
}

/// An index in a newer format is refused with the app version to use, never read as damage and
/// never guessed at, even when nothing else in it parses.
#[test]
fn a_newer_index_is_refused_and_names_the_app() {
    for version in [1u8, 2, 3] {
        let c = case(version);
        let items = [file("a.txt", b"a")];
        if version == 1 {
            c.vault.v1_version(ID1, &items);
        } else {
            c.vault.v2_version(ID1, &items);
        }
        let device = json!({"name":"Mac","os":"macos","app_version":"3.4.0"});
        let base = json!({"v":3,"vault_id":c.vault.id,"snapshot_id":ID2,"device":device,"roots":[{"id":0,"path":"/x","name":"x"}],"entries":[]});
        let mut unknown_kind = base.clone();
        unknown_kind["entries"] = json!([{"r":0,"p":"a","k":"z"}]);
        let mut other_shape = base.clone();
        other_shape["roots"] = json!({"0":"/x"});
        other_shape["entries"] = json!("elsewhere");
        for v in [base, unknown_kind, other_shape] {
            c.vault.write_index(ID2, &v, true);
            let to = c.root.join("out");
            for args in [vec!["restore", s(&c.vault.dir), "--to", s(&to)], vec!["files", s(&c.vault.dir)], vec!["verify", s(&c.vault.dir)]] {
                let o = run(&args);
                assert_eq!(o.status.code(), Some(4), "v{version} {args:?}: {}{}", stdout(&o), stderr(&o));
                assert!(stderr(&o).contains(&format!("Version {ID2} was made by Backup Base 3.4.0")) && stderr(&o).contains("Restore it with Backup Base 3.4.0 or later"), "{}", stderr(&o));
            }
            assert!(!to.exists());
            for args in [vec!["list", s(&c.vault.dir)], vec!["verify", s(&c.vault.dir), "--all"]] {
                let o = run(&args);
                assert_eq!(o.status.code(), Some(4), "v{version} {args:?}: {}", stdout(&o));
                assert!(stdout(&o).contains("made by Backup Base 3.4.0"), "{}", stdout(&o));
            }
        }
        // The versions before it still restore.
        let o = run(&["restore", s(&c.vault.dir), "--to", s(&c.root.join("old")), "--version", ID1]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    }
}

#[test]
fn an_index_of_another_backup_is_refused() {
    let c = case(1);
    c.vault.v1_version(ID1, &[file("a.txt", b"a")]);
    for vault_id in [json!("99999999-2222-4333-8444-555555555555"), json!(null)] {
        let v = json!({"v":1,"vault_id":vault_id,"snapshot_id":ID2,"roots":[{"id":0,"path":"/x","name":"x"}],"entries":[]});
        c.vault.write_index(ID2, &v, true);
        let o = run(&["files", s(&c.vault.dir), "--version", ID2]);
        assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
        assert!(stderr(&o).contains("it belongs to another backup"), "{}", stderr(&o));
        // The latest version is then the newest one of this backup, with a warning.
        let o = run(&["files", s(&c.vault.dir)]);
        assert_eq!(o.status.code(), Some(5));
        assert!(stdout(&o).contains(ID1), "{}", stdout(&o));
    }
}

/// Names below a root follow the app's rule (pathsafe.rs has the table for both systems).
/// In a backup that only has complete copies too, an index under the name of another version is
/// damage (from 0.2.0).
#[test]
fn an_index_of_another_version_is_refused() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    fs::copy(c.bbs(ID1), c.bbs(ID2)).unwrap();
    fs::copy(c.bba(ID1), c.bba(ID2)).unwrap();
    c.refused(&["--version", ID2], 5, &["it is the index of another version"]);
    let (code, out, _) = c.restore(&["--version", ID1]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn names_like_a_drive_letter_or_with_a_leading_backslash() {
    let c = case(1);
    c.vault.v1_version(ID1, &[file("W:E report.xlsx", b"x"), file("\\x", b"y"), file("fine.txt", b"fine")]);
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    if cfg!(windows) {
        assert_eq!(o.status.code(), Some(6), "{}", stdout(&o));
        assert!(stdout(&o).contains("Documents/W:E report.xlsx: not restored, its path starts like a drive letter."), "{}", stdout(&o));
        assert_eq!(tree(&to), vec!["Documents", "Documents/fine.txt"]);
    } else {
        // Ordinary names on macOS and Linux: restored, with their contents.
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
        assert_eq!(fs::read(to.join("Documents").join("W:E report.xlsx")).unwrap(), b"x");
        assert_eq!(fs::read(to.join("Documents/\\x")).unwrap(), b"y");
        assert_eq!(fs::read_dir(to.join("Documents")).unwrap().count(), 3);
        assert_eq!(fs::read_dir(&to).unwrap().count(), 1, "nothing outside the folder");
    }
}

#[test]
fn several_backups_and_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let a = TestVault::create(&tmp.path().join("A"), 1);
    let b = TestVault::create(&tmp.path().join("B"), 2);
    a.v1_version(ID1, &[file("x.txt", b"x")]);
    b.v2_version(ID1, &[file("y.txt", b"y")]);
    let l = run(&["list", s(tmp.path())]);
    assert!(l.status.success());
    let out = stdout(&l);
    assert!(out.starts_with("2 backups in") && out.contains("version 1 (one encrypted file per file)") && out.contains("version 2 (one encrypted archive per run)"), "{out}");
    let o = run(&["files", s(tmp.path())]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("holds several backups"));
    let l = run(&["list", s(tmp.path()), "--no-passcode"]);
    assert!(stdout(&l).contains("1 found (the passcode is needed to list them)"));
}

#[test]
fn two_roots_with_the_same_name() {
    let c = case(1);
    let (h1, b1) = c.vault.write_blob(b"one");
    let (h2, b2) = c.vault.write_blob(b"two");
    let v = json!({"v":1,"vault_id":c.vault.id,"snapshot_id":ID1,"roots":[{"id":0,"path":"/a/Documents","name":"Documents"},{"id":1,"path":"/b/documents","name":"documents"}],
        "entries":[{"r":0,"p":"","k":"d"},{"r":0,"p":"f.txt","k":"f","s":3,"h":h1,"b":b1},{"r":1,"p":"","k":"d"},{"r":1,"p":"f.txt","k":"f","s":3,"h":h2,"b":b2}]});
    c.vault.write_index(ID1, &v, true);
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert!(o.status.success(), "{}", stdout(&o));
    assert_eq!(fs::read(to.join("Documents/f.txt")).unwrap(), b"one");
    assert_eq!(fs::read(to.join("documents (2)/f.txt")).unwrap(), b"two");
}

#[test]
fn root_folders_come_from_the_original_path() {
    // Names as Backup Base 1.1.3 recorded them: the leading dot dropped, ".claude" made
    // unique against "claude". The folders take the path's last component, from either OS.
    let c = case(1);
    let (h1, b1) = c.vault.write_blob(b"ssh");
    let (h2, b2) = c.vault.write_blob(b"plain");
    let (h3, b3) = c.vault.write_blob(b"dot");
    let v = json!({"v":1,"vault_id":c.vault.id,"snapshot_id":ID1,"roots":[{"id":0,"path":"/Users/a/.ssh","name":"ssh"},{"id":1,"path":"C:\\Users\\a\\claude","name":"claude"},{"id":2,"path":"/Users/a/.claude","name":"claude (2)"}],
        "entries":[{"r":0,"p":"","k":"d"},{"r":0,"p":"config","k":"f","s":3,"h":h1,"b":b1},{"r":1,"p":"","k":"d"},{"r":1,"p":"f.txt","k":"f","s":5,"h":h2,"b":b2},{"r":2,"p":"","k":"d"},{"r":2,"p":"f.txt","k":"f","s":3,"h":h3,"b":b3}]});
    c.vault.write_index(ID1, &v, true);
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert!(o.status.success(), "{}", stdout(&o));
    assert_eq!(tree(&to), vec![".claude", ".claude/f.txt", ".ssh", ".ssh/config", "claude", "claude/f.txt"]);
    assert_eq!(fs::read(to.join(".claude/f.txt")).unwrap(), b"dot");
    let l = run(&["files", s(&c.vault.dir)]);
    assert!(stdout(&l).contains(" .ssh/config\n") && stdout(&l).contains(" .claude/f.txt\n"), "{}", stdout(&l));
    // --path takes the new names, and the recorded ones when nothing else matches.
    for (p, want) in [(".ssh/config", ".ssh/config"), ("ssh/config", ".ssh/config"), ("claude (2)", ".claude/f.txt"), ("claude", "claude/f.txt")] {
        let to = c.root.join("by-path").join(p.replace('/', "_"));
        let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--path", p]);
        assert!(o.status.success(), "{p}: {}{}", stdout(&o), stderr(&o));
        let files: Vec<String> = tree(&to).into_iter().filter(|x| x.ends_with("f.txt") || x.ends_with("config")).collect();
        assert_eq!(files, vec![want.to_string()], "{p}");
    }
}

#[cfg(windows)]
#[test]
fn hidden_folders_stay_hidden_on_windows() {
    // A dot folder backed up on Windows is usually hidden too (attr bit 2): the restored root
    // folder and a hidden folder inside it are hidden again, a plain folder is not.
    use std::os::windows::fs::MetadataExt;
    let c = case(1);
    let (h1, b1) = c.vault.write_blob(b"key");
    let v = json!({"v":1,"vault_id":c.vault.id,"snapshot_id":ID1,"roots":[{"id":0,"path":"C:\\Users\\a\\.ssh","name":".ssh"}],
        "entries":[{"r":0,"p":"","k":"d","attr":2},{"r":0,"p":"keys","k":"d","attr":2},{"r":0,"p":"plain","k":"d","attr":0},{"r":0,"p":"keys/id","k":"f","s":3,"h":h1,"b":b1}]});
    c.vault.write_index(ID1, &v, true);
    let to = c.root.join("out");
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to)]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let hidden = |p: &Path| fs::metadata(p).unwrap().file_attributes() & 2 != 0;
    assert!(hidden(&to.join(".ssh")), "the root folder is not hidden");
    assert!(hidden(&to.join(".ssh").join("keys")), "the hidden folder inside is not hidden");
    assert!(!hidden(&to.join(".ssh").join("plain")), "a plain folder became hidden");
    assert_eq!(fs::read(to.join(".ssh").join("keys").join("id")).unwrap(), b"key");
}

#[test]
fn a_target_inside_any_backup_folder_is_refused() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    // Another backup next to it: a folder holding vault.bbv.
    let other = c.root.join("dest").join("Other");
    fs::create_dir_all(&other).unwrap();
    fs::copy(c.vault.dir.join("vault.bbv"), other.join("vault.bbv")).unwrap();
    for to in [other.join("new"), other.clone()] {
        let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
        assert_eq!(o.status.code(), Some(2), "{}{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains("Choose a folder outside the backup folder"), "{}", stderr(&o));
    }
    assert!(!other.join("new").exists(), "nothing is created inside a backup folder");
}

#[test]
fn keep_both_never_restores_into_another_backup_folder() {
    let c = case(2);
    c.vault.v2_version(ID1, &[dir("sub"), file("sub/a.txt", b"a")]);
    // The target already holds a backup folder named like the backed-up folder: refused.
    let to = c.root.join("restore");
    fs::create_dir_all(to.join("Documents")).unwrap();
    fs::copy(c.vault.dir.join("vault.bbv"), to.join("Documents").join("vault.bbv")).unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    assert_eq!(o.status.code(), Some(2), "{}{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("Choose a folder outside the backup folder"), "{}", stderr(&o));
    assert_eq!(tree(&to), vec!["Documents", "Documents/vault.bbv"]);
    // Deeper down, the backup folder is found while restoring and skipped.
    let to = c.root.join("restore2");
    fs::create_dir_all(to.join("Documents/sub")).unwrap();
    fs::copy(c.vault.dir.join("vault.bbv"), to.join("Documents/sub/vault.bbv")).unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    assert_eq!(o.status.code(), Some(6), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("Documents holds a Backup Base backup folder, and nothing is restored next to one"), "{}", stdout(&o));
    assert_eq!(tree(&to), vec!["Documents", "Documents/sub", "Documents/sub/vault.bbv"]);
}

#[cfg(unix)]
#[test]
fn keep_both_never_links_through_a_link_that_was_already_there() {
    let c = case(2);
    c.vault.v2_version(ID1, &[dir("d"), link("d/esc", "../planted/x"), link("d/fine", "../d")]);
    let to = c.root.join("restore");
    let outside = c.root.join("outside");
    fs::create_dir_all(to.join("Documents")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, to.join("Documents").join("planted")).unwrap();
    let o = run(&["restore", s(&c.vault.dir), "--to", s(&to), "--keep-both"]);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{out}{}", stderr(&o));
    assert!(out.contains("Documents/d/esc: it points through a link that was already in the restore folder"), "{out}");
    assert!(fs::symlink_metadata(to.join("Documents/d/esc")).is_err());
    assert!(fs::symlink_metadata(to.join("Documents/d/fine")).unwrap().file_type().is_symlink());
}

#[test]
fn the_passcode_file_uses_its_first_line_only() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    let pf = c.root.join("pass.txt");
    fs::write(&pf, format!("{PASS}\r\nsecond line\n")).unwrap();
    let o = std::process::Command::new(bin()).args(["verify", s(&c.vault.dir), "--passcode-file", s(&pf)]).env_remove("BB_PASSCODE").output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}{}", stdout(&o), stderr(&o));
}

#[test]
fn control_characters_from_the_backup_are_not_printed() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a\u{1b}[2Jb.txt", b"a")]);
    let o = run(&["files", s(&c.vault.dir)]);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(0), "{out}");
    assert!(!out.contains('\u{1b}') && out.contains("Documents/a?[2Jb.txt"), "{out}");
}

#[test]
fn verify_reports_a_newest_version_that_cannot_be_read() {
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    c.vault.v2_version(ID2, &[file("a.txt", b"b")]);
    let bbs = c.vault.index_dir().join(format!("{ID2}.bbs"));
    let mut bytes = fs::read(&bbs).unwrap();
    let n = bytes.len();
    bytes[n - 5] ^= 1;
    fs::write(&bbs, bytes).unwrap();
    let o = run(&["verify", s(&c.vault.dir)]);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(5), "{out}");
    assert!(out.contains(&format!("Version {ID2}")) && out.contains("its index cannot be read") && out.contains("OK: 1 file"), "{out}");
}

// ----- versions with only what changed (format version 3) ------------------------------

const ID0: &str = "20260920T150000Z-00000000";
const ID3: &str = "20260927T150000Z-00000003";
const ONLY: &str = "This version holds only what changed. It also needs the complete copy";
const OTHER: &str = "The copy with that name in the folder is not the one it was made from.";
const PARTIAL: &str = "Add --partial to restore the files that are here.";

/// ID0: an older complete copy. ID1: the complete copy. ID2: only what changed since ID1, with
/// `a.txt` edited, `new.txt` added, `gone.txt` deleted.
fn changes() -> Case {
    let c = case(3);
    c.vault.v2_version(ID0, &[file("a.txt", b"oldest")]);
    c.vault.v2_version(ID1, &[file("a.txt", b"old"), file("b-big.bin", &noise(300_000, 1)), file("gone.txt", b"gone"), dir("sub"), file("sub/same.txt", b"same"), file("z.txt", b"last")]);
    c.vault.changes_version(ID2, ID1, &[file("a.txt", b"edited"), same("b-big.bin", &noise(300_000, 1)), file("new.txt", b"new"), dir("sub"), same("sub/same.txt", b"same"), same("z.txt", b"last")]);
    c
}

impl Case {
    fn bba(&self, id: &str) -> PathBuf {
        self.vault.index_dir().join(format!("{id}.bba"))
    }
    fn bbs(&self, id: &str) -> PathBuf {
        self.vault.index_dir().join(format!("{id}.bbs"))
    }
    /// Restores (into a new folder each time); returns the exit code, all output, the target.
    fn restore(&self, more: &[&str]) -> (i32, String, PathBuf) {
        let to = (0..).map(|n| self.root.join(format!("out{n}"))).find(|p| !p.exists()).unwrap();
        let mut args = vec!["restore", s(&self.vault.dir), "--to", s(&to)];
        args.extend(more);
        let o = run(&args);
        (o.status.code().unwrap(), format!("{}{}", stdout(&o), stderr(&o)), to)
    }
    /// Refused with nothing written.
    fn refused(&self, more: &[&str], code: i32, texts: &[&str]) -> String {
        let (got, out, to) = self.restore(more);
        assert_eq!(got, code, "{out}");
        for t in texts {
            assert!(out.contains(t), "no \"{t}\" in: {out}");
        }
        assert!(!to.exists(), "something was written: {out}");
        out
    }
    fn verify(&self, code: i32, text: &str) {
        let o = run(&["verify", s(&self.vault.dir), "--version", ID2]);
        let out = format!("{}{}", stdout(&o), stderr(&o));
        assert_eq!(o.status.code(), Some(code), "{out}");
        assert!(out.contains(text), "no \"{text}\" in: {out}");
    }
}

const WHOLE: [&str; 7] = ["Documents", "Documents/a.txt", "Documents/b-big.bin", "Documents/new.txt", "Documents/sub", "Documents/sub/same.txt", "Documents/z.txt"];
const OWN: [&str; 4] = ["Documents", "Documents/a.txt", "Documents/new.txt", "Documents/sub"];

fn flip(p: &Path, at: usize) {
    let mut b = fs::read(p).unwrap();
    b[at] ^= 0x55;
    fs::write(p, b).unwrap();
}

fn whole(to: &Path) {
    assert_eq!(tree(to), WHOLE);
    let d = to.join("Documents");
    assert_eq!(fs::read(d.join("a.txt")).unwrap(), b"edited");
    assert_eq!(fs::read(d.join("b-big.bin")).unwrap(), noise(300_000, 1));
    assert_eq!(fs::read(d.join("z.txt")).unwrap(), b"last");
}

#[test]
fn a_missing_complete_copy() {
    for index in [false, true] {
        let c = changes();
        let gone = if index { c.bbs(ID1) } else { c.bba(ID1) };
        fs::remove_file(&gone).unwrap();
        let text = format!("{ONLY} {ID1} ({}), which is not in the backup folder. If the folder is still syncing, wait for it to finish, then try again.", bbrestore::error::display(&gone));
        let out = c.refused(&[], 4, &[&text, &format!("can be restored now: add --version {ID0}"), PARTIAL]);
        assert!(out.trim_end().ends_with(PARTIAL), "{out}");
        c.verify(5, &text);
        let l = run(&["list", s(&c.vault.dir)]);
        assert!(stdout(&l).contains(&format!("(only what changed since {ID1})  (its complete copy is missing)")), "{}", stdout(&l));
        // --partial: without the archive only the own files; without the index everything, read
        // by name.
        let (code, out, to) = c.restore(&["--partial"]);
        assert_eq!(code, 5, "{out}");
        if index {
            whole(&to);
            assert!(out.contains(&format!("The index of the complete copy {ID1} cannot be used, so its archive was read by name")), "{out}");
        } else {
            assert_eq!(tree(&to), OWN);
            assert!(out.contains(&format!("3 files could not be restored: the complete copy {ID1} is missing or damaged\n  Documents/b-big.bin\n  Documents/sub/same.txt\n  Documents/z.txt")), "{out}");
        }
        // Nothing selected is here: no hint, and --partial writes nothing either.
        if !index {
            for more in [&["--path", "Documents/z.txt"][..], &["--path", "Documents/z.txt", "--partial"]] {
                assert!(!c.refused(more, 4, &[&text]).contains(PARTIAL));
            }
        }
    }
}

#[test]
fn a_complete_copy_of_another_size_or_with_a_damaged_index() {
    let c = changes();
    let full = fs::read(c.bba(ID1)).unwrap();
    fs::write(c.bba(ID1), &full[..full.len() - 100]).unwrap();
    let text = format!("{ONLY} {ID1} ({}), which is damaged or not complete.", bbrestore::error::display(&c.bba(ID1)));
    c.refused(&[], 5, &[&text, &format!("add --version {ID0}"), PARTIAL]);
    c.verify(5, &format!("The complete copy {ID1}: The archive"));
    // As far as it goes: the last file sits after the cut.
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    assert!(tree(&to).starts_with(&OWN[..2].iter().map(|s| s.to_string()).collect::<Vec<_>>()), "{out}");
    assert!(out.contains("Documents/z.txt: not restored (the archive is damaged at or before it)"), "{out}");
    fs::write(c.bba(ID1), &full).unwrap();

    let n = fs::read(c.bbs(ID1)).unwrap().len();
    flip(&c.bbs(ID1), n - 5);
    let text = format!("{ONLY} {ID1} ({}), which is damaged or not complete.", bbrestore::error::display(&c.bbs(ID1)));
    c.refused(&[], 5, &[&text, PARTIAL]);
    c.verify(5, &text);
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    whole(&to);
}

/// Another copy under the recorded name: another SHA-256 in the record, another complete copy's
/// files, a version with only what changed, other roots, another content for a marked file.
#[test]
fn a_complete_copy_that_is_not_the_recorded_one() {
    let not = |c: &Case, what: &str| {
        c.refused(&[], 5, &[&format!("This version holds only what changed since the complete copy {ID1}. {OTHER}"), PARTIAL]);
        c.verify(5, OTHER);
        println!("{what}: refused");
    };
    let edit = |c: &Case, id: &str, f: &dyn Fn(&mut serde_json::Value)| {
        // (Both versions are made again by changes(), so their JSON is the same each time.)
        let mut v = if id == ID1 {
            c.vault.v2_version(ID1, &[file("a.txt", b"old"), file("b-big.bin", &noise(300_000, 1)), file("gone.txt", b"gone"), dir("sub"), file("sub/same.txt", b"same"), file("z.txt", b"last")])
        } else {
            c.vault.changes_version(ID2, ID1, &[file("a.txt", b"edited"), same("b-big.bin", &noise(300_000, 1)), file("new.txt", b"new"), dir("sub"), same("sub/same.txt", b"same"), same("z.txt", b"last")])
        };
        f(&mut v);
        c.vault.write_index(id, &v, true);
    };
    let sha = "ab".repeat(32);
    let c = changes();
    edit(&c, ID2, &|v| v["base"]["sha256"] = json!(sha));
    not(&c, "another SHA-256");
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    whole(&to);
    edit(&c, ID2, &|v| v["base"]["size"] = json!(17));
    not(&c, "another size in the record");

    // The files of another complete copy under its name.
    let c = changes();
    fs::copy(c.bba(ID0), c.bba(ID1)).unwrap();
    fs::copy(c.bbs(ID0), c.bbs(ID1)).unwrap();
    not(&c, "another copy");
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    assert_eq!(tree(&to), OWN);
    assert!(out.contains(&format!("Documents/z.txt: not restored (it is not in the complete copy {ID1})")), "{out}");

    // Its record fits, but its index says it is another version.
    let c = changes();
    let other = c.vault.base_of(ID0);
    edit(&c, ID2, &|v| {
        v["base"]["size"] = other["size"].clone();
        v["base"]["sha256"] = other["sha256"].clone();
        v["entries"] = json!([{"r":0,"p":"","k":"d"}, {"r":0,"p":"a.txt","k":"f","s":6,"u":true,"h":file_entry("a.txt", b"oldest")["h"]}]);
    });
    fs::copy(c.bba(ID0), c.bba(ID1)).unwrap();
    fs::copy(c.bbs(ID0), c.bbs(ID1)).unwrap();
    not(&c, "the index of another version");

    // The same archive, and an index that says it needs a complete copy itself.
    let c = changes();
    edit(&c, ID1, &|v| {
        v["v"] = json!(2);
        v["layout"] = json!("changes");
        v["base"] = c.vault.base_of(ID0);
    });
    not(&c, "not a complete copy");

    for (what, f) in [
        ("another root path", (&|v: &mut serde_json::Value| v["roots"][0]["path"] = json!("/Users/alex/Desktop")) as &dyn Fn(&mut serde_json::Value)),
        ("another root name", &|v| v["roots"][0]["name"] = json!("Papers")),
        ("one more root", &|v| v["roots"].as_array_mut().unwrap().push(json!({"id":1,"path":"/x","name":"x"}))),
        ("a marked file that is not there", &|v| v["entries"][6]["p"] = json!("y.txt")),
        ("another hash", &|v| v["entries"][6]["h"] = json!(sha)),
        ("another size of the file", &|v| v["entries"][6]["s"] = json!(5)),
        ("a copy marked as incomplete", &|v| v["entries"][6]["c"] = json!(true)),
        ("a file without content", &|v| { v["entries"][6].as_object_mut().unwrap().remove("h"); }),
        ("a folder", &|v| v["entries"][6] = json!({"r":0,"p":"z.txt","k":"d"})),
        ("no roots", &|v| { v["roots"] = json!([]); v["entries"] = json!([]) }),
    ] {
        let c = changes();
        edit(&c, ID1, f);
        not(&c, what);
        // The files of the own archive need nothing from it.
        let (code, out, to) = c.restore(&["--path", "Documents/a.txt"]);
        assert_eq!(code, 0, "{what}: {out}");
        assert_eq!(tree(&to), ["Documents", "Documents/a.txt"]);
    }
}

/// Swapped for another archive of the same vault (every archive has the same key) with the same
/// size: the bytes never pass for the files that were asked for, with the index or by name.
#[test]
fn a_swapped_archive_never_gives_wrong_content() {
    let c = case(3);
    let (one, two) = (noise(5000, 1), noise(5000, 2));
    c.vault.v2_version(ID1, &[file("a.txt", &one), file("b.txt", b"b")]);
    c.vault.changes_version(ID3, ID1, &[same("a.txt", &one), same("b.txt", b"b"), file("c.txt", b"c")]);
    let size = fs::metadata(c.bba(ID1)).unwrap().len();
    c.vault.v2_version(ID2, &[file("a.txt", &two), file("b.txt", b"b")]);
    assert_eq!(fs::metadata(c.bba(ID2)).unwrap().len(), size, "the same size");
    fs::copy(c.bba(ID2), c.bba(ID1)).unwrap();
    for by_name in [false, true] {
        if by_name {
            fs::remove_file(c.bbs(ID1)).unwrap();
        }
        let (code, out, to) = c.restore(&["--partial"]);
        assert_eq!(code, 5, "{out}");
        assert!(out.contains("Documents/a.txt: its content does not match its SHA-256"), "{out}");
        assert_eq!(tree(&to), ["Documents", "Documents/b.txt", "Documents/c.txt"]);
    }
}

#[test]
fn damage_in_the_middle_of_the_complete_copy() {
    let c = changes();
    let n = fs::metadata(c.bba(ID1)).unwrap().len() as usize;
    flip(&c.bba(ID1), n - 40);
    let (code, out, to) = c.restore(&[]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains(&format!("Damage: The archive {} of the complete copy {ID1} is damaged at \"Documents/", bbrestore::error::display(&c.bba(ID1)))), "{out}");
    assert!(out.contains("Documents/z.txt: not restored (the archive is damaged at or before it)"), "{out}");
    // Everything of the own archive is there, and nothing unfinished.
    let got = tree(&to);
    assert!(OWN.iter().all(|p| got.contains(&p.to_string())) && !got.contains(&"Documents/z.txt".into()) && got.iter().all(|p| !p.contains(".bbrestore-")), "{got:?}");
    c.verify(5, &format!("The complete copy {ID1}: The archive"));

    // Damage in the own archive does not stop the complete copy.
    let c = changes();
    let n = fs::metadata(c.bba(ID2)).unwrap().len() as usize;
    flip(&c.bba(ID2), n - 40);
    let (code, out, to) = c.restore(&[]);
    assert_eq!(code, 5, "{out}");
    assert!(out.contains("Documents/a.txt: not restored") && out.contains("Documents/new.txt: not restored"), "{out}");
    let got = tree(&to);
    assert!(["Documents/b-big.bin", "Documents/sub/same.txt", "Documents/z.txt"].iter().all(|p| got.contains(&p.to_string())), "{got:?}");
    // And in both: two lines.
    let n = fs::metadata(c.bba(ID1)).unwrap().len() as usize;
    flip(&c.bba(ID1), n - 40);
    let (_, out, _) = c.restore(&[]);
    assert_eq!(out.matches("Damage: The archive").count(), 2, "{out}");
}

#[test]
fn the_own_archive_missing_or_of_another_size() {
    let c = changes();
    let full = fs::read(c.bba(ID2)).unwrap();
    fs::write(c.bba(ID2), &full[..full.len() - 1]).unwrap();
    c.refused(&[], 5, &["The archive for this version (", "is damaged or not complete", &format!("add --version {ID1}"), PARTIAL]);
    fs::remove_file(c.bba(ID2)).unwrap();
    let missing = ["The archive for this version (", "is not in the backup folder", &format!("add --version {ID1}")];
    assert!(c.refused(&[], 4, &missing).contains(PARTIAL));
    let l = run(&["list", s(&c.vault.dir)]);
    assert!(stdout(&l).contains(&format!("(only what changed since {ID1})  (archive missing)")), "{}", stdout(&l));
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    assert_eq!(tree(&to), ["Documents", "Documents/b-big.bin", "Documents/sub", "Documents/sub/same.txt", "Documents/z.txt"]);
    assert!(out.contains("2 files could not be restored: the archive for this version is missing or damaged\n  Documents/a.txt\n  Documents/new.txt"), "{out}");
    // A complete copy has nothing else to restore from: --partial is refused as before.
    let c = case(2);
    c.vault.v2_version(ID1, &[file("a.txt", b"a")]);
    fs::remove_file(c.bba(ID1)).unwrap();
    assert!(!c.refused(&["--partial"], 4, &["is not in the backup folder"]).contains(PARTIAL));
}

#[test]
fn only_what_the_selection_needs_is_opened() {
    let c = changes();
    let (own, copy) = (["--path", "Documents/a.txt"], ["--path", "Documents/z.txt"]);
    let away = c.root.join("away");
    fs::rename(c.bba(ID1), &away).unwrap();
    let (code, out, to) = c.restore(&own);
    assert_eq!(code, 0, "{out}");
    assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), b"edited");
    c.refused(&copy, 4, &[ONLY]);
    fs::rename(&away, c.bba(ID1)).unwrap();
    fs::remove_file(c.bba(ID2)).unwrap();
    let (code, out, to) = c.restore(&copy);
    assert_eq!(code, 0, "{out}");
    assert_eq!(fs::read(to.join("Documents/z.txt")).unwrap(), b"last");
    c.refused(&own, 4, &["The archive for this version"]);
}

#[test]
fn indexes_that_break_the_rules_of_a_changes_version() {
    let c = changes();
    let good = c.vault.changes_version(ID2, ID1, &[file("a.txt", b"edited"), same("z.txt", b"last"), dir("sub")]);
    let complete = c.vault.v2_version(ID3, &[file("a.txt", b"a"), dir("sub")]);
    type Edit<'a> = &'a dyn Fn(&mut serde_json::Value);
    let check = |id: &str, v: &serde_json::Value, f: Edit, text: &str| {
        let mut v = v.clone();
        f(&mut v);
        c.vault.write_index(id, &v, true);
        for args in [vec!["files", s(&c.vault.dir), "--version", id], vec!["verify", s(&c.vault.dir), "--version", id]] {
            let o = run(&args);
            assert_eq!(o.status.code(), Some(5), "{text}: {}{}", stdout(&o), stderr(&o));
            assert!(stderr(&o).contains(text), "{text}: {}", stderr(&o));
        }
    };
    let refused = "it names a complete copy this reader refuses";
    for id in [ID2, ID3, "../20260925T150000Z-00000001", "20260925T150000Z-0000000G", ""] {
        check(ID2, &good, &|v| v["base"]["snapshot_id"] = json!(id), refused);
    }
    check(ID2, &good, &|v| v["base"]["sha256"] = json!("AB".repeat(32)), "the checksum of the complete copy it names is not valid");
    check(ID2, &good, &|v| v["base"]["size"] = json!("1"), "is damaged");
    let fit = "do not fit together";
    check(ID2, &good, &|v| { v.as_object_mut().unwrap().remove("base"); }, fit);
    check(ID2, &good, &|v| v["v"] = json!(1), fit);
    check(ID2, &good, &|v| v["layout"] = json!("archive"), fit);
    check(ID2, &good, &|v| v["layout"] = json!("other"), "it is not an archive index");
    check(ID3, &complete, &|v| v["v"] = json!(2), fit);
    check(ID3, &complete, &|v| v["base"] = c.vault.base_of(ID1), fit);
    check(ID3, &complete, &|v| v["v"] = json!(0), "format version 0");
    // The index of one version under the name of another (and one that states no id).
    check(ID3, &good, &|_| {}, "it is the index of another version");
    check(ID2, &good, &|v| { v.as_object_mut().unwrap().remove("snapshot_id"); }, "it has no version id");
    let mark = "an entry is marked as unchanged where that is not allowed";
    check(ID3, &complete, &|v| v["entries"][1]["u"] = json!(true), mark);
    check(ID2, &good, &|v| v["entries"][3]["u"] = json!(true), mark);
    check(ID2, &good, &|v| { v["entries"][2].as_object_mut().unwrap().remove("h"); }, mark);
    check(ID2, &good, &|v| v["entries"][2]["c"] = json!(true), mark);
    check(ID2, &good, &|v| v["entries"][2]["u"] = json!(false), mark);
    check(ID2, &good, &|v| { v["entries"][2].as_object_mut().unwrap().remove("s"); }, "a file entry has no size");
    // In a version 1 backup.
    let c1 = case(1);
    let mut v = good.clone();
    v["entries"] = json!([]);
    c1.vault.write_index(ID2, &v, true);
    let o = run(&["files", s(&c1.vault.dir), "--version", ID2]);
    assert_eq!(o.status.code(), Some(5), "{}", stderr(&o));
    assert!(stderr(&o).contains("an archive index inside a version 1 backup"), "{}", stderr(&o));
    // Unedited, it is fine.
    c.vault.write_index(ID2, &good, true);
    c.verify(0, "OK: 2 files");
}

/// A complete copy whose index and archive list one path twice: the wanted files after it still
/// arrive, and one that a version lists twice (equal entries) is one file, not damage.
#[test]
fn a_path_listed_twice() {
    let c = case(3);
    c.vault.v2_version(ID1, &[file("a.txt", b"one"), file("a.txt", b"two"), file("a.txt", b"two"), file("z.txt", b"last")]);
    c.vault.changes_version(ID2, ID1, &[same("a.txt", b"two"), same("z.txt", b"last")]);
    for by_name in [false, true] {
        if by_name {
            fs::remove_file(c.bbs(ID1)).unwrap();
        }
        let (code, out, to) = c.restore(&["--partial"]);
        assert_eq!(fs::read(to.join("Documents/z.txt")).unwrap(), b"last", "{out}");
        if by_name {
            // By name alone the first one of the right size is taken, and its hash is wrong.
            assert_eq!(code, 5, "{out}");
            assert!(out.contains("Documents/a.txt: its content does not match its SHA-256"), "{out}");
        } else {
            assert_eq!(code, 0, "{out}");
            assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), b"two");
            assert_eq!(tree(&to), ["Documents", "Documents/a.txt", "Documents/z.txt"]);
        }
    }

    let c = case(3);
    c.vault.v2_version(ID1, &[file("a.txt", b"one"), file("z.txt", b"last")]);
    let mut later = file_entry("a.txt", b"one");
    later["u"] = json!(true);
    later["m"] = json!(1758812999000i64);
    c.vault.changes_version(ID2, ID1, &[same("a.txt", b"one"), Item::Raw(later), same("z.txt", b"last")]);
    for more in [&[][..], &["--path", "Documents"]] {
        let (code, out, to) = c.restore(more);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("Files:    2 (7 B)") && !out.contains("not restored") && !out.contains("damage"), "{out}");
        assert_eq!(tree(&to), ["Documents", "Documents/a.txt", "Documents/z.txt"]);
        assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), b"one");
        // The time is that of the entry listed last.
        let t = filetime::FileTime::from_last_modification_time(&fs::metadata(to.join("Documents/a.txt")).unwrap());
        assert_eq!(t.unix_seconds(), 1758812999);
    }
    c.verify(0, "OK: 2 files (7 B)");
    let o = run(&["files", s(&c.vault.dir)]);
    assert!(stdout(&o).contains("2 files (7 B)"), "{}", stdout(&o));
    // By name, without the index of the complete copy: only that index is reported.
    fs::remove_file(c.bbs(ID1)).unwrap();
    let (code, out, to) = c.restore(&["--partial"]);
    assert_eq!(code, 5, "{out}");
    assert!(!out.contains("not restored"), "{out}");
    assert_eq!(tree(&to), ["Documents", "Documents/a.txt", "Documents/z.txt"]);
}

/// Two different entries of one path: both files are kept, without a word of damage, whichever
/// archive they are in, and `verify` counts the same files.
#[test]
fn two_different_entries_of_one_path_keep_both_files() {
    let c = case(3);
    let check = |a: &[u8], restored: &[u8]| {
        let (code, out, to) = c.restore(&[]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("Files:    3 (10 B)") && !out.contains("not restored") && !out.contains("damage"), "{out}");
        assert_eq!(tree(&to), ["Documents", "Documents/a (restored).txt", "Documents/a.txt", "Documents/z.txt"]);
        assert_eq!(fs::read(to.join("Documents/a.txt")).unwrap(), a);
        assert_eq!(fs::read(to.join("Documents/a (restored).txt")).unwrap(), restored);
        c.verify(0, "OK: 3 files (10 B)");
    };
    // The old one is in the complete copy, the new one in the version's own archive (read first).
    c.vault.v2_version(ID1, &[file("a.txt", b"old"), file("z.txt", b"last")]);
    c.vault.changes_version(ID2, ID1, &[same("a.txt", b"old"), file("a.txt", b"new"), same("z.txt", b"last")]);
    check(b"new", b"old");
    // The same content in both places is two entries as well.
    c.vault.changes_version(ID2, ID1, &[same("a.txt", b"old"), file("a.txt", b"old"), same("z.txt", b"last")]);
    check(b"old", b"old");
    // Both in the complete copy, both marked.
    c.vault.v2_version(ID1, &[file("a.txt", b"one"), file("a.txt", b"two"), file("z.txt", b"last")]);
    c.vault.changes_version(ID2, ID1, &[same("a.txt", b"one"), same("a.txt", b"two"), same("z.txt", b"last")]);
    check(b"one", b"two");
    // Both in the version's own archive.
    c.vault.changes_version(ID2, ID1, &[file("a.txt", b"one"), file("a.txt", b"two"), same("z.txt", b"last")]);
    check(b"one", b"two");
    // And with the same content: only marked entries count as one.
    c.vault.changes_version(ID2, ID1, &[file("a.txt", b"one"), file("a.txt", b"one"), same("z.txt", b"last")]);
    check(b"one", b"one");
}

/// Sizes an index states can be forged: their totals stop at the largest number.
#[test]
fn forged_sizes_do_not_wrap_the_totals() {
    // Two of these add up to one more than the largest number.
    const HALF: u64 = 1 << 63;
    let huge = |p: &str, d: &[u8], c: &Case| {
        let (_, b) = c.vault.write_blob(d);
        let mut v = file_entry(p, d);
        v["s"] = json!(HALF);
        v["b"] = json!(b);
        Item::Raw(v)
    };
    // Version 1 checks the content of a file by its hash alone, so these are restored.
    let c = case(1);
    c.vault.v1_version(ID2, &[huge("a.txt", b"a", &c), huge("b.txt", b"b", &c)]);
    let size = bbrestore::text::bytes(u64::MAX);
    let most = format!("2 files ({size})");
    let (code, out, _) = c.restore(&[]);
    assert!(code == 0 && out.contains(&format!("Files:    2 ({size})")), "{out}");
    c.verify(0, &format!("OK: {most}"));
    let o = run(&["files", s(&c.vault.dir)]);
    assert!(o.status.code() == Some(0) && stdout(&o).contains(&most), "{}{}", stdout(&o), stderr(&o));

    // In a changes version the sizes are found to be wrong: a clean message, not a crash.
    let c = changes();
    let mut v = c.vault.changes_version(ID2, ID1, &[file("a.txt", b"edited"), file("n.txt", b"n"), same("z.txt", b"last")]);
    v["entries"][1]["s"] = json!(HALF);
    v["entries"][2]["s"] = json!(HALF);
    c.vault.write_index(ID2, &v, true);
    let (code, out, _) = c.restore(&[]);
    assert!(code == 5 && out.contains("Damage: The archive"), "{out}");
    c.verify(5, "The archive");
}

/// The disk does not let the tool read a file: exit code 1, and no word of damage.
#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_read_is_not_called_damaged() {
    use std::os::unix::fs::PermissionsExt;
    let c = changes();
    for p in [c.bbs(ID1), c.bba(ID1), c.bba(ID2)] {
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&p).is_ok() {
            return; // root reads everything
        }
        let out = c.refused(&[], 1, &["permission denied", PARTIAL]);
        assert!(!out.contains("damaged") && !out.contains("not in the backup folder"), "{out}");
        assert!(!out.contains(&format!("--version {ID1}")) || p == c.bba(ID2), "{out}");
        let (code, out, to) = c.restore(&["--partial"]);
        assert_eq!(code, 5, "{out}");
        assert!(!out.contains("missing or damaged"), "{out}");
        if p == c.bbs(ID1) {
            whole(&to);
        } else {
            assert!(out.contains("could not be read\n  Documents/"), "{out}");
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

/// The hint never names a version that needs what was just found unusable, nor one whose own
/// complete copy is not whole.
#[test]
fn the_hint_never_names_a_version_on_the_same_bad_complete_copy() {
    const ID4: &str = "20260928T150000Z-00000004";
    const ID5: &str = "20260929T150000Z-00000005";
    let c = changes();
    c.vault.changes_version(ID3, ID1, &[same("z.txt", b"last")]);
    c.vault.changes_version(ID4, ID0, &[same("a.txt", b"oldest")]);
    c.vault.changes_version(ID5, ID1, &[same("z.txt", b"last"), file("n.txt", b"n")]);
    // A bad header, the right size: only opening it shows that.
    flip(&c.bba(ID1), 0);
    c.refused(&["--version", ID5], 5, &[ONLY, &format!("add --version {ID4}")]);
    c.refused(&["--version", ID3], 5, &[ONLY, &format!("add --version {ID0}")]);
    // ID4 is not offered when its own complete copy is short, has lost its index or is another.
    let (bba, bbs) = (fs::read(c.bba(ID0)).unwrap(), fs::read(c.bbs(ID0)).unwrap());
    fs::write(c.bba(ID0), &bba[1..]).unwrap();
    c.refused(&["--version", ID5], 5, &["No older version in the folder can be restored now."]);
    fs::write(c.bba(ID0), &bba).unwrap();
    fs::remove_file(c.bbs(ID0)).unwrap();
    c.refused(&["--version", ID5], 5, &["No older version in the folder can be restored now."]);
    fs::write(c.bbs(ID0), &bbs).unwrap();
    c.refused(&["--version", ID5], 5, &[&format!("add --version {ID4}")]);
    let v = c.vault.v2_version(ID0, &[file("a.txt", b"oldesT")]);
    assert_eq!(v["archive"]["size"], json!(bba.len()), "another copy of the same size");
    c.refused(&["--version", ID5], 5, &[&format!("add --version {ID0}")]);
}
