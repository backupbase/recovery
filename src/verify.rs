//! Verifying a version: decrypt everything it stores and compare every file's SHA-256, with
//! no writes. v1: every blob the version uses. v2 and v3: the whole archive against its index,
//! including its end, its size and its SHA-256, and for a version with only what changed the
//! complete copy it needs in the same way.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::rc::Rc;

use crate::base::{self, Fault};
use crate::crypto;
use crate::error::{display, is_damage, reason, Kind};
use crate::pathsafe::{self, WINDOWS};
use crate::restore::{display_path, Progress};
use crate::store::{self, ArchiveCursor};
use crate::vault::{Entry, Index, Keys, VaultHeader};

#[derive(Default, Debug)]
pub struct VerifyReport {
    pub files: u64,
    pub bytes: u64,
    pub not_stored: u64,
    pub incomplete: u64,
    pub problems: Vec<String>,
}

pub fn verify(h: &VaultHeader, keys: &Keys, idx: &Index, progress: bool, checked: &mut Checked) -> VerifyReport {
    let names = pathsafe::root_dirs(&idx.roots, WINDOWS);
    let mut rep = VerifyReport::default();
    let stored = base::merge_equal(idx, (0..idx.entries.len()).filter(|&i| idx.entries[i].stored()).collect());
    rep.not_stored = idx.entries.iter().filter(|e| e.is_file() && !e.stored()).count() as u64;
    rep.incomplete = stored.iter().filter(|&&i| idx.entries[i].incomplete()).count() as u64;

    if h.version == 1 {
        let prog = Progress::new(progress, "Verifying", stored.len() as u64, crate::text::total(stored.iter().map(|&i| idx.entries[i].size())));
        // Each blob once; every entry that uses it must name the same content.
        let mut by_blob: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for &i in &stored {
            by_blob.entry(idx.entries[i].b.as_deref().unwrap_or("")).or_default().push(i);
        }
        for (b, users) in by_blob {
            let res = store::read_blob(h, keys, b, &mut io::sink(), |n| prog.add_bytes(n));
            for &i in &users {
                let e = &idx.entries[i];
                let disp = display_path(&names, e);
                let hx = e.h.as_deref().unwrap_or("");
                match &res {
                    Ok((sha, _)) if crypto::hex(sha) == hx => {
                        if let Some(want) = crypto::unhex::<32>(hx) {
                            if crypto::blob_id(&keys.name, &want) != b {
                                rep.problems.push(format!("{disp}: stored under an id that does not match its content"));
                                continue;
                            }
                        }
                        rep.files += 1;
                        rep.bytes = rep.bytes.saturating_add(e.size());
                    }
                    Ok(_) => rep.problems.push(format!("{disp}: its stored content does not match its SHA-256")),
                    Err(err) if err.kind == Kind::NotFound => rep.problems.push(format!("{disp}: its stored file is missing ({})", display(&store::blob_path(h, b).unwrap_or_default()))),
                    Err(err) => rep.problems.push(format!("{disp}: {}", err.message.trim_end_matches('.'))),
                }
                prog.add_file();
            }
        }
        prog.done();
        return rep;
    }

    // The complete copy this version needs, unless it cannot be used at all.
    let needed = idx.base.as_ref().map(|b| (b.snapshot_id.as_str(), complete_copy(h, keys, idx, &stored)));
    let copy_files: Vec<u64> = match &needed {
        Some((id, Ok((base, _)))) if !checked.done.contains_key(*id) => base.entries.iter().filter(|e| e.stored()).map(|e| e.size()).collect(),
        _ => vec![],
    };
    let own: Vec<u64> = stored.iter().map(|&i| &idx.entries[i]).filter(|e| !e.in_base()).map(|e| e.size()).collect();
    let prog = Progress::new(progress, "Verifying", (own.len() + copy_files.len()) as u64, crate::text::total(own.iter().chain(&copy_files).copied()));
    let mut count = |e: &Entry| {
        rep.files += 1;
        rep.bytes = rep.bytes.saturating_add(e.size());
    };

    let mine = checked.check(h, keys, idx, &prog);
    for &i in stored.iter().filter(|&&i| mine.ok[i]) {
        count(&idx.entries[i]);
    }
    rep.problems.extend(mine.problems.iter().cloned());
    match needed {
        None => {}
        Some((id, Err(fault))) => rep.problems.push(fault.error(id).message),
        Some((id, Ok((base, at)))) => {
            let copy = checked.check(h, keys, &base, &prog);
            for (i, n) in at {
                if copy.ok[n] {
                    count(&idx.entries[i]);
                }
            }
            rep.problems.extend(copy.problems.iter().map(|p| format!("The complete copy {id}: {p}")));
        }
    }
    prog.done();
    rep
}

/// The index of the complete copy `idx` needs, and for each marked entry of `idx` its position
/// there. The archive must be in the folder; reading it to the end checks the rest.
#[allow(clippy::type_complexity)]
fn complete_copy(h: &VaultHeader, keys: &Keys, idx: &Index, stored: &[usize]) -> Result<(Index, Vec<(usize, usize)>), Fault> {
    let base = base::load(h, keys, idx, true)?;
    let marked: Vec<usize> = stored.iter().copied().filter(|&i| idx.entries[i].in_base()).collect();
    let at = base::positions(&base, idx, &marked)?;
    let path = h.archive_path(&base.id);
    if std::fs::metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Err(Fault::Missing(path));
    }
    Ok((base, marked.into_iter().zip(at).collect()))
}

/// What reading one archive to its end gave.
struct ArchiveCheck {
    /// By position in the archive's own index: stored in this archive, and its content matched.
    ok: Vec<bool>,
    problems: Vec<String>,
}

/// The complete copies already read, so each is read once however many versions need it.
#[derive(Default)]
pub struct Checked {
    done: HashMap<String, Rc<ArchiveCheck>>,
    /// Archives read so far.
    pub archives_read: u64,
}

impl Checked {
    /// Reads the archive of `idx` completely against that index.
    fn check(&mut self, h: &VaultHeader, keys: &Keys, idx: &Index, prog: &Progress) -> Rc<ArchiveCheck> {
        if let Some(c) = self.done.get(&idx.id) {
            return c.clone();
        }
        self.archives_read += 1;
        let c = Rc::new(check_archive(h, keys, idx, prog));
        if idx.base.is_none() {
            self.done.insert(idx.id.clone(), c.clone());
        }
        c
    }
}

fn check_archive(h: &VaultHeader, keys: &Keys, idx: &Index, prog: &Progress) -> ArchiveCheck {
    let names = pathsafe::root_dirs(&idx.roots, WINDOWS);
    let mut out = ArchiveCheck { ok: vec![false; idx.entries.len()], problems: vec![] };
    let mut c = match ArchiveCursor::open(h, keys, idx) {
        Ok(c) => c,
        Err(err) => {
            out.problems.push(err.message);
            return out;
        }
    };
    // A read error says nothing about the archive itself.
    let state = |err: &io::Error| if is_damage(err) { "is damaged" } else { "could not be read" };
    for (i, e) in idx.entries.iter().enumerate() {
        if !store::in_archive(e) {
            continue;
        }
        let disp = display_path(&names, e);
        let res = c.expect(e).and_then(|_| if e.is_file() { c.copy_file(&mut io::sink(), |n| prog.add_bytes(n)).map(Some) } else { Ok(None) });
        match res {
            Ok(Some(sha)) => {
                if Some(sha) == e.h.as_deref().and_then(crypto::unhex::<32>) {
                    out.ok[i] = true;
                } else {
                    out.problems.push(format!("{disp}: its stored content does not match its SHA-256"));
                }
                prog.add_file();
            }
            Ok(None) => {}
            Err(err) => {
                let left = idx.entries[i..].iter().filter(|e| e.is_file() && store::in_archive(e)).count();
                out.problems.push(format!("The archive {} {} at \"{disp}\": {}. {} not checked.", display(&c.path), state(&err), reason(&err), crate::text::plural(left as u64, "file was", "files were")));
                return out;
            }
        }
    }
    if let Err(err) = c.finish() {
        out.problems.push(format!("The archive {} {}: {}.", display(&c.path), state(&err), reason(&err)));
    }
    out
}
