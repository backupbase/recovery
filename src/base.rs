//! The complete copy that a version with only what changed needs (FORMAT.md "Format v3"): its
//! index and archive are found and checked here before anything is read from them.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::error::{corrupt, display, is_damage, not_found, Error, Kind, Result};
use crate::store::ArchiveCursor;
use crate::vault::{Entry, Index, Keys, VaultHeader};

/// Why the complete copy cannot be used.
#[derive(Debug)]
pub enum Fault {
    /// Its index or its archive (named here) is not in the folder.
    Missing(PathBuf),
    /// Its index or its archive (named here) is damaged or has another size.
    Damaged(PathBuf),
    /// The copy under that name is not the one the version was made from.
    NotTheOne,
    /// Reading failed (disk, permissions): says nothing about the copy itself.
    Unread(Error),
}

impl Fault {
    pub fn error(&self, id: &str) -> Error {
        match self {
            Fault::Missing(p) => not_found(format!(
                "This version holds only what changed. It also needs the complete copy {id} ({}), which is not in the backup folder. If the folder is still syncing, wait for it to finish, then try again.",
                display(p)
            )),
            Fault::Damaged(p) => corrupt(format!("This version holds only what changed. It also needs the complete copy {id} ({}), which is damaged or not complete.", display(p))),
            Fault::NotTheOne => corrupt(format!("This version holds only what changed since the complete copy {id}. The copy with that name in the folder is not the one it was made from.")),
            Fault::Unread(e) => Error::new(Kind::Io, format!("This version holds only what changed. It also needs the complete copy {id}, which could not be read. {}", e.message)),
        }
    }
}

/// Reads the index of the complete copy `idx` needs and checks that it is the recorded one.
pub fn load(h: &VaultHeader, keys: &Keys, idx: &Index, entries: bool) -> std::result::Result<Index, Fault> {
    let want = idx.base.as_ref().ok_or(Fault::NotTheOne)?;
    let id = want.snapshot_id.as_str();
    let (base, named) = h.read_index_as_named(keys, id, entries).map_err(|e| match e.kind {
        Kind::NotFound => Fault::Missing(h.index_path(id)),
        Kind::Io => Fault::Unread(e),
        Kind::NewerFormat => Fault::NotTheOne,
        _ => Fault::Damaged(h.index_path(id)),
    })?;
    let recorded = base.archive.as_ref().is_some_and(|a| a.size == want.size && a.sha256 == want.sha256);
    // Never a second step: a complete copy needs nothing else.
    if named.as_deref() != Some(id) || base.base.is_some() || !recorded || base.roots != idx.roots {
        return Err(Fault::NotTheOne);
    }
    Ok(base)
}

/// Whether an entry of the complete copy's index is the content that a marked entry stands for.
pub fn same_content(base: &Entry, marked: &Entry) -> bool {
    base.stored() && base.c.is_none() && base.s == marked.s && base.h == marked.h
}

/// An index can list one path more than once. Marked entries that are equal in root, path, size
/// and hash stand for one file: of the entries `picked` (positions in `idx`), only the last of
/// such equal ones stays. Every other entry stays, also a different one of the same path.
pub fn merge_equal(idx: &Index, mut picked: Vec<usize>) -> Vec<usize> {
    let mut seen = HashSet::new();
    picked.reverse();
    picked.retain(|&i| {
        let e = &idx.entries[i];
        !e.in_base() || seen.insert((e.r, &e.p, e.s, &e.h))
    });
    picked.reverse();
    picked
}

/// For each of the marked entries `wanted` (positions in `idx`) the position in the complete
/// copy's index that holds its content; `NotTheOne` when one is not there.
pub fn positions(base: &Index, idx: &Index, wanted: &[usize]) -> std::result::Result<Vec<usize>, Fault> {
    let mut at: HashMap<(u32, &str), Vec<usize>> = wanted.iter().map(|&i| ((idx.entries[i].r, idx.entries[i].p.as_str()), Vec::new())).collect();
    for (n, e) in base.entries.iter().enumerate() {
        if let Some(v) = at.get_mut(&(e.r, e.p.as_str())) {
            v.push(n);
        }
    }
    wanted
        .iter()
        .map(|&i| {
            let e = &idx.entries[i];
            at[&(e.r, e.p.as_str())].iter().copied().find(|&n| same_content(&base.entries[n], e)).ok_or(Fault::NotTheOne)
        })
        .collect()
}

/// Opens the archive of the complete copy, whatever its size is.
fn open_archive(h: &VaultHeader, keys: &Keys, idx: &Index) -> std::result::Result<ArchiveCursor, Fault> {
    let want = idx.base.as_ref().ok_or(Fault::NotTheOne)?;
    let path = h.archive_path(&want.snapshot_id);
    ArchiveCursor::open_file(path.clone(), keys, want.size, &want.sha256).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Fault::Missing(path),
        _ if is_damage(&e) => Fault::Damaged(path),
        _ => Fault::Unread(crate::error::from_read(e, "the archive", &path)),
    })
}

/// The complete copy's index and archive, checked for the marked entries `wanted`.
pub fn open(h: &VaultHeader, keys: &Keys, idx: &Index, wanted: &[usize]) -> std::result::Result<(ArchiveCursor, Index), Fault> {
    let base = load(h, keys, idx, true)?;
    positions(&base, idx, wanted)?;
    let c = open_archive(h, keys, idx)?;
    if !c.size_matches() {
        return Err(Fault::Damaged(c.path));
    }
    Ok((c, base))
}

/// For `--partial`: the archive as far as it goes, and its index only when that can be used
/// (without it the archive is read by name).
pub fn open_partly(h: &VaultHeader, keys: &Keys, idx: &Index, wanted: &[usize]) -> std::result::Result<(ArchiveCursor, Option<Index>), Fault> {
    let c = open_archive(h, keys, idx)?;
    let base = load(h, keys, idx, true).ok().filter(|b| positions(b, idx, wanted).is_ok());
    Ok((c, base))
}

/// The archive of a version itself. For one that holds only what changed it must have the size
/// its index states (for a complete copy the caller warns).
pub fn open_own(h: &VaultHeader, keys: &Keys, idx: &Index) -> Result<ArchiveCursor> {
    let c = ArchiveCursor::open(h, keys, idx)?;
    if idx.base.is_some() && !c.size_matches() {
        return Err(corrupt(format!("The archive for this version ({}) is damaged or not complete. If the folder is still syncing, wait for it to finish, then try again.", display(&c.path))));
    }
    Ok(c)
}
