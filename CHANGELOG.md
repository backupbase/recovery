# Changelog

## 0.2.0 (2026-12-26)

- Reads backups that save only what changed (format version 3, Backup Base 2.1 and later). Most versions of such a backup hold only the files that changed since the last complete copy. `list`, `files`, `restore` and `verify` work with them as with any other version.
- To restore such a version, the tool also needs the complete copy it was made from: the `.bba` and `.bbs` files of both versions, which are all in the backup's `archives` folder. Keep and copy the whole backup folder. `list` shows which complete copy a version needs, and whether it is missing.
- Before `restore` writes anything, it checks that what the chosen files need is there, that the archives of such a version have the recorded size, that the indexes can be read, and that the complete copy is the one the version was made from. When something is missing (exit code 4) or another check fails (exit code 5, or 1 when the disk or a permission keeps the tool from reading a file), nothing is restored. The message says what is wrong, and names an older version that can be restored now, when there is one. Damage inside an archive is found only while it is read: the files before it are restored, the rest is listed, and the exit code is 5.
- New option `restore --partial`: restores the files that are in the folder when part of the version is missing or damaged, and reports the rest (exit code 5).
- `verify` checks a version that holds only what changed together with the complete copy it needs. With `--all`, each complete copy is read once.
- Versions 0.1.1 to 0.1.4 of this tool, and Backup Base before 2.1, cannot open a backup once it has saved only what changed, not even its complete copies: they say it was made by a newer version (exit code 4 in this tool) and change nothing. Other backups in the same folder still work with them.
- When a version that holds only what changed lists a file of its complete copy twice (same path, size and content), the file is restored and counted once, and this is not reported as damage. Any other two files listed under one path are both restored, one of them under another name.
- Backups that always save a complete copy are restored in the same way as before. These details changed for them too:
  - An index in `archives` whose `snapshot_id` is missing or is not its file name is refused as damaged (exit code 5). Version 0.1.4 did not check that. The other new rules for an index are in FORMAT.md, "What a reader checks and refuses".
  - A read error part way through an archive (a disk or network problem) is reported as "could not be read", and `restore` then ends with exit code 1. Before, it was called damage, with exit code 5. `verify` uses the new words too, and its exit code stays 5.
  - When a file cannot be written (for example because the disk is full), the archive is no longer reported as damaged at the next file: the restore goes on with it.
  - Totals of file sizes stop at the largest possible number when an index states impossible sizes, instead of starting again at 0.
- FORMAT.md: the new section "Format v3: versions that hold only what changed".

## 0.1.4 (2026-12-25)

- A version whose index says a newer format than this tool knows is refused (exit code 4), with the Backup Base version that made it, instead of being read by guesswork or called damaged. No released Backup Base writes one. An index that belongs to another backup is refused as damage.
- When the newest version's archive is not in the backup folder yet (the folder may still be syncing), `restore` still stops with exit code 4, and now names the newest older version that can be restored now, with its `--version` value.
- File and folder names below a backed-up folder follow exactly the rule of the Backup Base app, written down in FORMAT.md ("Names below a root"). On Windows every trailing dot and space becomes `_` (`trail. ` is restored as `trail__`, not `trail._`), a name of only dots and spaces is refused, `\` separates names, and a path that starts like a drive letter (`C:x`, directly in the backed-up folder) or with `\` is refused and listed. On macOS and Linux nothing changes: those are ordinary names there and are restored as they are.
- A `(restored)` name keeps a long extension while the whole name fits, as the app does.
- FORMAT.md: what a reader checks in an index, when a change needs a new version of the format, how Linux links made in WSL are stored, what depends on public-key cryptography (nothing), and corrections.
- Release builds use one exact Rust version.
- Every release now has two signatures on `SHA256SUMS`: `SHA256SUMS.minisig` (minisign, Ed25519) and `SHA256SUMS.mldsa87.sig` (ML-DSA-87, FIPS 204, a post-quantum signature next to the classical one). Both public keys are in this repository, and the README says how to check a download with them.
- `serde` 1.0.230 instead of 1.0.229, which was withdrawn (yanked) from crates.io.

## 0.1.3 (2026-09-29)

- A backed-up folder whose name starts with a dot is restored under its own name: `~/.ssh` goes to `<target>/.ssh`, not `<target>/ssh`, and `~/.claude` backed up next to `~/claude` goes to `<target>/.claude`, not `<target>/claude (2)`. Backup Base 1.1.3 and earlier recorded these names without the dot, so the folder name now comes from the last part of the folder's original path (made on macOS or Windows alike), and from the recorded name only when the path gives no usable one. `files` shows the same names.
- `--path` takes these names. A `--path` that matches nothing is also tried with the recorded names, so `--path ssh/config` still works for a backup made before Backup Base 1.1.4 when no backed-up folder now has the name `ssh` (a folder now named `ssh`, such as `~/ssh`, wins).
- A macOS folder whose name contains `\` keeps it (only a path made on Windows is split on `\`). Folder names that differ only in Unicode form (`café` typed two ways) are made unique like names that differ only in case, and a ` (2)` suffix no longer makes a long name go past 255 bytes.
- A backed-up folder with no usable name is restored as `Folder <n>` counting from 1, as the app does (it counted from 0).
- On Windows, a folder that was hidden when it was backed up (such as a dot folder) is hidden again after the restore, as files already were and as the app does.

## 0.1.2 (2026-09-28)

Documentation only, no code changes: the README says precisely who wrote this implementation, and suggests keeping a copy of the tool, `SHA256SUMS` and `FORMAT.md` next to your backups.

## 0.1.1 (2026-09-27)

First release. (0.1.0 was published for about an hour and withdrawn; 0.1.1 has the same code.)

- Reads backup format version 1 (one encrypted file per file, Backup Base 1.0.x) and version 2 (one encrypted archive per run, Backup Base 1.1.0 and later).
- Commands: `list`, `files`, `restore`, `verify`.
- Restores never overwrite: a new or empty target folder, or `--keep-both`.
- Never restores into a backup folder, into the folder that holds the backup being read (the synced "Backup Base" folder), into a folder that holds a backup folder, or into anything inside those (exit code 2). With `--keep-both`, such a folder found inside the target is skipped and listed (exit code 6). Paths are compared by their real path, on Windows ignoring case, and a target that does not exist yet is judged by the nearest folder above it.
- Restores file contents (checked against their SHA-256), modification times, read-only settings and, on macOS and Linux, permissions and symbolic links that point inside the target folder.
- When the newest version cannot be read, `restore` and `files` use the newest version that can be read, print a warning and end with exit code 5 (as `verify` does).
- Ctrl+C stops a restore at the next piece of data, removes the temporary file being written, says how many files were restored, and ends with exit code 130. A second Ctrl+C stops at once.
- `list` ends with exit code 5 when a version's index is damaged.
- Passcode from a prompt that does not show what is typed, the `BB_PASSCODE` environment variable, or `--passcode-file` (UTF-8, or UTF-16 with a byte order mark as Windows PowerShell 5.1 writes it).
- Tested against the format's known-answer vectors and against backups made by the Backup Base app on macOS and Windows.
