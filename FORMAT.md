<!-- The published Backup Base vault format specification: the same text the app is built from, without references to the app's private source code. -->

# Backup Base vault format (versions 1, 2 and 3)

This is the on-disk format the app writes into the user's synced folder. It is a public contract: a vault written by any released version must stay restorable by every later version, on either OS. Change it only by adding a new `version` and keeping the reader for old ones.

Three versions exist, and the app (2.1 and later) reads and writes all of them:

- **Version 1, files layout** (app 1.0.x): one encrypted blob per distinct file content, deduplicated, plus one encrypted snapshot index per run. Everything from "Layout" to "Renaming a backup set" below describes it.
- **Version 2, archive layout** (app 1.1.0 and later): one encrypted archive plus one encrypted index per run that changed something. Every new backup set is version 2. See "Format v2: one archive per run" below; it reuses v1's cryptography, `vault.bbv` key wrap, `writer.json`, encrypted file format and snapshot JSON, and says exactly what differs.
- **Version 3, archive layout with changes versions** (app 2.1 and later): version 2 plus versions that hold only what changed since an earlier complete copy. See "Format v3: versions that hold only what changed" at the end, which says exactly what differs from version 2.

A version 1 vault stays version 1. A version 2 vault becomes version 3 when it gets its first changes version, and stays version 3. Sets made by 1.0.x (version 1) keep backing up and restoring. The engine picks the code path from `vault.bbv`'s `version`.

Goals, from the website's promises: files are encrypted on the device with the user's passcode (AES-256) before they reach the synced folder; the cloud sees only sealed files; any file or folder can be restored, on any computer, with only the passcode.

## Changing the format

- **A new kind of entry (a new `k`), or any change that makes an old reader misread an index or archive, needs a new `version` (or a new `layout` of version 2 or 3) in `vault.bbv`.** Apps read an unknown `k` as damage and pass over that version, and so does the published recovery tool; and before 0.1.4 the tool did not read the index's own `v`. So raising only `v` in the index is not enough: `vault.bbv` is what every released reader checks first and refuses with a clear message. Version 3 follows this rule. A new optional field that readers may ignore needs no new version.
- **A change to how the app writes `roots` (their names, order or paths) costs each affected version 2 set one full archive.** Change detection compares the roots with the newest version's, so the first run after such an update saves everything again even when no file changed. (A version 1 set writes one new index and does not read its files again, unless a root's `path` changed.)

## Layout

The user picks a **destination root**, normally a folder inside a synced location, e.g. `~/Library/CloudStorage/OneDrive-Personal/Backup Base` or `C:\Users\Alex\OneDrive\Backup Base`. Each backup set gets its own **vault** folder inside it, named after the set (sanitised: strip `\/:*?"<>|` and control chars, trim dots/spaces, max 80 chars; if a folder with that name exists and is not empty, whether or not it is a vault, append ` (2)`, ` (3)`...; an empty one is used).

```
<destination root>/
  HOW-TO-RESTORE.txt                    plaintext help, no secrets, rewritten after each run
  <Set name>/                           a vault
    vault.bbv                           JSON header (plaintext, contains no secret)
    writer.json                         which device currently backs up into this vault
    snapshots/
      20260925T150000Z-3fa9c2d1.bbs     encrypted snapshot index (one per run that changed something)
    data/
      7f/7fk2m9qz4x8b1c3d5e6g7h8j9k.bbk  encrypted file content, name = scrambled id
```

- File names under `data/` reveal nothing about the file (keyed HMAC of the content hash).
- Snapshot names reveal only the time of the run, which the cloud already knows from file times.
- Nothing else is left in the vault. Temporary files exist only while something is written: in the app's local staging folder, or, when the vault is on another volume than the app's data folder, in `<vault>/.staging/` (see "Writing").

What is **not** secret: the vault folder's name and the `name` in vault.bbv (the backup set's name, also listed in HOW-TO-RESTORE.txt), the number of blobs (about one per distinct file) and their approximate sizes, and when they change. vault.bbv's `name`, `created_at` and `created_by` are plain metadata outside the key wrap: anyone who can write the folder can change them, so they are shown as a label only and never trusted for anything else.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Passcode to key-encryption key (KEK) | Argon2id v19, m = 65536 KiB, t = 3, p = 1, 32-byte output, 16-byte random salt (readers accept any salt of 8 bytes or more) |
| Master key (MK) | 32 random bytes from the OS CSPRNG, generated once per vault |
| MK wrapping | AES-256-GCM(KEK), 12-byte random nonce, AAD = `"backupbase-vault-v1:" + vault_id` |
| Subkeys | HKDF-SHA256(ikm = MK, salt = the 16 raw bytes of `vault_id` (UUID), info = label) |
| `K_data` | info `"bb/v1/data"`: file-content encryption |
| `K_snap` | info `"bb/v1/snap"`: snapshot encryption |
| `K_name` | info `"bb/v1/name"`: blob ids |
| Blob id | `HMAC-SHA256(K_name, SHA-256(plaintext))`, first 16 bytes, encoded as 26 chars of lowercase Crockford base32 (`0123456789abcdefghjkmnpqrstvwxyz`, no padding), most significant bit first: each char is the next 5 bits, so the 26th char holds the last 3 bits followed by 2 zero bits |
| Content encryption | AES-256-GCM in the STREAM construction (below) with a per-file key |
| Per-file key | HKDF-SHA256(ikm = `K_data` or `K_snap`, salt = the file's 24-byte `file_salt`, info = `"bb/v1/file"`) |
| Compression | zstd level 3, applied before encryption, skipped for already-compressed content |

The passcode is normalised to Unicode NFC and encoded as UTF-8 before Argon2id, so a passcode typed on macOS (NFD input) and Windows gives the same key.

A wrong passcode is detected by the GCM tag failing when unwrapping MK. There is no other verifier.

Changing the passcode re-wraps the same MK with a new salt and KEK (keeping the vault's stored KDF parameters) and atomically replaces `vault.bbv`. Data files are untouched. The old passcode no longer opens the current `vault.bbv`, but it still opens any older copy of `vault.bbv`, and sync services keep those (OneDrive, SharePoint and Google Drive version history, recycle bins). Such a copy holds the same MK, so it decrypts versions written after the change too. To retire an old passcode completely, start a new backup set (a new vault has a new MK) and delete the old one. The app's Change passcode dialog says this.

## Post-quantum

A vault of any version uses no public-key cryptography, only Argon2id, AES-256-GCM, HKDF and HMAC with SHA-256, and SHA-256 hashes. So nothing in it depends on elliptic curves, and its secrecy rests on the passcode.

## vault.bbv

```json
{
  "format": "backupbase-vault",
  "version": 1,
  "vault_id": "3b0f0e2c-7a8e-4d4b-9f6c-2f1f3c7d9a10",
  "name": "Documents",
  "created_at": "2026-09-25T15:00:00Z",
  "created_by": { "app_version": "1.0.0", "os": "macos" },
  "kdf": { "alg": "argon2id", "v": 19, "m_kib": 65536, "t": 3, "p": 1, "salt": "<base64 std, 16 bytes>" },
  "wrapped_key": { "alg": "aes-256-gcm", "nonce": "<base64 std, 12 bytes>", "ct": "<base64 std, 48 bytes = 32 key + 16 tag>" }
}
```

Readers must reject `format` other than `backupbase-vault` and `version` they do not know (above 3), or a version 2 or 3 `layout` they do not know, with a clear message ("This backup was made by a newer version of Backup Base. Update the app to open it.").

KDF parameters: writers create every vault with the v1 values above (m 65536 KiB, t 3, p 1); a passcode change keeps the parameters already stored in the vault. Readers use the parameters stored in `kdf`, as long as they are within bounds (m 8 KiB to 1 GiB, i.e. 8..=1048576 KiB; t 1..=16; p 1..=8; and m >= 8 x p, Argon2's own minimum), and reject anything outside them as `corrupt` before running Argon2, so a tampered header cannot make the app allocate huge memory or spin for minutes.

Reader error codes (the names the app uses): `not_a_vault` (no vault.bbv, not JSON, or `format` is not `backupbase-vault`), `newer_format` (`version` above 3 or a version 2 or 3 `layout` this reader does not know, see "Format v2" and "Format v3"; or an unknown `kdf.alg` / `kdf.v` / `wrapped_key.alg`), `corrupt` (a missing or malformed field, `vault_id` not a UUID, KDF parameters out of bounds, a salt under 8 bytes, a nonce that is not 12 bytes, `ct` that is not 48 bytes), `wrong_passcode` (the key wrap does not authenticate). Blobs and snapshots that fail authentication are `corrupt`; a missing blob is `not_found`.

## writer.json

```json
{ "device_id": "<app install uuid>", "device_name": "Alex's MacBook Pro", "os": "macos", "updated_at": "2026-09-25T15:00:00Z" }
```

A vault has one writer. Before a backup run the engine reads `writer.json`: if it names a different device, the run stops with "Another computer (Alex's MacBook Pro) is backing up into this folder" and the UI offers **Take over**, which rewrites it. Restore never needs to be the writer. This keeps GC safe without distributed locking.

`writer.json` separates computers. On one computer, two copies of the app for the same user share a device id, so the app also holds an exclusive lock file in its own data folder (`locks/<hash of the vault folder>.lock`, not in the vault) for the whole backup run including retention and GC, and for a passcode change; a second copy stops with `already_running`.

## Encrypted file format (`.bbk` data and `.bbs` snapshots)

Header, 32 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `42 42 4B 31` ("BBK1") |
| 4 | 1 | kind: `1` data, `2` snapshot |
| 5 | 1 | flags: bit 0 = zstd compressed; other bits 0 |
| 6 | 1 | segment size as log2; v1 writers use `20` (1 MiB); readers accept 16..24 |
| 7 | 1 | reserved, 0 |
| 8 | 24 | `file_salt`, random |

Body: the plaintext (after compression when flag set) is split into segments of exactly `2^seglog` bytes; the final segment holds the remainder and may be 0 bytes (an empty file is one empty final segment). Every segment is sealed with AES-256-GCM:

- key: the per-file key
- nonce (12 bytes): segment index as big-endian u64 (8 bytes) || `00 00 00` || last-flag (`01` for the final segment, `00` otherwise)
- AAD: the 32 header bytes
- output: ciphertext || 16-byte tag

So every non-final segment is `2^seglog + 16` bytes on disk and the final one is `len + 16`. A reader decrypts segment by segment; a segment is final when it is followed by EOF. If the plaintext length is an exact multiple of the segment size, the last full segment carries the final flag and no empty segment follows. Truncation, reordering, splicing between files and header tampering all fail authentication. The reader must never output plaintext from a segment whose tag failed, and must treat "EOF before a final-flagged segment" as corruption.

Compression is skipped (flag clear) for files whose extension is in a known-compressed list (jpg jpeg png gif webp heic heif avif mp4 m4v mov mkv avi webm mp3 m4a aac flac ogg opus zip 7z rar gz tgz bz2 xz zst lz4 dmg iso pkg msi docx xlsx pptx odt ods odp epub jar apk ipa pdf) and for files under 64 bytes. Readers must support both.

## Snapshot index (`.bbs`)

Decrypts (and decompresses) to UTF-8 JSON:

```json
{
  "v": 1,
  "vault_id": "3b0f0e2c-...",
  "snapshot_id": "20260925T150000Z-3fa9c2d1",
  "created_at": "2026-09-25T15:00:00Z",
  "device": { "id": "<uuid>", "name": "Alex's MacBook Pro", "os": "macos", "app_version": "1.0.0" },
  "roots": [ { "id": 0, "path": "/Users/alex/Documents", "name": "Documents" } ],
  "entries": [
    { "r": 0, "p": "",                    "k": "d", "m": 1727276400000, "mode": 493 },
    { "r": 0, "p": "Contracts",           "k": "d", "m": 1727276400000, "mode": 493 },
    { "r": 0, "p": "Contracts/nda.pdf",   "k": "f", "s": 1153433, "m": 1726650000000, "mode": 420, "h": "<sha256 hex of plaintext>", "b": "7fk2m9qz4x8b1c3d5e6g7h8j9k" },
    { "r": 0, "p": "current",             "k": "l", "t": "Contracts/nda.pdf", "m": 1726650000000 }
  ],
  "stats": { "files": 1, "dirs": 2, "links": 1, "bytes": 1153433, "new_files": 1, "new_bytes": 1153433, "skipped": 0 }
}
```

- `r` root id, `p` path relative to that root with `/` separators (never leading `/`, never `..`; the root itself is `""`), `k` kind (`f` file, `d` directory, `l` symlink), `s` size, `m` mtime in Unix milliseconds, `mode` Unix permission bits (macOS; omitted on Windows), `attr` Windows attribute bits we restore (1 readonly, 2 hidden; omitted on macOS), `h` SHA-256 of plaintext, `b` blob id, `t` symlink target (stored, never followed).
- `roots[].name` is the backed-up folder's own name (app 1.1.4 and later): `\/:*?"<>|` and control characters dropped, whitespace and trailing dots trimmed, at most 80 characters, leading dots kept (`.ssh`); an empty result (a root of `/`) is `Backup`. Names are made unique ignoring case with ` (2)`, ` (3)`. The app uses it in Activity lines and messages. Indexes written before app 1.1.4 may hold a name without its leading dot (`.ssh` as `ssh`, and `.claude` as `claude (2)` when `claude` was also backed up), which is why readers take the restored folder's name from `path` (see "Restore", Chosen folder).
- Readers check that an index is one they can read and belongs to this vault: `v` above 2 is `newer_format` (checked even when the rest of the JSON does not parse), `v` 2 is a changes version and valid only with `"layout": "changes"` (see "Format v3"), and a `vault_id` that is not the one in `vault.bbv` is `corrupt`. The app also treats a `snapshot_id` that is not the file's name as `corrupt`, and so does the published recovery tool from 0.2.0, for indexes in `archives/`. The published recovery tool refuses a `v` it does not know and a wrong `vault_id` from 0.1.4, and names the app version that made a newer index (`device.app_version`).
- Entries are sorted by (`r`, `p`) so readers can build a tree in one pass.
- A root may list only some entries of its folder, and may have no entry for the folder itself (no entry with `p` `""`, and in version 2 no `r<root id>/` entry in the archive). Readers show entries whose parent folder is not listed at the top of their root, and create the folders they need when restoring; they change no permissions or times of a folder that is not listed. The app (1.1.9 and later) saves single chosen files this way, under a root whose `path` is their parent folder: files chosen from one folder share one root, which lists only them. Whether a source is a file or a folder follows what is on the disk at the start of each run: a chosen file that has become a folder at the same path is saved as a folder root from then on, and the reverse. A source that is missing, unreadable, a link or a special file keeps the kind it had.
- `stats.new_files` / `new_bytes`: files whose content was not in the vault before this run (new or edited files). A renamed or moved file whose content is already stored, or a file only touched, does not count.
- Snapshot file name: `YYYYMMDDTHHMMSSZ-<8 random hex>.bbs` in UTC, with a real date and time; lexical order is time order. A new name follows the run's **baseline**: the newest snapshot **that decrypts** and is dated at most 10 minutes past the run's clock (only when no such snapshot exists, the newest one that decrypts). When the run's time (whole seconds) is not later than the baseline's (two runs in one second, or the clock went back), the new snapshot's `created_at` and name use its time plus 1 second, but never more than 10 minutes past the run's clock. The writer checks the name is valid before writing.
- A version dated far in the future (this computer's clock was wrong once) is therefore not followed and not the baseline: later versions get their real time, sort before it, and change detection compares with them, so it cannot make every run write a new version. It stays in the list: Restore shows it first (as the latest), and retention keeps it as the newest version, until real time passes its date.
- Files in `snapshots/` that are not versions this vault can read (a name that is not a valid snapshot id, such as a sync conflict copy, or a file that does not decrypt) are ignored: never listed for restore, never the "newest", never deleted, and reported once in the app's Activity.
- Readers bound what an index may cost (v1 snapshots and v2 indexes alike): its zstd window at most 2^24 bytes, and its decompressed JSON at most 64 MB plus 256 times the `.bbs` file's size (real indexes expand about 16 times: 170,000 entries are 32 MB of JSON in a 2 MB file). An index past either limit is `corrupt`, like one that does not decrypt. Listing versions parses each index while reading it, skipping the entries, and the app reads at most 4 indexes at once.

## Backup run algorithm

1. Open the vault (unwrap MK using the passcode from the keychain). Check `writer.json`. When `vault.bbv` is missing, a new vault is made only if the folder holds no versions: no `snapshots/` folder, and no files in `archives/` or `data/` (`.DS_Store` and `desktop.ini` do not count). Otherwise the run stops with `not_a_vault` and changes nothing.
2. Load the baseline (the newest snapshot that decrypts and is not dated more than 10 minutes in the future, see "Snapshot index"; if any) into a map `(root path, p) -> entry`, where root path is `roots[r].path` (not the root id `r`, so adding, removing or reordering source folders does not force a full re-read). This is the change-detection cache; there is no separate local cache.
3. Walk each root without following symlinks. Skip: sockets, fifos, devices; the destination root and the app's own data folder if they are inside a root; entries matching the set's exclude patterns (default: none). Record per-file errors (permission denied, locked by another process, vanished) and continue. On Windows a Linux symbolic link made in WSL (reparse tag `IO_REPARSE_TAG_LX_SYMLINK`, 0xA000001D) is a link too: its target is read from the reparse data (version 2, then the UTF-8 target) and it is stored like any other link. Through `\\wsl.localhost` Windows lists such links but cannot read them; they are recorded as skipped with the reason "it is a Linux link made in WSL, which Windows cannot read".
   Size, `m`, `mode` and `attr` come from each entry itself (lstat on macOS; on Windows a metadata-only open of the entry, which sharing modes do not block). Never from the copy that a Windows directory listing (FindFirstFile / FindNextFile) returns: NTFS updates that copy lazily, so it can show an old size and time for a file another app still has open, for a file changed through another hard link, and for a folder whose contents changed. If asking the entry fails for any reason other than the entry being gone, the listing's copy is used and reading the file reports the problem.
4. For each regular file: if the previous snapshot has the same path with the same `s` and `m`, reuse its entry. Otherwise stream it once: read, SHA-256 the plaintext, compress (unless skipped), encrypt into a staging file. Compute the blob id. If `data/<id[0..2]>/<id>.bbk` already exists (dedup across files and runs), delete the staging file; else move it into place (see "Writing").
   Unreadable things never erase good backups: a file that cannot be read this time (a single chosen file that cannot be found included) keeps its last good entry from the previous snapshot (when its blob still exists), and a source folder that cannot be read at all keeps all of its previous entries. Each counts in `stats.skipped` and is reported. If nothing at all could be read (every source failed), the run fails and writes no snapshot.
5. If nothing changed compared with the previous snapshot (same roots and the same entries: paths, kinds, sizes, mtimes, modes or attributes, hashes, blobs, link targets), write no snapshot; the run is still a success ("No changes since last run"). Directory mtimes do not count in this comparison: a folder's time moves whenever anything is created or deleted inside it, temporary and excluded files included, and that alone is no reason for a new version. New, removed or renamed folders, and folder mode or attribute changes, do count. A snapshot written for any other reason records the current directory mtimes.
6. Otherwise write the new snapshot (encrypted with `K_snap`), then, if verify is on, re-read every blob written in this run plus the snapshot, decrypt fully and compare SHA-256.
7. Apply retention and garbage-collect (below).
8. Rewrite `HOW-TO-RESTORE.txt` in the destination root.

A crash at any point leaves at worst orphan blobs (collected later) and never a snapshot that references a missing blob, because the snapshot is written only after all its new blobs are in place.

## Writing (sync-client safety)

Sync clients upload files as they grow and can fail when a partially written file is renamed underneath them (seen with Google Drive in the old app). So nothing is written in place:

- Stage in the app's local data folder (`<app data>/staging/<random id>/`, one subfolder per writer: a backup run, a rename, a take over) and atomically rename into the vault. If rename fails because the vault is on another volume (EXDEV / ERROR_NOT_SAME_DEVICE), that writer uses its own `<vault>/.staging/<random id>/` for the rest of its work instead (rename within one folder tree is atomic) and at the end deletes that subfolder, then `.staging` if it is empty, so a quick write never deletes a running backup's files. Leftovers of a crash are deleted when the app starts (the local folder) and when the set's next backup run starts, holding the vault lock (`<vault>/.staging`).
- `vault.bbv`, `writer.json` and snapshots use the same write-then-rename.
- fsync the staging file before rename.

## Retention and GC

Per set `retention_days` (any whole number of days from 1 to 36,500, or 0 = keep everything; the app offers days, months of 30 days and years of 365 days; app 1.0.x made sets with 30 by default, and every set made by 1.1.0 is version 2).

Retention only considers snapshots that decrypt; any other file in `snapshots/` is left alone.

- Always keep the newest snapshot.
- Keep every snapshot younger than 48 hours.
- Between 48 hours and `retention_days`: keep the newest snapshot of each calendar day (local time of the writing device).
- Delete older snapshots.
- `retention_days` is 0..=36500 (the app refuses larger values); a value too large to subtract from the current time keeps everything older, like forever.
- GC: decrypt all remaining snapshots, collect every referenced blob id, delete every `.bbk` under `data/` that is not referenced. Only the writer runs GC. GC is skipped while a snapshot with a valid name and a valid encrypted-file header (magic `BBK1`, kind 2: a file this vault could have written) fails to decrypt: never delete data on uncertainty. A file without a valid header (empty, garbage, planted) is foreign and does not hold GC back.

## Restore

- Open: given a vault folder and a passcode (or a set whose passcode is in the keychain), unwrap MK, list snapshots newest first.
- Browse: build the tree of a snapshot; directory sizes are the sum of their files.
- Restore selected entries to:
  - **Original location**: `roots[r].path` joined with `p` (converted to native separators). Root paths are chosen by whoever made the backup, so the app only restores there inside the user's home folder or a folder one of this computer's backup sets reads from (for a single chosen file of a set: that file only), never into `~/Library/LaunchAgents`, `~/Library/LaunchDaemons` or the Windows Startup folder (also not under another spelling the file system takes for the same name: names are compared in Unicode form NFD after full case mapping, so a long s counts as s and a sharp s as ss, with invisible characters left out; and also not through a link on the disk that leads there; when such a folder is itself a link, neither the link's own place nor the folder it leads to is written; on macOS `/System/Volumes/Data/<path>` counts as `/<path>`; app 1.1.9 and later), and never to a network share or device path (`\\server\share`, `\\?\`, `\\.\`); anything else is refused with a message suggesting a chosen folder. From app 2.0 the folders that start programs, this computer's own backup folders (the vault folder of each of its sets) and the app's data folder are no reason to refuse: with either target, what would land there is left out and named, and the rest is restored. The user's own links on the way to a root's path are followed as they were when the restore started; a restore never writes through a link it made itself (app 1.1.9 and later). So when a root's path is, or lies inside, the place of a selected link that is not on the disk yet, its files go into a real folder there and the link is kept beside it under a `(restored)` name. The app lists the absolute target folders and asks before an Original restore. A vault opened from another computer (its folder and `vault_id` do not both match one of this computer's sets) starts with Chosen folder selected.
  - **Chosen folder**: `<folder>/<root folder>/<p>`. The root folder is the last component of `roots[r].path`, leading dots kept. A path that starts with `/` (made on macOS) is split on `/` only, since a macOS folder name may contain `\`; any other path (made on Windows) is split on both `/` and `\`, so a backup made on either OS restores on the other. The name is not usable when it is empty, `.`, `..` or holds a NUL or `/`, or, on Windows, when it is a reserved name (CON, PRN, AUX, NUL, COM0-9, LPT0-9, CONIN$, CONOUT$, with or without an extension). On macOS a usable name is kept as it is. On Windows `<>:"|?*\` and control characters become `_`, and a last character that is a dot or space becomes `_` (only the last one: `Notes..` becomes `Notes._`, `...` becomes `.._`, `C:foo` becomes `C_foo`). When the path has no last component (`/`, `C:\`) or it is not usable, `roots[r].name` with surrounding whitespace trimmed, by the same rule; when neither is usable, `Folder <r+1>`. Names are made unique in root id order, ignoring case and Unicode normalization form (NFC), with ` (2)`, ` (3)`; the name before the suffix is shortened on a character boundary so the whole fits in 255 bytes. The app's Restore view shows each root under the same name. When `<folder>/<root folder>` is already there as a symbolic link, the app takes it for the user's own: files and folders picked inside the root, and files that were chosen on their own, are restored through it, while a folder root restored as a whole is stopped because something with its name is in the way. A link further down is never written through. The published recovery tool writes through neither.
- **Names below a root** (`p`), the same in every kind of restore and, from 0.1.4, in the published recovery tool. An entry is refused, and reported, when its path starts with `/`, holds a NUL, or has a part that is empty, `.` or `..`. On macOS and Linux everything else is kept as it is, also a name that starts like a drive letter (`W:E report.xlsx`) or with `\`. On Windows `\` separates parts as `/` does (so a macOS file `x\y` is restored as `y` in a folder `x`, and a path that starts with `\` is refused); a path that starts like a drive letter (a letter and `:`, as in `C:x`), a part of only dots and spaces (`...`) and a reserved name (the list above) are refused; `<>:"|?*` and control characters become `_`, and so does every trailing dot and space (`trail. ` becomes `trail__`). A changed name is reported. A root folder's own name follows the rule above instead, which replaces only the last character and refuses less. (Before 0.1.4 the recovery tool used the root rule for every part of the path.)
- Conflicts, when a file already exists at the target: if its SHA-256 equals `h`, skip it; otherwise follow the chosen policy, **Keep both** (default: write `name (restored).ext`, then `name (restored 2).ext`...; the name is shortened on a character boundary so it fits in 255 bytes, and an extension too long to keep is dropped) or **Replace**.
- Each file is decrypted to a temp file next to the target (`.bbrestore-<hex>.tmp`, created readable by the owner only, mode 0600 on macOS), its SHA-256 checked against `h`, its mode (macOS) applied, then renamed into place; its mtime and attributes (Windows) are applied after the rename (a temp file never carries an old time, so another restore worker's cleanup below cannot take it for a leftover). A later restore deletes such temp files older than 15 minutes (left by a crash) from the folders it writes into.
- Folders created for a root that has no entry for its own folder (single chosen files) are made for the owner only by the app from 1.1.9 (mode 0700 on macOS), because how private the original folder was is not recorded; folders that are already there are left as they are. The published recovery tool, and the app before 1.1.9, make such folders with the default permissions of the account, which other accounts on the computer can usually read.
- Directories are created as needed. Those that are themselves restored (selected, or inside a selected folder) get their recorded permission bits (`mode & 0o777`) exactly, and their mtime, as the last step, deepest first, after everything inside them is written (an existing read-only folder is made writable for the restore and set back), in the app from 2.0 also when the restore is canceled or stops with an error. A folder that has become a link meanwhile is left alone. On Windows a directory recorded as hidden (`attr` bit 2) is made hidden then too. setuid, setgid and sticky bits are recorded but never restored. A folder made only because a file or folder inside it was picked keeps the default permissions and the time it was made.
- A folder that cannot be created (a file is in the way, no permission) is reported once; everything below it is skipped without an error per file. Problems are plain sentences, never raw OS error text.
- Symlinks are recreated on macOS; on Windows they are skipped with a note (creating them needs admin or developer mode).
- Restoring onto a different OS: paths are converted, and names Windows does not allow are changed or refused, and reported (see "Names below a root").
- Not kept by format v1: extended attributes (including Finder tags and other `com.apple.*` metadata), the macOS hidden flag and other file flags (`chflags`), ACLs, and hard links (each linked name is backed up and restored as its own file; the content is stored once). A later format version could add optional fields for them (readers ignore unknown fields).

## Verify

- After each run (setting, default on): the blobs written in that run and the new snapshot, as described above.
- "Verify backup" action: decrypt every blob referenced by the newest snapshot that decrypts and compare hashes; report missing or corrupt files by path. The next backup encrypts the reported files again and says "Repaired N files that failed verification".

## Renaming a backup set

The set's name lives in the app's config and in vault.bbv's `name`. When the set is renamed and this computer is the vault's writer, the app rewrites vault.bbv with the new name (through staging, nothing else changes) and HOW-TO-RESTORE.txt; when the folder is not reachable, the next backup run does it. The rewrite happens under the vault lock, because vault.bbv also holds the wrapped key. While a backup holds the lock, that backup writes the new name when it finishes; when anything else holds it, the next backup does.

## Format v2: one archive per run

Version 2 stores each run as one encrypted archive holding the whole set, so a sync client sees one finished file per run instead of thousands of small ones. The cryptography, the key wrap, the subkeys, `writer.json` and the encrypted file format are exactly those of version 1.

### Layout

```
<destination root>/
  HOW-TO-RESTORE.txt                      plaintext help (describes both layouts)
  <Set name>/                             a vault
    vault.bbv                             version 2, layout archive
    writer.json                           as in v1
    archives/
      20260925T150000Z-3fa9c2d1.bba       the run's encrypted archive (all files of the set)
      20260925T150000Z-3fa9c2d1.bbs       its encrypted index (file list, sizes, hashes)
```

There is no `data/` and no `snapshots/` folder. An archive and its index share the snapshot id (naming and uniqueness as in v1: `YYYYMMDDTHHMMSSZ-<8 random hex>`, following the run's baseline, see "Snapshot index"). The index's presence marks a complete run: an archive without an index is an interrupted run, never a version.

What is **not** secret: the set's name (vault folder, `vault.bbv`), when each run happened and how large each archive is. Unlike v1, the number of files and their sizes are no longer visible.

### vault.bbv

The v1 header with `"version": 2` and `"layout": "archive"`:

```json
{ "format": "backupbase-vault", "version": 2, "layout": "archive", "vault_id": "...", "name": "Documents", "created_at": "...", "created_by": { ... }, "kdf": { ... }, "wrapped_key": { ... } }
```

The key wrap is unchanged (AAD `"backupbase-vault-v1:" + vault_id`), so the same passcode unwraps the master key of either version. A version 1 header has no `layout` field; a v1 `vault.bbv` rewritten by a newer app (passcode change, rename) keeps it absent, so 1.0.x still opens it. Readers: version 1 with `layout` absent or `"files"`, version 2 with `"archive"`, and version 3 with `"archive"` (see "Format v3"), are known; version 2 or 3 without a layout, or version 1 with another layout, is `corrupt`; version 2 or 3 with another layout, or a version above 3, is `newer_format`. App 1.0.x refuses version 2, and every app before 2.1 refuses version 3, with the "newer version" message.

### The archive (`.bba`)

An encrypted file in the v1 format (header, STREAM segments, per-file key `HKDF(K_data, file_salt, "bb/v1/file")`) with header **kind 3** (archive) and flag bit 0 (zstd) always set. Readers refuse kind 3 without the zstd flag, and the blob and index readers refuse kind 3, so an archive can never be read as another kind of file.

Its plaintext is a zstd stream (level 3; readers refuse frames whose window exceeds 2^24 bytes, writers use at most 2^21) of a POSIX tar stream:

- One tar entry per index entry, in exactly the index's order (`r`, then `p` by bytes), so a folder always comes before what is in it. Entry names are `r<root id>/<p>`, with a trailing `/` for folders; the root itself is `r<root id>/`.
- Entry types: `5` folder, `0` regular file, `2` symbolic link (target in `linkname`). ustar header (magic `ustar\0`, version `00`), checksum as POSIX, uid and gid 0, empty user and group names, mode `mode & 0o7777` from the index (0644 files and 0755 folders when the index has none, e.g. Windows; links are always 0777 on every OS, the index keeps no mode for them), mtime in whole seconds (`floor(m / 1000)`).
- A pax extended header (type `x`, name `././@PaxHeader`) precedes an entry whose name or link target is not plain ASCII of at most 100 bytes (`path`, `linkpath`), whose size needs more than 11 octal digits (`size`), or whose time is before 1970 or after 8^11 - 1 seconds, in the year 2242 (`mtime`; the ustar field has 11 octal digits). The ustar fields then hold an ASCII stand-in (the time clamped to that range).
- A file's data is exactly the index's `s` bytes, zero-padded to 512; folders and links have no data. The stream ends with two zero blocks and nothing after them: readers refuse any data after them. zstd skippable frames decompress to nothing, so readers pass over any that follow without a note, as any zstd reader does; they sit inside the encryption, so only someone holding the key could add them.

The tar metadata is informational: restores take paths, times, modes and attributes from the index only. A reader checks every entry against the index entry expected next: name, type, size (files) and link target (links) must match exactly, or the archive is damaged from that point on.

### The index (`.bbs`)

An encrypted file of kind 2 with `K_snap`, exactly like a v1 snapshot, holding the v1 snapshot JSON plus two fields:

```json
{
  "v": 1, "vault_id": "...", "snapshot_id": "20260925T150000Z-3fa9c2d1", "created_at": "2026-09-25T15:00:00Z",
  "layout": "archive",
  "archive": { "file": "20260925T150000Z-3fa9c2d1.bba", "size": 12402318848, "sha256": "<hex of the encrypted archive file>" },
  "device": { ... }, "roots": [ ... ],
  "entries": [ { "r": 0, "p": "Contracts/nda.pdf", "k": "f", "s": 1153433, "m": 1726650000000, "mode": 420, "h": "<sha256 hex of the stored bytes>" } ],
  "stats": { ... }
}
```

- `archive.file` must be `<snapshot_id>.bba` (readers refuse anything else), `size` and `sha256` describe the encrypted file.
- Entries are v1 entries without `b` (there are no blobs). A file entry may carry `"c": true`: the file changed while it was being read, so the stored copy (still exactly `s` bytes, `h` their hash) may be incomplete (see "A file that changes during a run").
- A file entry **without `h`** is listed but not stored: the file could not be opened (locked, no permission) or was online-only (see "Online-only cloud files") when the run was made. It has no tar entry (readers skip it when they match the archive against the index), it is not counted in `stats.files` or `stats.bytes`, Restore neither lists nor restores it (a restore of a folder holding it says so in a note), and an older version may hold its last copy. Indexes written before this rule always have `h` on files.
- `stats.new_files` / `new_bytes`: files whose path is new or whose hash differs from the previous index (a renamed file counts as new here).
- In a version 2 vault an index without `layout: "archive"` (or, from version 3 on, `layout: "changes"` with a `base`, see "Format v3", which also says why a version 2 header above such an index is accepted) and a valid `archive` object is `corrupt`; in a version 1 vault a snapshot with them is `corrupt`.

### Backup run algorithm

1. Open the vault, check and claim `writer.json` (as v1), hold the per-vault lock.
2. Load the baseline: the newest index that decrypts and is dated at most 10 minutes past the run's clock, or, only when there is none, the newest that decrypts (a version dated in the future is not compared with, see "Snapshot index"). Walk the sources with the v1 walker and skip rules (on Windows the metadata comes from the file itself); the walk also marks online-only files.
3. If every source failed, the run fails and writes nothing (as v1). The same when every source is a single chosen file and none could be stored (not opened, or online-only).
4. **Change detection** (the v1 rule without hashes): the walk equals the baseline when the roots are the same and every entry matches in path, kind, size, mtime, mode and attributes (files), mode and attributes (folders; folder times alone never count), target and mtime (links). Roots, and single chosen files, that could not be read or found this time are left out of the comparison (their last copies stay in older archives). A new archive would not hold what cannot be read, so these never count as a change by themselves:
   - a file that is online-only now (whatever the baseline holds for it);
   - a file the baseline lists without content (no `h`) that still cannot be opened (the run tries to open it, non-blocking, and reports it as skipped again); once it opens, that is a change and the next archive stores it.
   A file entry marked `c` with the walk's size and time counts as a change once: it is unchanged only when the version before the baseline also marked it `c` with the same size and time (it was already saved again once and came out incomplete again, as with a lock another app holds while it has the file open), so a lasting lock never makes every run write an archive.
   Also a change: the baseline's archive is missing or has another size than its index says, or it is known to be damaged (found by "Verify backup" or by a restore on this computer, see "When a base is missing or damaged"). When the baseline is a changes version, the same holds for the archive of its base, and it is also a change when the base's index is missing, damaged or not the recorded one. If nothing changed, nothing is written ("No changes since last run"). Otherwise the run saves a complete copy or, when the user chose that for the set, a changes version (see "When a new complete copy is saved").
5. Check free space in the local staging folder: the estimated archive size plus 64 MB. The estimate starts from today's data (the sizes of the files the run reads, online-only ones left out; for a changes version, only the files it stores) plus an overhead of 1 KiB per entry and 64 KiB. After a previous archive (whose index lists any data) it is the data times that archive's ratio of archive size to data, limited to 0.02..1.05, times 1.1, plus the overhead (when the previous version is a changes version, the ratio is `base.size` to that version's `stats.bytes`, never that of its own small archive), but never more than 5% above the data plus the overhead; on a first run it is the data plus the overhead (incompressible worst case). Not enough: the run fails with "There is not enough free space on this computer to prepare the backup..." and writes nothing. A disk that fills up anyway during the run gives the same message.
6. **Archive** in the local staging folder (the run's own `<app data>/staging/<random id>/`, always local, even when other writes fell back to `<vault>/.staging`): one pass in index order. A few reader threads open upcoming files and read their first 256 KB ahead of the writer (at most 32 files ahead, so memory stays bounded); the writer streams each file's declared size into the tar stream, hashing it, through zstd and the STREAM encryption, hashing the ciphertext. Online-only files are never opened, and neither are the marked files of a changes version (see "Format v3", What a writer does). A file that cannot be opened is reported as skipped; on macOS a file is opened without waiting and checked, and one that is no longer a regular file (a FIFO put in its place since the walk) is refused and skipped the same way. Both kinds are listed in the index without content (no `h`) and left out of the archive. A cancel ends the run without waiting for a reader stuck in an open (a network disk that stopped answering). Then fsync.
7. **Verify** the staged archive completely, before any of it reaches the synced folder: decrypt, decompress, parse every tar entry against the index, compare every file's size and SHA-256, check the end of the stream, and the ciphertext's size and SHA-256. For a changes version the archive is checked against the index entries that are in its own archive, and then every marked entry against the base's index (check 10 in "What a reader checks and refuses"). Any problem: the staged file is deleted and the run fails; nothing in the vault changed.
8. **Move in**: for a changes version, first look again that the base's index is there and its archive has the recorded size (if not, the run fails and nothing in the vault changed), then write `vault.bbv` as version 3 when it is not yet. For every version: flush the staged archive to the drive itself (F_FULLFSYNC on macOS, where plain fsync can leave it in the drive's cache), rename it to `archives/<id>.bba` (atomic) and flush the `archives/` folder, so an index can never survive a power cut that its archive does not; then write the index `archives/<id>.bbs` through staging and read it back. Across volumes (the vault on another disk than the app's data folder) the archive is first copied into this run's own subfolder `<vault>/.staging/<random id>/`, flushed, read back and compared with the verified SHA-256, then renamed. Limitation of that fallback: while the copy is written, a sync client can see a growing file of the archive's full size in `.staging` and may start uploading it; it is gone when the run ends (after a crash, the next run of the set deletes `.staging`). Every writer (a run, a rename, a take over) stages in its own subfolder and removes only that one, so a quick write never deletes a running backup's copy. A cancel during steps 6 and 7 leaves nothing behind; once step 8 starts, its two renames always finish.
9. Retention (below), then rewrite `HOW-TO-RESTORE.txt`.

A crash can leave at worst a staging file (deleted at the next start) or, between the two renames of step 8, an archive without its index; a later run deletes such an archive once it is 48 hours older than the newest complete version (so a pair still arriving from another computer through sync is never cut short).

### A file that changes during a run

The tar header declares the size the walk saw before the data follows, so the archive can never hold more or fewer bytes than declared:

- a file that shrank is padded with zeros to the declared size,
- a file that grew is cut at the declared size,
- a file whose size or modification time differs after reading (checked on the open handle), or that could not be read to the end, is also marked.

Such an entry gets `"c": true`, `h` is the hash of what was stored, the run records a warning in Activity ("... changed while being saved. The next backup saves it again"), verification passes (the archive matches its index), a restore brings the stored bytes back with a note that the copy may be incomplete (and never replaces an existing file with it, even under Replace: it is restored next to it), and the next run writes a new archive to save the file again. When that copy is marked again with the same size and time (part of the file could not be read again), the warning's line for that file says "It is saved again when it changes" (its headline is the same as before) and later runs wait for its size or time to change (step 4).

### Online-only cloud files

Cloud clients can keep a file's name and size on this computer while its content stays in the cloud until something opens it: iCloud Drive with "Optimize Mac Storage" and File Provider clients such as OneDrive on macOS (a dataless file, `st_flags` bit `SF_DATALESS` 0x40000000), OneDrive Files On-Demand and Known Folder Move on Windows (attributes `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` 0x400000, `FILE_ATTRIBUTE_RECALL_ON_OPEN` 0x40000 or `FILE_ATTRIBUTE_OFFLINE` 0x1000). Every complete copy reads every file, so opening them would download them all at each changed run (and fail while offline).

The walk reads these bits from the entry's own metadata, which does not download anything, and a version 2 run never opens such a file: it is listed in the index without content (no `h`) and not counted as skipped. (In a changes version, one whose size and time are those in the base is marked instead: its content is in the backup, and it is not reported.) Every run reports them: the run summary ends with ", N online-only files not backed up" and the set shows a warning ("N online-only files not backed up") while there are any; a notification follows only when their number grows. Activity adds a warning when an archive is saved or the number changes, "N files in Documents are online-only (kept in the cloud, not on this computer), so they were not downloaded and are not in this backup. To back them up, make them available on this computer (in OneDrive: Always keep on this device; in iCloud Drive: Keep Downloaded)", with the list. It never makes a run write an archive by itself (step 4). Retention keeps no older copy for it: its content is in the user's cloud account with that service's own version history, and protecting the last copy of each file would keep one more full archive for every day on which some file went online-only (OneDrive Storage Sense, macOS evicting File Provider files), without limit. A copy saved earlier stays only as long as retention keeps its archive. When the file is on this computer again (opened, or "Always keep on this device"), the next run stores it. Version 1 vaults are unchanged: they read only files whose size or time changed, and a file that cannot be read keeps its previous entry.

### Retention

Only versions whose index decrypts count; other files in `archives/` (sync conflict copies, planted files) are never listed, never the newest and never deleted. In a version 3 vault complete copies and changes versions count alike here, and more rules say when a complete copy may go: see "Deletion" in "Format v3".

- Always keep the 2 newest archives dated at most 10 minutes past the run's clock (the baseline and the version before it). A version dated later (a clock that was ahead once, see "Snapshot index") is kept until real time reaches it, and counts neither among the 2 newest nor as a day's newest.
- Within `retention_days`: keep the newest archive of each calendar day (local time of the writing device).
- Also keep, for anything this run could not read (a locked file, an unreadable folder, a source folder that is missing, e.g. an unplugged drive) and every file the newest version lists without content because it could not be opened, the newest other version that holds it, so its last copy never ages out while it cannot be read. A version holds a file when it stores it with content, and a folder when it stores a file or link below it (every version written while a folder cannot be read still lists the folder itself). Online-only files are not protected (see "Online-only cloud files"). This is looked up only when a version is due for deletion.
- Delete the rest, the index first and then its archive.
- `retention_days` 0 keeps everything. New sets default to 7 days, because by default every archive is a complete copy (7 for new installs; an install upgraded from 1.0.x keeps the default saved in its settings, 30 unless the user changed it).
- So 7 days with a run every hour keeps about 9 archives: the newest of each of the 8 calendar days the 7-day window touches, plus the second newest. The app says "keeps one per day for the last 7 days, plus the two newest".

There is no garbage collection. In a version 2 vault an archive belongs to exactly one version. In a version 3 vault a complete copy may also serve the changes versions that name it.

### Restore

- List versions from the indexes (no archive is read); browse from an index, as v1.
- Restore selected entries in one pass over each archive the selection needs (for a changes version its own first, then its base's): folders and links come from the index (as v1), files from the archive. Every archive entry is checked against the entry expected next in that archive's own index (a name, type, size or link target that differs is damage and ends the pass there). Selected files go through every v1 rule: path validation, Original-location guard (see "Restore" above), keep both or replace, identical files skipped, temp file readable by the owner only, SHA-256 checked against `h`, then times, modes and attributes. A copy marked `c` never replaces an existing file (it is kept next to it, with a note), and files listed without content are not restored (one note says how many). Small files (up to 256 KB) are written by a few worker threads (at most 64 queued, about 16 MB); larger ones stream straight from the archive into their temp file. A pass ends after its last selected file, and progress counts archive bytes read.
- A missing archive fails the restore with "The archive for this version is not in the backup folder. If the folder is still syncing, wait for it to finish, then try again." The published recovery tool (0.1.4 and later) also names the newest older version that can be restored now. The app from 2.1 names one too: the newest older one or, when no older one can be used, the newest of the others. One that is on this computer goes before one that is in the cloud only ("The version from <date> can be restored now.", or another line when the only one it finds is in the cloud only or there is none). A damaged one restores everything before the damage and reports the rest.
- For a changes version everything the selection needs is looked at before the first file is written: its own archive must be there with the recorded size, and the base must pass the checks in "Format v3". Otherwise nothing is restored, and the app says why, with the date of the base in local time:
  - own archive of another size: "The archive for this version is damaged or not complete, so nothing was restored. If the folder is still syncing, wait for it to finish, then try again."
  - own archive with a bad header (this can also be a complete copy): "The archive for this version is damaged, so nothing could be restored from it."
  - index or archive of the base missing: "This version holds only what changed since the complete copy from <date>, and that copy is not in the backup folder. Nothing was restored. If the folder is still syncing, wait for it to finish, then try again."
  - archive of the base of another size or with a bad header, or its index damaged: "This version holds only what changed since the complete copy from <date>, and that copy is damaged or not complete. Nothing was restored. If the folder is still syncing, wait for it to finish, then try again."
  - another copy under that name: "This version holds only what changed since the complete copy from <date>, and the copy in the backup folder is not that one. Nothing was restored."
  - base kept in the cloud only and not downloaded: "This version needs the complete copy from <date>, which is kept in the cloud only and could not be downloaded. Nothing was restored. Check that <the sync app> is running and connected, then try again."
- When some of the selected files can still be had, the user may ask for them: "Restore what is here" in the app, `--partial` in the recovery tool (0.2.0 and later). Every file that could not be restored is then counted and reported. Damage in one of the two archives does not stop the other one from being read.

### Verify

- After every run, before the archive is moved in (step 7 above, always on for version 2).
- "Verify backup" reads everything the newest version needs (picked like the baseline, step 2 of the run) completely in the same way and reports damaged or unchecked files by path: its archive and, for a changes version, then the base's archive against the base's index, with its size and SHA-256, and then every marked entry against the base's index. When any of it is damaged or missing, the next run writes a new complete copy even when nothing changed. An archive that is missing or has another size than recorded is reported, but not remembered as damaged: every run sees that by itself, and the file may come back whole.
- Every run, also one that finds nothing changed, looks whether the newest version's archive and its base's are there with the recorded size, and whether the base's index is the recorded one. This opens no archive.

### Known-answer vectors

`tests/fixtures/vault-test-vectors.json` (the vectors published with this format) has a `v2` section: `vault.bbv` version 2, the kind 3 header, a tiny archive (its tar stream, the zstd bytes our writer produced, the encrypted file) and its index. A `v3` section has a changes version whose base is the version in the `v2` section: `vault.bbv` version 3, its archive (tar stream, stored zstd bytes, encrypted file) and its index. The app checks them with its own engine and with a separate Node.js implementation; backupbase-restore checks them in `tests/vectors.rs`. The zstd bytes are stored, not recomputed: another zstd version may compress differently, which is allowed; what is frozen is the tar stream, the encryption of the stored bytes, and that they decompress to the tar stream.

## Format v3: versions that hold only what changed

Version 3 (app 2.1 and later) is version 2 plus one more kind of version. A vault of version 3 may hold both kinds, in any order:

- a **complete copy**: exactly a version 2 version. Its index has `"v": 1` and `"layout": "archive"`, its archive holds every stored file.
- a **changes version**: its archive holds only the files that differ from one earlier complete copy, its **base**. Its index still lists every file and folder of the version and says for each file where its content is.

A changes version needs its base and nothing else. A base is always a complete copy, never a changes version, so no version ever needs more than two archives and there is no chain. Restoring a changes version takes four files: its own `.bbs` and `.bba`, and the base's `.bbs` and `.bba`.

Cryptography, the key wrap, `writer.json`, the encrypted file format, names, the archive's encoding (kind 3, zstd, tar rules) and the folder layout (`archives/`) are those of version 2.

### vault.bbv in version 3

```json
{ "format": "backupbase-vault", "version": 3, "layout": "archive", "vault_id": "...", "name": "Documents", "created_at": "...", "created_by": { ... }, "kdf": { ... }, "wrapped_key": { ... } }
```

- Only `version` differs from a version 2 header. No key changes and no passcode is needed for the change, because the key wrap covers only the vault id.
- A new vault is written as version 2. The app raises it to 3 right before the first changes version of the vault is moved into `archives/`, and never lowers it again.
- Readers: version 3 with `"archive"` is known; version 3 without a layout is `corrupt`; version 3 with another layout, or a version above 3, is `newer_format`.
- `version` is not authenticated, and a sync client can bring back an older `vault.bbv`. So a reader that knows version 3 accepts a changes version under a version 2 header too, and a writer that finds a changes version under a version 2 header writes version 3 again.
- Why the vault is marked and not only the index: a reader or writer of version 2 that does not see a changes version would delete the complete copy it needs, following its own retention. Every released app and tool reads `vault.bbv` first and refuses an unknown version before it writes or deletes a version. (One step of the apps before 2.1 does not look at the version: "Take over" rewrites `writer.json`, and nothing else.)
- What programs from before version 3 do with such a vault: an app before 2.1 refuses it with `newer_format` ("This backup was made by a newer version of Backup Base. Update the app to open it."). The published recovery tools before 0.2.0 say the same about a newer version and end with exit code 4. Both refuse the whole vault, its complete copies included.
- Emergency exit, for a reader that knows only version 2: in a **copy** of the vault folder, set `version` back to 2. The complete copies in it are ordinary version 2 versions. The changes versions in it still cannot be read that way: recovery tool 0.1.4 refuses one as "in a newer format than this tool can read" (exit code 4), and 0.1.3 reports it as damaged (exit code 5), although nothing is damaged. Neither restores anything from it. Never do this in the folder that is backed up into.

### The index of a changes version

An encrypted file of kind 2 with `K_snap`, zstd, as in version 2. The JSON is the version 2 index with these differences:

```json
{
  "v": 2,
  "vault_id": "...", "snapshot_id": "20261228T230000Z-5b1c77e0", "created_at": "2026-12-28T23:00:00Z",
  "layout": "changes",
  "archive": { "file": "20261228T230000Z-5b1c77e0.bba", "size": 310442118, "sha256": "<64 hex>" },
  "base": { "snapshot_id": "20261225T230000Z-3fa9c2d1", "size": 12402318848, "sha256": "<64 hex>" },
  "device": { "id": "...", "name": "...", "os": "macos", "app_version": "2.1.0" },
  "roots": [ { "id": 0, "path": "/Users/alex/Documents", "name": "Documents" } ],
  "entries": [
    { "r": 0, "p": "", "k": "d", "m": 1727276400000, "mode": 493 },
    { "r": 0, "p": "edited.txt", "k": "f", "s": 12, "m": 1727276500000, "mode": 420, "h": "<64 hex>" },
    { "r": 0, "p": "same.pdf", "k": "f", "s": 1153433, "m": 1726650000000, "mode": 420, "h": "<64 hex>", "u": true }
  ],
  "stats": { ... }
}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | number, 2 | The index format number of a changes version. A complete copy keeps 1. |
| `layout` | string, `"changes"` | A complete copy keeps `"archive"`. |
| `archive` | object, as in version 2 | This version's OWN archive: `file` is `<snapshot_id>.bba`, `size` and `sha256` are those of the encrypted file. |
| `base` | object, required | The complete copy this version needs. |
| `base.snapshot_id` | string | Its version id. Its files are `archives/<id>.bba` and `archives/<id>.bbs`. |
| `base.size` | number | Size in bytes of its encrypted archive, copied from `archive.size` of the base's index. |
| `base.sha256` | string, 64 lowercase hex | SHA-256 of its encrypted archive, copied from `archive.sha256` of the base's index. |
| `entries[].u` | boolean, `true` or absent | "Unchanged": the content of this file is in the base's archive, not in this version's. Only on files. Below, a file with `u` is a **marked** file. |

Everything else has the version 2 type and meaning. In particular:

- `s`, `m`, `mode`, `attr` of a marked entry are those of this version. `h` is the hash the base's entry has. A marked entry never has `c`.
- `stats` counts the whole version: a marked file counts in `files` and `bytes`. `new_files` and `new_bytes` compare with the previous version, as in version 2.
- A file without `h` is listed but not stored in either archive, as in version 2.
- `v` stays a number at the top level and `device.app_version` stays where it is: a reader that does not know a later number says from these two which app made the version.

### Three questions about an entry

One set of rules, the same in every writer and reader:

| Question | True when |
|---|---|
| Can it be restored from this version? | it is a folder, a link, or a file with `h` |
| Is it in this version's own archive? | it is a folder, a link, or a file with `h` and without `u` |
| Is its content in the base? | it is a file with `u` |

### The archive of a changes version

An encrypted file of kind 3 with the version 2 tar rules. It holds one tar entry for each index entry that is "in this version's own archive" (see "Three questions about an entry"), in exactly the index's order. So all folders and links of the version are in it, and only the files stored by this run. It may hold no file at all (files were only deleted), and even no tar entry at all (only single files are backed up and none is stored): the stream is then just the two zero blocks.

### What a reader checks and refuses

Reading the index of version `X`:

1. `v` above 2: `newer_format`, also when the rest does not parse.
2. `vault_id` is the one in `vault.bbv`, `snapshot_id` is the file's name, and `archive` is as in version 2. Else `corrupt`.
3. `v` 1: `layout` is `"archive"` and there is no `base`. `v` 2: `layout` is `"changes"` and there is a `base`. Any other combination is `corrupt`.
4. `base.snapshot_id` is a valid version id and sorts before `snapshot_id` (byte order of the two strings); `base.sha256` is 64 hex characters. Else `corrupt`.
5. When the entries are read: `u` only in a `v` 2 index, only on a file that has `h` and `s`, never together with `c`. Else `corrupt`.
6. A changes index in a version 1 vault is `corrupt`.

Before content is read from the base, the reader reads the base's own index and checks:

7. it reads, and it is a complete copy (`v` 1, `"archive"`). A reader never follows a second step.
8. its `archive.size` and `archive.sha256` equal `base.size` and `base.sha256`. Otherwise the copy in the folder is not the one this version was made from.
9. its `roots` equal this version's `roots` (ids, paths, names, order).
10. for every marked entry it needs: the base's index has an entry with the same `r` and `p` that is a file with `h`, without `c`, with the same `s` and `h`.
11. the base's archive is there and has `base.size` bytes. (Its SHA-256 is compared only by a reader that reads it to the end: a verify, not a restore.)

One exception to checks 7 to 10, only for a reader that was told to restore what is there although the version is not whole: when the base's index is missing, damaged, not the recorded one or cannot be read, it may read the base's archive without it. It then takes each tar entry by name, uses a file only when its name and size are those of a marked entry, and checks its bytes against that entry's `h` as always. The hash protects the content; what is lost is the check that nothing is missing, so the reader itself reports every marked file that did not turn up. Such a reader may also read an archive of another size than recorded (check 11), as far as it goes.

Reading the base's archive follows the **base's** index: every tar entry must match the entry of the base's index expected next, as for any complete copy. The changes index cannot be used for this, because the base also holds files that were changed or deleted since. The bytes of each file are checked against `h` of the changes version's entry. Paths, times, modes and attributes come from the changes version's entry only.

An archive swapped for another one of the same vault decrypts, because all archives of a vault share a key. What refuses it is the match against the index in order and the SHA-256 of each file. A reader must keep both. It must also keep a list of the files it still wants and, when the archive ends or the pass stops, report each one that did not arrive: an index can list one path twice.

A writer lists a path once (the app from 2.1 does). A reader that meets a path more than once in an index takes the entry listed last or keeps both files, and does not report damage for that alone. Marked entries that are equal in `r`, `p`, `s` and `h` count as one.

### What a writer does

1. **Which files are marked.** A file is marked when the base's index has an entry with the same `r` and `p` that is a file with `h` and without `c`, and its `s` and `m` equal what the walk found now. Mode and attributes do not matter. The comparison is always with the base, never with the previous version. Where the system keeps a time of the last change that programs cannot set (`ctime` on macOS), that time must also not be later than the base's `created_at`; if it is, the file is stored again even when size and time are equal. This last test does not apply to a file that is online-only now.
2. So "changed" means that size or time differs or, on macOS, that anything about the file was changed since the base was started, also when a program put the old time back. On a system without such a time, a file whose content changed while its size and time stayed the same is found by the next complete copy, not before. A file that was only touched, moved, renamed, tagged or given other permissions is stored again.
3. A marked file is not opened. This holds also for a file that is online-only (size and time decide) or locked: its content is in the base. A file that must be stored and cannot be opened is listed without `h`, as in version 2, also when an older copy of it is in the base.
4. A base is chosen only among complete copies whose `roots` equal this run's.
5. The name of a changes version is never more than 8 days later than the name of its base. (The app starts a new complete copy after 7 days, see "When a new complete copy is saved".) Deletion relies on this rule (see "Deletion").
6. The order on the disk: `vault.bbv` version 3, then the own archive, then the index. A crash after the first step leaves a version 3 vault that holds only complete copies, which is normal.

### When a new complete copy is saved

For information, not a rule for readers: a reader takes each version as its index describes it. For each backup set the user chooses whether every run that finds changes saves a complete copy (the default) or only what changed. The base of a new changes version is the newest version when that is a complete copy, otherwise the base that the newest version names. With the second choice, app 2.1 still saves a complete copy when any of these is true:

- there is no earlier version;
- something the newest version needs (its own archive, or the index or archive of its base) is missing or known to be damaged, an archive has another size than recorded, or the base's index is damaged or not the recorded one;
- the roots of the newest version are not those of this run;
- the base is dated more than 10 minutes past the run's clock, or the new version's name would not sort after the base's name;
- the base is 7 days old, or as old as `retention_days` when that is fewer than 7 days and not 0. One hour is taken off this limit, so a daily run that starts a little earlier than the week before still counts;
- the base's index lists no data, or the files this run would store are together more than one third of the base's data (`stats.bytes`). A file that the base lists without `h` and that still cannot be opened is left out of this sum.

When the newest version is a changes version, a read error on its base (a disk or network problem) is not damage and is no reason for a complete copy. A run that would have to build on that base then ends with an error and writes nothing. A run that finds nothing changed, or that saves a complete copy for another reason, goes on. An own archive of the newest version that cannot be looked at counts as missing.

A run that finds nothing changed writes nothing, however old the base is.

### Deletion

These rules are for a vault that is version 3 or holds a changes version, for which the app remembers one (rule 5), or whose `vault.bbv` cannot be read at that moment. Every other vault deletes as version 2 does.

Rule: **an index or archive of a complete copy is deleted only when no changes version that names it as its base has its index in `archives/`.** (One limit is known, see the end of this section.) Retention picks the versions to keep as in version 2, for both kinds alike. Then:

1. Delete every changes version that is not kept, each one index first, then archive. One whose index could not be deleted is still there, so it keeps its base.
2. A complete copy that retention would delete stays while the index of any changes version that names it is still there. It stays a whole version that can be restored.
3. Flush the `archives/` folder, also when step 1 deleted nothing this time, then delete the other complete copies that are not kept, each one index first, then archive. When the flush fails, no complete copy is deleted in that run. (A disk that cannot flush a folder at all does not count as a failure.) The two newest complete copies whose archive is there with the recorded size are always kept, because a changes version and its base are one point of failure. That holds whatever is known about damage in them, because what is known can be out of date. In addition, the two newest of those that are not known to be damaged are always kept. (Copies dated more than 10 minutes past the run's clock do not count here.)
4. An archive without an index (see "Format v2") is not removed while a changes version names it, while it is the own archive of a changes version the app remembers (rule 5: its index may only be late), or while rule 5 keeps complete copies of its date.
5. A changes version whose index is missing or cannot be read for the moment still needs its base.
   - The app remembers the base of every changes version that a backup run of this vault has written or read, and that base stays as if the version could be read. It forgets a version when it has deleted it, or when the version is older than `retention_days` and its index is missing or damaged.
   - For one it does not remember: when an index with a valid name is there and cannot be read, the version it stands for may be a changes version whose base is unknown. When that version is dated inside `retention_days` (also when it is not the newest of its day), or when retention would keep a version of that date, complete copies dated in the 8 days before it are not deleted.
   - When an index says a newer format, no complete copy is deleted in that run, whatever the date.
6. A version whose own archive, or the archive of its base, is missing, has another size or is known to be damaged, or whose base has an index that is missing, damaged or not the recorded one, does not count as one of the versions retention keeps. It is deleted when retention over all versions, broken ones included, would delete it, not earlier. For a file this run could not read (see "Retention" in "Format v2"), it does not count as the holder of the last copy when the content is in a bad archive. When a version newer than that holder has the file in an archive that is there with the recorded size and only known to be damaged, the newest such version stays as well, because what is known can be out of date. When no other version holds that file, the newest version that has it in a bad archive stays.

Known limit: a changes version that is out of the folder, or whose index is damaged, when its date passes `retention_days` is forgotten. From then on an index that cannot be read keeps no complete copy, unless retention would keep a version of that date. So the base can be deleted while the version is away, and also while its damaged index is in the folder. When a good index comes back later, the files the version has in its base cannot be restored. This concerns only versions older than `retention_days`, which retention normally deletes anyway.

### When a base is missing or damaged

- Archive missing: the files stored in the changes version's own archive can still be restored; the marked ones cannot.
- Index missing, damaged or not the recorded one, archive there: a normal restore refuses; a reader told to restore what is there reads the archive by name (see "What a reader checks and refuses").
- Damaged part way: everything before the damage can be restored, and the rest is reported, as for any archive.
- The next backup run writes a complete copy when the newest version needs that base (it never builds on a base that is missing, has another size, or is known to be damaged).

What the app knows about damage is kept in its own settings on the computer that backs up, not in the vault:

- An archive is noted as damaged when it is there with the recorded size and "Verify backup" finds damage in it, and when a restore of this computer's own backup meets damage in it. For a restore, both the file it opened, at that moment, and the file that has the name when the damage is met must have the recorded size, because a sync client can put the whole file in the place of a half synced one meanwhile. This holds for every vault with archives, version 2 too, so the first changes version is not built on a copy that is known to be bad. A read error, and an archive that is missing or has another size than recorded (one that is still syncing, for example), are not noted: every run, every restore and the deletion see those by themselves.
- When "Verify backup" finds no damaged archive, and the base's archive and index look like the recorded ones, but the two indexes do not fit together (a marked entry, or the roots), it notes the changes version itself, so that the next run writes a complete copy. When the roots differ, the base's archive is not read. A base that was missing when the verify looked for it, and arrived while the verify was running, was not compared, so nothing is noted then.
- A noted archive is forgotten when "Verify backup" reads it completely and finds it good. A noted changes version is forgotten only when its index was also compared with that of its base and fits, because the note can be about that. A backup run also forgets it when neither its archive nor its index is in the folder, no changes version the app remembers is that version or needs it, and it is not newer than the newest version the run found or wrote. (A newer one can come back and be the newest again, so its note stays until a newer version is written.) An archive that is only gone for the moment is not enough, because a sync client can take a damaged file away and bring the same file back.
