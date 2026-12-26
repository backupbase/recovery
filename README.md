# backupbase-restore

An open-source command-line tool that restores [Backup Base](https://backupbase.org) backups on any computer, without the Backup Base app.

Source code and releases: https://github.com/backupbase/recovery

## When to use it

The Backup Base app is the normal way to restore: open it, choose Restore, pick a version and the files you want. Restoring in the app needs no license, no subscription and no internet connection, only the backup folder and its passcode.

This tool is for everything else: a computer where the app is not installed or cannot be, Linux, a script, or a time when Backup Base, its website and the app stores no longer exist. It reads the same backup folders, now or in 20 years. It needs only two things:

1. **The backup folder.** The app saves backups into a folder you chose, usually a "Backup Base" folder inside OneDrive, SharePoint or Google Drive. Copy or sync that folder to the computer you are using. If your cloud service keeps files "online-only", make sure they are downloaded. Copy the whole folder, not single files from it: a version that holds only what changed also needs the two files of the complete copy it was made from.
2. **The passcode** you chose for that backup.

It has no network code: it never connects to anything, and it never changes the backup folder.

It is a separate implementation, written by the Backup Base developers from the published format specification ([FORMAT.md](FORMAT.md)) and sharing no source code with the app. Anyone can write another one from the same specification.

Keep a copy with your backups. We do not delete recovery releases, but recovery should not depend on GitHub either: save the binary for your computer, `SHA256SUMS` with its two signature files, and `FORMAT.md` next to your backup folder (in your cloud storage), so everything needed to restore is in one place. Take the newest release: a backup that saves only what changed (Backup Base 2.1 and later) needs version 0.2 or later of this tool.

## Download and check it

Download the file for your computer, and `SHA256SUMS`, from the Releases page of this repository (https://github.com/backupbase/recovery/releases) into the same folder:

| Computer | File |
|---|---|
| Mac (macOS 11 or later, Apple silicon and Intel) | `backupbase-restore-<version>-macos` |
| Windows 10 and 11 (64-bit) | `backupbase-restore-<version>-windows.exe` |
| Linux (x86-64, static, any distribution) | `backupbase-restore-<version>-linux` |

Each file is the program itself: there is nothing to unzip or install. The steps below use version 0.2.0 in your Downloads folder; use the version you downloaded.

### 1. Check the download

`SHA256SUMS` lists the SHA-256 of every file in the release. Check yours against it:

```sh
# macOS (Terminal): must say OK for your file
cd ~/Downloads
shasum -a 256 -c SHA256SUMS --ignore-missing
```

```sh
# Linux: must say OK for your file
cd ~/Downloads
sha256sum -c SHA256SUMS --ignore-missing
```

```powershell
# Windows PowerShell: prints True when the file matches
cd $HOME\Downloads
$f = "backupbase-restore-0.2.0-windows.exe"
(Get-FileHash $f -Algorithm SHA256).Hash -eq (Select-String -SimpleMatch $f SHA256SUMS).Line.Split(" ")[0]
```

```bat
:: Windows Command Prompt: compare the result with the line for this file in SHA256SUMS
cd %USERPROFILE%\Downloads
certutil -hashfile backupbase-restore-0.2.0-windows.exe SHA256
findstr windows SHA256SUMS
```

Releases are built from this repository's source by GitHub Actions, and GitHub signs a build provenance attestation for every file. With the [GitHub CLI](https://cli.github.com) you can check that a file was built from this repository and not changed since:

```sh
gh attestation verify backupbase-restore-0.2.0-macos --repo backupbase/recovery --signer-workflow backupbase/recovery/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

(Use the name of the file you downloaded.) The last two options check that the release workflow of this repository built the file, and that it was built from the tag of that version. Releases are published as immutable releases: once published, their files and tag cannot be changed or replaced, and `gh release verify-asset v0.2.0 backupbase-restore-0.2.0-macos --repo backupbase/recovery` confirms that a file belongs to that release.

#### The signatures on SHA256SUMS

From version 0.1.4, every release also holds two signatures on `SHA256SUMS`, made on the release computer and not by GitHub: `SHA256SUMS.minisig` (Ed25519) and `SHA256SUMS.mldsa87.sig` (ML-DSA-87, FIPS 204, a post-quantum signature next to the classical one). They show that the list, and so every file that matches it, comes from the makers of Backup Base.

1. Download `SHA256SUMS`, `SHA256SUMS.minisig` and `SHA256SUMS.mldsa87.sig` from the release, and the two public keys from this repository: [backupbase-release.pub](backupbase-release.pub) and [backupbase-release-mldsa87.pem](backupbase-release-mldsa87.pem). Put them all in one folder and open a terminal there.
2. Check the first signature with [minisign](https://jedisct1.github.io/minisign/). It must say "Signature and comment signature verified":

   ```sh
   minisign -Vm SHA256SUMS -p backupbase-release.pub
   ```

3. Check the second one with OpenSSL 3.5 or newer (`openssl version` shows yours). It must say "Signature Verified Successfully":

   ```sh
   openssl pkeyutl -verify -pubin -inkey backupbase-release-mldsa87.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
   ```

   The `openssl` that comes with macOS is another program (LibreSSL) and cannot do this. With [Homebrew](https://brew.sh), run `brew install openssl@3` and use `$(brew --prefix openssl@3)/bin/openssl` in place of `openssl`.
4. Check your download against `SHA256SUMS` as above.

### 2. Make it runnable

The files are not signed with an Apple or Microsoft certificate, so the system may block the first run. Check the download first (step 1), then rename it to `backupbase-restore` (`backupbase-restore.exe` on Windows) so the commands below work as written:

- **macOS** (Terminal): rename it, allow it to run, and remove the download flag:

  ```sh
  cd ~/Downloads
  mv backupbase-restore-0.2.0-macos backupbase-restore
  chmod +x backupbase-restore
  xattr -d com.apple.quarantine backupbase-restore
  ```

  (`xattr` says "No such xattr" when there was no flag; that is fine.) Instead of `xattr`, you can Control-click the file in Finder and choose Open (on recent macOS: run it once, then open System Settings, Privacy & Security, and choose Open Anyway).
- **Windows** (PowerShell): rename it and remove the download flag:

  ```powershell
  cd $HOME\Downloads
  Rename-Item backupbase-restore-0.2.0-windows.exe backupbase-restore.exe
  Unblock-File .\backupbase-restore.exe
  ```

  Or rename it in File Explorer; if Windows then shows "Windows protected your PC", choose More info, then Run anyway.
- **Linux**:

  ```sh
  cd ~/Downloads
  mv backupbase-restore-0.2.0-linux backupbase-restore
  chmod +x backupbase-restore
  ```

### Checking a Backup Base app download

The same two keys sign the releases of the Backup Base app. Every release of the app has `SHA256SUMS` and `SHA256SUMS.minisig` at `https://backupbase.org/updates/<version>/`, and from version 2.0 also `SHA256SUMS.mldsa87.sig`. Check them with the commands in steps 2 and 3 above, using the keys from this repository.

The keys are also published at https://backupbase.org/backupbase-release.pub and https://backupbase.org/backupbase-release-mldsa87.pem. The copies here are the ones to trust: this repository is separate from the website, so someone who took over the website could replace the keys there together with the files, but not the keys here.

The minisign key has the ID `61E043145CD8F604`. A key ID alone proves nothing, since anyone can give a key of their own any ID; the key line (`RWQE9thcFEPgYdO98hVePpJ6PbfAtX92Cwlv1+Lqexsy+ogCqEgX6jdG`) must match exactly. The SHA-256 of `backupbase-release-mldsa87.pem` is `b0de1c280bbd57ee7209b5ea3ac6e8f6811090810cb56115e651748ca8eab0b0`.

## Use it

Four commands:

| Command | What it does |
|---|---|
| `list <folder>` | The backups in a folder, with their format, when and by which app version they were made, and their versions (date, number of files, size). A version that holds only what changed is marked, with the complete copy it needs. |
| `files <backup>` | The files, folders and links in one version. |
| `restore <backup> --to <folder>` | Restores one version, or parts of it, into a folder. With `--partial`, also when part of the version is missing (see below). |
| `verify <backup>` | Decrypts everything a version needs and checks every file, without writing anything. For a version that holds only what changed, that includes the complete copy it needs. |

`<folder>` is the folder that holds your backups. `<backup>` is one backup inside it (the folder that holds `vault.bbv`), or a folder that holds only one backup. Versions are named by the time they were made, for example `20260925T150000Z-3fa9c2d1` (25 September 2026, 15:00 UTC). Without `--version`, commands use the latest version. Run `backupbase-restore help <command>` for every option.

You are asked for the passcode, and nothing is shown while you type.

### macOS and Linux (Terminal)

```sh
cd ~/Downloads
./backupbase-restore list ~/Library/CloudStorage/OneDrive-Personal/"Backup Base"
./backupbase-restore files ~/Library/CloudStorage/OneDrive-Personal/"Backup Base"/Documents --path Documents/Contracts
./backupbase-restore restore ~/Library/CloudStorage/OneDrive-Personal/"Backup Base"/Documents --to ~/Restored
./backupbase-restore restore ~/Library/CloudStorage/OneDrive-Personal/"Backup Base"/Documents --to ~/Restored-contracts --version 20260925T150000Z --path Documents/Contracts
./backupbase-restore verify ~/Library/CloudStorage/OneDrive-Personal/"Backup Base"/Documents --all
```

### Windows (Command Prompt, cmd.exe)

```bat
cd %USERPROFILE%\Downloads
backupbase-restore list "%USERPROFILE%\OneDrive\Backup Base"
backupbase-restore files "%USERPROFILE%\OneDrive\Backup Base\Documents" --path Documents/Contracts
backupbase-restore restore "%USERPROFILE%\OneDrive\Backup Base\Documents" --to "%USERPROFILE%\Restored"
backupbase-restore verify "%USERPROFILE%\OneDrive\Backup Base\Documents" --all
```

### Windows (PowerShell)

```powershell
cd $HOME\Downloads
.\backupbase-restore.exe list "$HOME\OneDrive\Backup Base"
.\backupbase-restore.exe restore "$HOME\OneDrive\Backup Base\Documents" --to "$HOME\Restored" --path Documents/Contracts --path Documents/Taxes
.\backupbase-restore.exe verify "$HOME\OneDrive\Backup Base\Documents"
```

### Scripts

For scripts, give the passcode in the `BB_PASSCODE` environment variable, or in a file with `--passcode-file <file>` (the first line of the file is the passcode; the file can be UTF-8, or UTF-16 as Windows PowerShell 5.1 writes it with `>` or `Out-File`). Typing it at the prompt is safer: shells can keep a history of commands (PowerShell keeps one on disk), so avoid typing the passcode into a command line.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | An error, for example a disk or permission problem. |
| 2 | Wrong command line, or the target folder is not empty or is in or next to a backup (see below). |
| 3 | Wrong passcode. |
| 4 | No backup, version or path found, an archive or complete copy that the version needs is not in the folder, or the backup was made by a newer version of the format. |
| 5 | Damage found: some files could not be restored or verified (they are listed), an archive or complete copy a version needs is damaged or is not the one the version was made with, `--partial` was needed because part of the version was missing, damaged or not readable, or the index of a version could not be read (`restore` and `files` then use the newest one that can be read, with a warning; `list` shows it under "Ignored"). |
| 6 | The restore finished, but some items were skipped (they are listed). |
| 130 | Stopped with Ctrl+C. |

Symbolic links that are not created (because they point outside the target folder, or on Windows) are listed but do not change the exit code: they are refused on purpose, and on Windows every backup with links would otherwise end in 6.

## What a restore does

- **It never overwrites anything.** The target folder must be new or empty, unless you add `--keep-both`: then existing files stay, a file that already has exactly the restored content is left alone, and other restored files are saved as `name (restored).ext`.
- Files go to `<target>/<backed-up folder name>/...`, for example `~/Restored/Documents/Contracts/nda.pdf`. The folder name is the last part of the folder's original path, so `~/.ssh` comes back as `.ssh`.
- Every file is checked against the SHA-256 recorded when it was backed up before it gets its name, so a restored file is exactly the file that was backed up, or it is not restored and is listed.
- Files get their modification time and read-only setting back, and on macOS and Linux their permissions (setuid, setgid and sticky bits are never restored). Folders get their time and permissions last, and on Windows their hidden setting.
- Symbolic links are created last, and only when they point inside the target folder: a link target may use `..` only at its start, and may not go through a link that was already there. On Windows they are skipped with a note (creating them needs administrator rights or developer mode).
- Paths that are not safe (absolute paths, `..`, empty names) are refused and listed. On Windows, characters Windows does not allow in names (`< > : " | ? *`) become `_`, trailing dots and spaces become `_`, a `\` in a name made on macOS separates folders, and reserved names (CON, PRN, AUX, NUL, COM0 to COM9, LPT0 to LPT9, with or without an extension), names of only dots and spaces, and a path that starts like a drive letter (`C:x`) or with `\` are refused; each changed or refused name is listed. On macOS and Linux such names are ordinary and are kept as they are. These are the app's own rules.
- Files a version lists without content (the app could not read them when that backup ran, for example a locked or online-only file) cannot be restored from that version. They are listed; an older version may hold them. A copy marked as possibly incomplete (the file changed while it was being read) is restored and listed.
- A damaged backup is restored as far as possible: everything before the damage is restored and the rest is listed.
- It never restores into a backup folder or next to one: not into the backup it reads, not into the folder that holds it (your "Backup Base" folder, with `HOW-TO-RESTORE.txt` and the backups), not into any other folder that holds a `vault.bbv`, not into a folder that holds a backup folder, and not into anything inside those. Such a target is refused with exit code 2. With `--keep-both`, a folder already in the target that is one of these (for example a folder with the same name as the backed-up folder, found where a backup is kept) is skipped with everything that would go in it, and listed, with exit code 6.
- **Restore into a folder outside your cloud folder** (OneDrive, SharePoint, Google Drive): restored files are not encrypted, and the tool cannot know which folders your sync app uploads.
- Without `--version`, when the newest version cannot be read (damaged, or not fully synced yet), the newest version that can be read is used, with a warning, and the exit code is 5, so a script can tell it did not get the newest files.
- When the newest version's list has arrived but its archive has not (the folder may still be syncing), nothing is restored and the exit code is 4. The message names the newest older version that can be restored now and the `--version` value to use.
- **A version that holds only what changed** needs one more thing: the complete copy it was made from, which is another version in the same backup folder. The tool finds it and reads both; you restore in the same way. Before it writes anything it checks that what the chosen files need is there, that the archives have the recorded size, that the indexes can be read, and that the complete copy is the one the version was made from. When the complete copy is missing, nothing is restored and the exit code is 4 (the folder may still be syncing). When another of these checks fails, nothing is restored and the exit code is 5 (1 when the disk or a permission keeps the tool from reading a file). The message says what is wrong, and names an older version that can be restored now when there is one. Damage inside an archive is found only while it is read: the files before it are restored, the rest is listed, and the exit code is 5.
- With `--partial`, `restore` then restores the files that are in the folder and reports the ones that are not. The exit code is 5. Damage inside one of the two archives never stops the other one from being read.
- While a file is written it is a temporary file named `.bbrestore-<numbers>.tmp` in the same folder (on macOS and Linux readable only by you). Ctrl+C stops the restore: the temporary file is removed, files already restored are complete, and the exit code is 130. A second Ctrl+C stops at once (for example while an online-only file is still downloading) and leaves the temporary file behind. If the tool ends any other way halfway (a crash, a power cut), such a file can be left behind; it is unencrypted, so delete it.

Not kept by the format, so never restored: extended attributes (including Finder tags), the macOS hidden flag and other file flags, access control lists, and hard links (each name comes back as its own file).

## Build from source

Install Rust from [rustup.rs](https://rustup.rs), then:

```sh
cargo build --release --locked
# the tool is target/release/backupbase-restore (backupbase-restore.exe on Windows)
cargo test --release
```

All dependencies are pure Rust, so a static Linux build needs nothing else:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

Dependencies (versions pinned in `Cargo.toml` and `Cargo.lock`): `aes-gcm`, `argon2`, `hkdf`, `hmac`, `sha2`, `zeroize` (RustCrypto), `ruzstd` (zstd decoder), `serde` and `serde_json`, `base64`, `unicode-normalization`, `rpassword` (passcode prompt), `filetime` (restoring times).

## Try it

`fixtures/macos/` holds three small sample backups made by the Backup Base app on macOS, one in each format version (1, 2 and 3), with a manifest of every file in every version. The one in format version 3, `Fixture changes`, is a backup whose versions hold only what changed: two complete copies and three versions that each need one of them. Test data only; the passcode is `Recovery-Fixture-2026!-Granite-Walrus`.

```sh
cargo build --release --locked
target/release/backupbase-restore list fixtures/macos/backups
```

## More

- [FORMAT.md](FORMAT.md): the backup format specification.
- [SECURITY.md](SECURITY.md): how to report a security problem.
- [CHANGELOG.md](CHANGELOG.md): what changed in each version.
- License: MIT ([LICENSE](LICENSE)).
