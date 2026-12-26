# Security

## Reporting a problem

Please email **team@backupbase.org** about any security problem in backupbase-restore or in the backup format ([FORMAT.md](FORMAT.md)), for example a way to make the tool write outside the folder it restores into, read something it should not, or accept a damaged or changed backup as valid.

Please do not open a public issue for a security problem. Include the version (`backupbase-restore --version`), your operating system, and the steps or a small sample that shows the problem. Never send your passcode or real backups; a sample made with a test passcode is enough.

We confirm that we received your report, keep you informed while we fix it, and credit you in the changelog if you wish.

## Supported versions

Fixes go into the latest release. Older releases keep restoring the formats they know; a backup that saves only what changed needs 0.2 or later. Upgrade to get fixes.

## Checking a download

Every release from 0.1.4 on holds `SHA256SUMS` with two signatures, made on the release computer and not by GitHub:

1. `minisign -Vm SHA256SUMS -p backupbase-release.pub` checks `SHA256SUMS.minisig` (Ed25519).
2. `openssl pkeyutl -verify -pubin -inkey backupbase-release-mldsa87.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig` checks the second signature (ML-DSA-87, FIPS 204). It needs OpenSSL 3.5 or newer.
3. `shasum -a 256 -c SHA256SUMS --ignore-missing` (macOS) or `sha256sum -c SHA256SUMS --ignore-missing` (Linux) checks your file against the list.

The second signature is a post-quantum one next to the classical one. A release is right only when both are; if either check fails, do not use the download and tell us.

Take both public keys, [backupbase-release.pub](backupbase-release.pub) and [backupbase-release-mldsa87.pem](backupbase-release-mldsa87.pem), from this repository. They are also on backupbase.org, but the website cannot change the copies here. The README has the same steps in more detail, also for Windows.

## What the tool does to stay safe

- It never connects to a network and never writes into the backup folder, into the folder that holds it (the synced "Backup Base" folder), into any folder that holds a `vault.bbv`, or into a folder that holds a backup folder. Target folders are compared by their real path (links resolved; on Windows ignoring case), and a target that does not exist yet is judged by the nearest folder above it that does. With `--keep-both`, a folder already in the target that is one of these (the backed-up folder's name can lead there) is skipped, not written into. It cannot know which other folders a sync app uploads, so the README asks you to restore outside your cloud folder.
- Ctrl+C stops a restore at the next piece of data and removes the unencrypted temporary file being written. A second Ctrl+C, a crash or a power cut can still leave one behind.
- It never overwrites a file, never writes outside the target folder, and never writes through a symbolic link; links are created last and only when they point inside the target folder: a link target may use `..` only at its start, and may not go through a link that was already in the folder.
- Every stored file is authenticated (AES-256-GCM) and checked against its SHA-256 before it gets its name.
- It limits what a damaged or hostile backup can make it do: key derivation settings, index sizes and compression windows are bounded as FORMAT.md states, and every error ends in a message, not a crash.
- Names and labels from a backup are printed with control characters replaced, so they cannot send commands to your terminal.
- The passcode is never printed or logged, and keys are wiped from memory when they are no longer needed.
