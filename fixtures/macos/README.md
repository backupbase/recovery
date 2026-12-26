# Sample backups (macOS)

Three small backups made by the Backup Base app's backup engine on macOS (the first two by version 1.1.0, the third by version 2.1.0), for testing backupbase-restore on any computer. Test data only.

- Passcode: `Recovery-Fixture-2026!-Granite-Walrus`
- `backups/Fixture v1`: format version 1 (one encrypted file per file), two versions.
- `backups/Fixture v2`: format version 2 (one encrypted archive per run), two versions.
- `backups/Fixture changes`: format version 3, a backup whose versions hold only what changed since the last complete copy. Five versions: a complete copy, two with only what changed since it, a second complete copy, and one with only what changed since that one. They are dated 0, 1, 2, 7 and 8 days after the day the sample was made, so some dates may lie in the future.
- `manifests/<backup>/<version>.json`: every file, folder and link of that version as it was on the Mac when the version was made (path relative to the restore folder, size, SHA-256, modification time in Unix milliseconds, permissions). For `Fixture changes` it also says which complete copy the version needs (`base_id`), which files are in the version's own archive (`own_archive`) and which are listed without content because they could not be read (`not_stored`).

The trees include a Unicode name, a path longer than 260 characters, an empty folder, an empty file, a file larger than one encryption segment, read-only and executable files, a name with characters Windows does not allow (`Q&A: notes?.txt`), a name Windows reserves (`aux.txt`), a link inside the backup and a link pointing outside it. Version 2 edits a file, adds one, deletes one and renames one. In `Fixture changes`, version 2 also has a file that could not be read, an edited file with its old modification time put back, and new permissions on a file; the later versions add a folder and change permissions again, and the file larger than one encryption segment is stored in the complete copies only.

`tests/fixtures.rs` restores every version and compares it with its manifest. On Windows the expected differences are that `Q&A: notes?.txt` comes back as `Q&A_ notes_.txt`, `aux.txt` is refused (exit code 6), and links are not created.

```sh
backupbase-restore list fixtures/macos/backups
```
