# filewatch

A small file integrity monitor, in the spirit of Tripwire. It records what a folder
looks like, and later shows what somebody changed.

**In progress.** It can create a signed baseline and compare the folder with it. Watching
continuously is the next step in the [roadmap](../../ROADMAP.md).

```console
$ filewatch baseline site -o site.baseline --key-file filewatch.key
Scanned '/srv/site': files 3 (44 bytes), symlinks 1, special 0
Signed baseline written to 'site.baseline'

$ filewatch check site.baseline --key-file filewatch.key
Checked '/srv/site' against the baseline of 2026-12-24T22:45:44+00:00
0 change(s) found
```

Then an attacker adds a line to `deploy.sh` and makes it setuid, adds a web shell between
the logs, and renames a link. A log file also grows, which is normal:

```console
$ filewatch check site.baseline --key-file filewatch.key --ignore 'logs/*.log'
Checked '/srv/site' against the baseline of 2026-12-24T22:45:44+00:00
  removed      'current'
  modified     'deploy.sh': size 22 -> 52, new content
  permissions  'deploy.sh': mode '0755' -> '4755'
  added        'logs/shell.php'
  added        'old'
5 change(s) found
1 result(s) hidden by --ignore
```

The exit code is 1. If the attacker also puts the new hash in the baseline to hide the
change, the baseline is refused with exit code 4:

```console
$ filewatch check forged.baseline --key-file filewatch.key
filewatch: refused 'forged.baseline': wrong signature. The file was changed, or the key is different.
```

If a file cannot be read, the exit code is 3, and what was found is still shown above
this message:

```console
filewatch: 1 item(s) could not be read, so the check is incomplete:
  'app.conf': Permission denied
```

## The baseline file

The first line of the file is the signature. The rest is JSON. Two of its four entries:

```json
{
  "path": "deploy.sh",
  "kind": "file",
  "mode": "0755",
  "uid": 1000,
  "gid": 1000,
  "size": 22,
  "sha256": "044cf6ccded2a6d7420ab6e2f157c3750e1d189084e7aa10422c6da15dc27a85"
},
{
  "path": "current",
  "kind": "symlink",
  "mode": "0777",
  "uid": 1000,
  "gid": 1000,
  "target": "app.conf"
}
```

The symlink is recorded as a link. The file behind it is not opened through the link.
If anything cannot be read, no baseline is written.

## Install and run

Needs Python 3.11 or newer on Linux or macOS. There are no runtime dependencies.

```bash
cd projects/02-filewatch
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

(umask 077; openssl rand -hex 32 > ~/filewatch.key)      # make a key only you can read

filewatch baseline ~/project -o ~/project.baseline --key-file ~/filewatch.key
filewatch verify ~/project.baseline --key-file ~/filewatch.key    # only the signature
filewatch check ~/project.baseline --key-file ~/filewatch.key     # signature and folder
```

Add `--force` to replace an old baseline. Without `--key-file`, the key is read from the
`FILEWATCH_KEY` environment variable. `check --json` prints one JSON document with the old
and new facts of every change.

`--ignore PATTERN` hides changes that you expect. Repeat it for more patterns, and put
quotes around them so that the shell does not expand the `*`:

| Pattern | Covers |
|---|---|
| `logs` | The item `logs`, and everything in it if it is a folder |
| `logs/*.log` | Log files directly in `logs`. `*` never crosses a `/` |
| `**/*.log` | Log files at any depth. `**` works only at the start |

| Exit code | Meaning |
|---|---|
| 0 | The baseline was written, its signature is valid, or nothing changed |
| 1 | Changes were found |
| 2 | Usage error, or no safe key |
| 3 | Something could not be read or written, so the result is missing or incomplete |
| 4 | The baseline has a wrong signature or none. Do not trust it |

Python also exits with 1 when it crashes. So a crash looks like an alarm, never like a pass.

## How it works

1. **Walk the folder.** Each folder is opened relative to its parent's file descriptor,
   not by its full path.
2. **Record each item.** Regular files are hashed with SHA-256, 1 MB at a time. A 1 GB
   file needed 20 MB of memory. Symlinks are stored as text. Pipes, sockets and devices
   are noted but never opened.
3. **Sign it.** HMAC-SHA256 mixes a secret key into the hash of the whole baseline.
   Anyone can compute a plain hash, but only a key holder can compute this.
4. **Save it.** The result goes to a temporary file with mode 0600, which is then
   renamed. A crash cannot leave half a baseline.
5. **Verify before reading.** `verify` and `check` compute the signature again from the
   bytes in the file. The JSON is parsed only if the two match.
6. **Compare.** `check` scans the folder named in the baseline again and matches the two
   lists by path (`compare.py`). Kind, size, hash and link target count as content. Mode
   and owner count as permissions.

As a check, a scan of `/usr/share` (45,649 files) gave the same hashes as `sha256sum`,
and `openssl` computes the same signature:

```bash
(echo filewatch-baseline-v1; tail -n +2 site.baseline) |
  openssl dgst -sha256 -mac HMAC -macopt hexkey:$(cat filewatch.key)
```

That puts the key in the process list for a moment, so use it only with a test key.

## Security decisions

| Decision | Reason |
|---|---|
| Files and folders are opened with `O_NOFOLLOW` | An attacker could swap a file for a symlink between the check and the open |
| Files are opened with `O_NONBLOCK` | A file swapped for a named pipe would otherwise hang the scan forever |
| Size, mode and owner come from the open file, not from its path | All facts then describe the same file as the hash |
| A file that changes while it is read is an error | The hash would match no real version. It compares ctime, because mtime can be set back |
| One unreadable item means no baseline | A silent gap is a place to hide |
| The baseline must be outside the scanned folder | Whoever can change the files could change the baseline too |
| An existing baseline needs `--force` | Replacing it accepts every change made since |
| There is no unsigned mode | An optional signature is one that an attacker simply removes |
| The format name is fixed and is signed too | The file cannot ask for a weaker algorithm, as with `alg: none` in JWT |
| Signatures are compared with `hmac.compare_digest` | The time of a normal `==` can show how much of a guess was right |
| The key must be 32 random bytes in hex, not a password | The baseline is readable, so a weak key could be guessed offline |
| A key file open to other users is refused | Whoever has the key can sign a false baseline |
| The key is never accepted as an argument, or printed | Arguments are saved in shell history and visible in `ps` |
| Changed content and changed permissions are two separate results | "Modified" alone could hide a new setuid bit |
| An unreadable item is a problem, never "removed" | The tool must not claim something it did not see |
| Incomplete (3) wins over changed (1) | Whatever was found, there may be more |
| Ignore patterns start at the watched folder, and `*` stops at `/` | Every pattern is a blind spot, so it should be small |
| Hidden results are always counted | A pattern that hides too much gets noticed |
| No pattern can ignore the watched folder itself | If it cannot be read, nothing was checked |
| File names and link targets are escaped when printed | A name can hold terminal codes that hide or fake output |

## Limits

- **The same key signs and verifies.** An attacker who becomes root on the machine can
  read the key and sign a false baseline. Keep the key and the baseline on another
  machine if you can.
- **An old baseline can be put back.** Its signature is still valid. `verify` and
  `check` print the creation time, so compare it with the one you expect.
- It trusts the folder at the moment of the first scan. If it was already compromised,
  the baseline records the compromised state.
- It records files, not folders. The mode and owner of a folder, and empty folders, are
  not covered. Neither are ACLs, extended attributes or file capabilities.
- A scan is not a snapshot. A file added while the scan runs may be missed.
- A busy log file may change while it is read. `check` can ignore it, but `baseline` has no
  `--ignore` yet and fails. Ignored files are still read, so ignoring does not save time.
- An attacker who knows your `--ignore` patterns can hide files there.
- Pipes, sockets and devices are all "special". Swapping one for another is not noticed.
- A renamed file is shown as one removed and one added.
- Folders nested more than 100 deep are reported as an error.

## Tests

```bash
pytest
```

The attack tests win the race on purpose: they swap a file for a symlink or a pipe just
before the scanner opens it. One test about real permissions is skipped when run as root.
