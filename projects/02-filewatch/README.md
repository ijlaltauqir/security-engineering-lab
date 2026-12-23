# filewatch

A small file integrity monitor, in the spirit of Tripwire. It records what a folder
looks like, so that a later scan can show what somebody changed.

**In progress.** Today it can create a signed baseline and check the signature.
Comparing a folder against its baseline and watching continuously are the next steps in
the [roadmap](../../ROADMAP.md).

```console
$ filewatch baseline site -o site.baseline --key-file filewatch.key
Scanned '/tmp/demo/site': files 2 (36 bytes), symlinks 1, special 0
Signed baseline written to 'site.baseline'

$ filewatch verify site.baseline --key-file filewatch.key
Signature is valid. 3 items in '/tmp/demo/site'
Created 2026-12-23T20:29:48+00:00
```

Then an attacker adds a line to `deploy.sh`, and puts the new hash in the baseline to
hide it:

```console
$ filewatch verify site.baseline --key-file filewatch.key
filewatch: refused 'site.baseline': wrong signature. The file was changed, or the key is different.
```

The first line of the file is the signature. The rest is JSON. Two of its three entries:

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
  "path": "users",
  "kind": "symlink",
  "mode": "0777",
  "uid": 1000,
  "gid": 1000,
  "target": "/etc/passwd"
}
```

The symlink is recorded as a link. `/etc/passwd` itself was not opened.

If anything cannot be read, there is no baseline:

```console
$ filewatch baseline site -o site.baseline --key-file filewatch.key
filewatch: 1 item(s) could not be read, so no baseline was written:
  'app.conf': Permission denied
```

## Install and run

Needs Python 3.11 or newer on Linux or macOS. There are no runtime dependencies.

```bash
cd projects/02-filewatch
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

(umask 077; openssl rand -hex 32 > ~/filewatch.key)      # make a key only you can read

filewatch baseline ~/project -o ~/project.baseline --key-file ~/filewatch.key
filewatch verify ~/project.baseline --key-file ~/filewatch.key
```

Add `--force` to replace an old baseline. Without `--key-file`, the key is read from the
`FILEWATCH_KEY` environment variable.

| Exit code | Meaning |
|---|---|
| 0 | The baseline was written, or its signature is valid |
| 2 | Usage error, or no safe key |
| 3 | Something could not be read or written, so there is no result |
| 4 | The baseline has a wrong signature or none. Do not trust it |

Code 1 is kept for "changes found", which the `check` command will use.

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
5. **Verify before reading.** `verify` computes the signature again from the bytes in the
   file. The JSON is parsed only if the two match.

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
| File names are escaped when printed | A name can hold terminal codes that hide or fake output |

## Limits

- There is no `check` command yet, so finding changes is still up to you. It is the next
  task.
- **The same key signs and verifies.** An attacker who becomes root on the machine can
  read the key and sign a false baseline. Keep the key and the baseline on another
  machine if you can.
- **An old baseline can be put back.** Its signature is still valid. `verify` prints the
  creation time, so compare it with the one you expect.
- It trusts the folder at the moment of the first scan. If it was already compromised,
  the baseline records the compromised state.
- It records files, not folders. The mode and owner of a folder, and empty folders, are
  not covered. Neither are ACLs, extended attributes or file capabilities.
- A scan is not a snapshot. A file added while the scan runs may be missed.
- Folders with busy log files may fail, because those files change while they are read.
- Folders nested more than 100 deep are reported as an error.

## Tests

```bash
pytest
```

The attack tests win the race on purpose: they swap a file for a symlink or a pipe just
before the scanner opens it. One test about real permissions is skipped when run as root.
