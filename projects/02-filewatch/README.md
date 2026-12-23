# filewatch

A small file integrity monitor, in the spirit of Tripwire. It records what a folder
looks like, so that a later scan can show what somebody changed.

**In progress.** Today it can create a baseline. Signing the baseline, comparing a
folder against it and watching continuously are the next steps in the
[roadmap](../../ROADMAP.md).

```console
$ filewatch baseline site -o site.json
Scanned '/tmp/demo/site': files 2 (36 bytes), symlinks 1, special 0
Baseline written to 'site.json'
```

Two of the three entries in `site.json`:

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
$ filewatch baseline site -o site.json
filewatch: 1 item(s) could not be read, so no baseline was written:
  'app.conf': Permission denied
```

## Install and run

Needs Python 3.11 or newer on Linux or macOS. There are no runtime dependencies.

```bash
cd projects/02-filewatch
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

filewatch baseline ~/project -o ~/project.json
filewatch baseline ~/project -o ~/project.json --force   # replace an old baseline
```

| Exit code | Meaning |
|---|---|
| 0 | The baseline was written |
| 2 | Usage error |
| 3 | Something could not be read or written, so there is no new baseline |

Code 1 is kept for "changes found", which the `check` command will use.

## How it works

1. **Walk the folder.** Each folder is opened relative to its parent's file descriptor,
   not by its full path.
2. **Record each item.** Regular files are hashed with SHA-256, 1 MB at a time. A 1 GB
   file needed 20 MB of memory. Symlinks are stored as text. Pipes, sockets and devices
   are noted but never opened.
3. **Save it.** The JSON goes to a temporary file with mode 0600, which is then renamed.
   A crash cannot leave half a baseline.

As a check, a scan of `/usr/share` (45,649 files) gave the same hashes as `sha256sum`.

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
| File names are escaped when printed | A name can hold terminal codes that hide or fake output |

## Limits

- **The baseline is not signed yet.** Anyone who can edit it can hide a change. This is
  the next task.
- There is no `check` command yet, so finding changes is still up to you.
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
