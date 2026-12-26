# vaultlite

An encrypted password vault for the terminal, with Argon2id and AES-256-GCM.

**In progress.** Today there are five Python functions: `create`, `add`, `get`, `names` and
`delete`. There is no command to type yet. The command line, with a hidden password prompt, is the
next step in the [roadmap](../../ROADMAP.md).

```pycon
>>> from pathlib import Path
>>> from vaultlite import Entry, add, create, delete, get, names
>>> vault, master = Path("my.vault"), "my long master password"
>>> create(vault, master)
>>> add(vault, master, "mail", Entry("tiger-lamp", username="iji"))
>>> add(vault, master, "bank", Entry("river-stone"))
>>> names(vault, master)
['bank', 'mail']
>>> get(vault, master, "mail")
Entry(username='iji', url='')
>>> get(vault, master, "mail").password
'tiger-lamp'

```

The password is not in the output of `get`, only if you ask for it. An entry is never replaced by
accident, and a wrong password changes nothing:

```pycon
>>> add(vault, master, "mail", Entry("new-password"))
Traceback (most recent call last):
    ...
vaultlite.errors.EntryError: there is already an entry with this name

>>> delete(vault, "my long master passwort", "mail")
Traceback (most recent call last):
    ...
vaultlite.errors.WrongPassword: wrong password, or the header of the file was changed

>>> names(vault, master)
['bank', 'mail']

```

One changed bit in the file, and a file from an attacker that asks for 4 TiB of memory:

```pycon
>>> good = vault.read_bytes()
>>> _ = vault.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
>>> names(vault, master)
Traceback (most recent call last):
    ...
vaultlite.errors.BadVault: the password is right, but the file was changed or damaged

>>> _ = vault.write_bytes(good[:10] + bytes([255, 255, 255, 255]) + good[14:])
>>> names(vault, master)
Traceback (most recent call last):
    ...
vaultlite.errors.BadVault: refused before any work was done: Argon2id memory is 4294967295, allowed is 19456 to 1048576

```

These examples are part of the tests, so they always show what really happens.

## Install and run

Needs Python 3.11 or newer.

```bash
cd projects/05-vaultlite
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python     # then type the examples from above
```

This is the only project here so far with dependencies. Encryption that is written at home
usually has a hole that its author does not see, so it comes from
[cryptography](https://cryptography.io) (AES-GCM) and
[argon2-cffi](https://argon2-cffi.readthedocs.io) (Argon2id).

## How it works

1. **Password to key.** Argon2id turns the password and a random salt into 64 bytes. The first
   half is the key. The second half is the check, which is stored in the file.
2. **Encrypt.** AES-256-GCM encrypts the content and adds a tag. Without the key, nobody can make
   a new tag, so every change is noticed. The tag covers the header too.
3. **Open.** First the header is checked, then the password, then the tag. The content is only
   returned if all three are right.
4. **Save.** Take the lock, read the vault, change the entries, encrypt everything again, write it
   to a new file, and rename this file to the name of the vault.

| File | Job |
|---|---|
| `kdf.py` | Password to key, and the limits for the cost |
| `container.py` | The file format, `seal` and `unseal` |
| `entries.py` | What an entry is, and the entries as JSON |
| `storage.py` | The lock, the safe save, and reading a file that may be a trap |
| `vault.py` | The five operations |
| `errors.py` | The six kinds of errors |

## The file

| Offset | Size | Content |
|---|---|---|
| 0 | 9 | `vaultlite` |
| 9 | 1 | Format version, now 1 |
| 10 | 4 | Argon2id memory in KiB |
| 14 | 4 | Argon2id passes |
| 18 | 4 | Argon2id lanes |
| 22 | 16 | Salt |
| 38 | 32 | Password check |
| 70 | 12 | Nonce |
| 82 | any | Encrypted content, then the tag of 16 bytes |

Numbers are big-endian. The first 22 bytes are the same in every file with the default cost, the
rest looks random:

```pycon
>>> good[:22].hex(" ")
'76 61 75 6c 74 6c 69 74 65 01 00 04 00 00 00 00 00 03 00 00 00 04'

```

Inside is JSON. An unknown field is an error, because a save would delete what this version does not
know:

```pycon
>>> from vaultlite import unseal
>>> unseal(good, master).decode()
'{"entries": {"mail": {"password": "tiger-lamp", "username": "iji", "url": "", "note": ""}, "bank": {"password": "river-stone", "username": "", "url": "", "note": ""}}}'

```

I also wrote a small program in Node.js, only from this table and with other libraries. It opens
files of vaultlite, and vaultlite opens its files. One of them is in the tests.

## A save that cannot go wrong halfway

A normal write empties the file first. If the computer stops at this moment, all passwords are
gone. And if two programs save at the same time, the second one deletes the entry of the first.
These are the system calls of one `add`, recorded with `strace` (shortened):

```text
openat("my.vault.lock", O_RDWR|O_CREAT|O_NOFOLLOW, 0600) = 3
flock(3, LOCK_EX|LOCK_NB)                                       only one program can be here
openat("my.vault", O_RDONLY|O_NONBLOCK|O_NOFOLLOW) = 4          read
openat(".vaultlite-_h91gdre", O_RDWR|O_CREAT|O_EXCL, 0600) = 4  a new file, only for the owner
fsync(4)                                                        the content is on the disk
rename(".vaultlite-_h91gdre", "my.vault")                       old or new, never half
fsync(4)                                                        the new name is on the disk too
```

I tried what the tests cannot show completely:

| Try | Result |
|---|---|
| Kill the program 200 times at a random moment while it saves | The vault opened every time, and every entry that was confirmed was there. Six temporary files were left |
| Four programs add 5 entries each, five times | 20 of 20 entries every time |
| The same without the lock | 5 or 6 of 20 entries, and no error message |
| Save until a disk of 64 KiB is full | `cannot save the vault: No space left on device`, and all older entries are there |

An `add` takes 1.3 seconds with the default cost. This is two runs of Argon2id, one to open and one to
save. The size does not matter much: with 10,000 entries, everything else takes less than 0.1 seconds.

## What one guess costs

Whoever steals the file can try passwords on their own computer, and no lock stops them after
three tries. Only the cost of a guess slows them down. Measured on two cores of a 2.1 GHz Xeon:

| Setting | Memory | Passes | Lanes | Time for one guess |
|---|---|---|---|---|
| Weakest that vaultlite accepts, the minimum of OWASP | 19 MiB | 2 | 1 | 0.03 s |
| RFC 9106, for computers with little memory | 64 MiB | 3 | 4 | 0.14 s |
| **Default** | **256 MiB** | **3** | **4** | **0.55 s** |
| Strongest that vaultlite accepts | 1 GiB | 10 | 1 | 13 s |

In the 0.55 seconds of one guess, a simple Python loop on the same computer makes about 585,000 SHA-256
hashes. A bad password is still bad: a list of 10,000 common passwords takes 90 minutes.

## Security decisions

| Decision | Reason |
|---|---|
| Every `seal` makes a new salt and a new nonce | GCM is broken if a key and a nonce are used twice together. The difference between both contents is then visible without the key, and a test shows it. Here one of the two new values is already enough |
| The nonce is no argument of `seal` | What a caller cannot choose, a caller cannot get wrong. The price is one more Argon2id run for each save |
| The check is in the header | With GCM alone, somebody can build a file that opens with two passwords. The tests have such a file. The check also separates "wrong password" from "damaged file" |
| The check is half of the Argon2id output, not a hash of the password | A fast hash in the file would be a shortcut around Argon2id |
| The cost is in the file, with a minimum and a maximum | It can grow later, and old files still open. But the file is read before anything proves who wrote it, so it must not ask for 4 TiB or for almost nothing |
| One version number for the whole recipe | A file that could name its own algorithm could also name a weak one |
| The header is associated data of GCM | Today each field is also protected in another way, for example a new salt gives another key. A field that comes later is protected without anybody thinking of it |
| The lock is on a second file, `my.vault.lock` | Every save puts a new file in the place of the vault. A lock on the vault would stay on the old file, and the next program would get in |
| To read, no lock is needed | A rename happens in one step, so there is always a complete vault |
| A symbolic link is refused | The rename would replace the link and not the real file. Then there are two vaults, and one of them is old |
| A vault of another user is not changed | The new file belongs to whoever runs the program. After one save with `sudo`, the owner could not open the own vault any more |
| A save keeps the cost of the file | Otherwise a stronger vault would become weaker, and nobody would see it |
| A vault that is too large to be read is not saved | The save would work, and the vault could never be opened again |
| Names cannot have control characters, and the list of these is fixed | They could hide a line in a list. My first version asked Python what is printable. Python 3.11 does not know the newest emoji, so it would have refused a whole vault from Python 3.13 |
| Stored passwords are not changed at all, not even a space | Only the master password and the names are normalized. A website compares the exact text |
| Unicode passwords are normalized with NFC | `é` can be one character or two, depending on the system. The owner would be locked out on the second computer |
| Too little memory is its own error | "Wrong password" would make the user doubt the right one |

## Limits

- **It does not help on a computer with malware.** Whoever can read the keyboard or the memory has
  the password and the content.
- Python cannot reliably delete a password or a key from memory. They stay there for some time
  after the work is done, and can end up in swap or in a crash dump.
- An old copy of the vault is still a correct vault. If somebody puts back last month's file,
  vaultlite does not notice.
- The size of the file shows the size of the content, exactly to the byte. Who has the file from
  before and after an `add` knows how long the new entry is. The header shows that it is a vault,
  and what a guess costs.
- The lock works between programs on one computer. If a cloud folder changes the same vault on two
  computers, one of the changes is lost.
- A deleted entry is gone from the file, but not from backups or from old blocks on the disk.
- After a crash, a file `.vaultlite-...` can stay in the folder. It is encrypted and private, and you
  can delete it.
- A vault with open permissions, for example after a copy, is still opened without a warning. The
  next save makes it private again.
- There is no operation to change an entry. Delete it and add it again.
- Linux and macOS only, because of the lock. I tested it only on Linux.
- "Wrong password" can also mean that somebody changed the salt, the cost or the check. Without the
  right key, nobody can tell the difference.
- A forgotten password cannot be recovered. There is no back door.
- The limits allow a file that takes 13 seconds and 1 GiB of memory. If the memory is not there,
  the system can stop the program before it can print an error. I tested the error only with a
  simulated failure.
- The whole vault is held in memory. The maximum is 16 MiB, about 100,000 entries.
- This is a learning project, and no expert has reviewed it. For real passwords, use a password
  manager that experts have checked, such as KeePassXC or Bitwarden.

## Tests

```bash
pytest
```

One test changes every single byte of a file, one after the other, and wants an error each time.
Others cut the file at every position, repeat a nonce on purpose to show the leak, kill a program in
the middle of a save, and start four programs that save at the same time.

I also broke the code in 261 ways to see if the tests notice. They miss 48. In 30 of them, only the
words of a message are different. The other 18 change a number that is a choice, such as the 16 MiB
or the 10 seconds of waiting, or they make no difference that a user can see.
