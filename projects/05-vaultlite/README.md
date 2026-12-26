# vaultlite

An encrypted password vault for the terminal, with Argon2id and AES-256-GCM.

**In progress.** Today there is the file format and the encryption: two Python functions that
lock and open a text. There is no command to type yet. Adding and listing passwords, and the
command line, are the next steps in the [roadmap](../../ROADMAP.md).

```pycon
>>> from vaultlite import seal, unseal
>>> vault = seal(b"mail: tiger-lamp", "my long master password")
>>> unseal(vault, "my long master password")
b'mail: tiger-lamp'

```

One wrong letter in the password, and one changed bit in the file:

```pycon
>>> unseal(vault, "my long master passwort")
Traceback (most recent call last):
    ...
vaultlite.errors.WrongPassword: wrong password, or the header of the file was changed

>>> changed = vault[:-1] + bytes([vault[-1] ^ 1])
>>> unseal(changed, "my long master password")
Traceback (most recent call last):
    ...
vaultlite.errors.BadVault: the password is right, but the file was changed or damaged

```

A file from an attacker that asks for 4 TiB of memory:

```pycon
>>> hostile = vault[:10] + bytes([255, 255, 255, 255]) + vault[14:]
>>> unseal(hostile, "my long master password")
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

| File | Job |
|---|---|
| `kdf.py` | Password to key, and the limits for the cost |
| `container.py` | The file format, `seal` and `unseal` |
| `errors.py` | The four kinds of errors |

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
>>> vault[:22].hex(" ")
'76 61 75 6c 74 6c 69 74 65 01 00 04 00 00 00 00 00 03 00 00 00 04'
>>> len(vault) - len(b"mail: tiger-lamp")
98

```

I also wrote a small program in Node.js, only from this table and with other libraries. It opens
files of vaultlite, and vaultlite opens its files. One of them is in the tests.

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
| Unicode passwords are normalized with NFC | `é` can be one character or two, depending on the system. The owner would be locked out on the second computer |
| Too little memory is its own error | "Wrong password" would make the user doubt the right one |

## Limits

- **It does not help on a computer with malware.** Whoever can read the keyboard or the memory has
  the password and the content.
- Python cannot reliably delete a password or a key from memory. They stay there for some time
  after the work is done, and can end up in swap or in a crash dump.
- An old copy of the vault is still a correct vault. If somebody puts back last month's file,
  vaultlite does not notice.
- The size of the file shows the size of the content, exactly to the byte. The header shows that
  it is a vault, and what a guess costs.
- "Wrong password" can also mean that somebody changed the salt, the cost or the check. Without the
  right key, nobody can tell the difference.
- A forgotten password cannot be recovered. There is no back door.
- The limits allow a file that takes 13 seconds and 1 GiB of memory. If the memory is not there,
  the system can stop the program before it can print an error. I tested the error only with a
  simulated failure.
- The whole content is held in memory, and there is no maximum size yet.
- This is a learning project, and no expert has reviewed it. For real passwords, use a password
  manager that experts have checked, such as KeePassXC or Bitwarden.

## Tests

```bash
pytest
```

One test changes every single byte of a file, one after the other, and wants an error each time.
Others cut the file at every position, mix two files, and repeat a nonce on purpose to show the
leak. I also broke the code in 111 ways to see if the tests notice. They missed seven, and all of
these only change the words of an error message.
