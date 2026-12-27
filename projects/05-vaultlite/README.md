# vaultlite

An encrypted password vault for the terminal, with Argon2id and AES-256-GCM.

It also finds the weak and repeated passwords in the vault, and it never uses the network. The
[threat model](#threat-model) says against whom it helps, and against whom it does not.

```console
$ vaultlite create my.vault
New master password: 
New master password again: 
Created an empty vault. If you forget the master password, nobody can open it.
$ vaultlite add my.vault mail --username iji --url https://example.com
Master password: 
New password for 'mail': 
New password for 'mail' again: 
Added 'mail'
$ vaultlite add my.vault bank --generate --note
Master password: 
Note: 
Note again: 
Added 'bank'
$ vaultlite list my.vault
Master password: 
bank
mail
$ vaultlite get my.vault bank
Master password: 
password  (hidden, --show prints it)
note      (hidden, --show prints it)
$ vaultlite get my.vault bank --show
Master password: 
password  ZbWYiyTU3hQH6Q6e:2W3
note      PIN is 1234
```

Behind every question, I typed something, and the terminal did not show it. Everything new is asked
twice, because nobody can see a typing mistake here.

A password is never an argument. The shell would write it into its history, and every user of the
computer could see it in the list of programs:

```console
$ vaultlite get my.vault mail --master "my long master password"
vaultlite: unexpected argument. A password is never an argument, the program asks for it. If this was a real one, change it: it is in the history of your shell now
```

## Install and run

Needs Python 3.11 or newer, and Git.

```bash
cd projects/05-vaultlite
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
vaultlite create my.vault
```

This is the only project here so far with dependencies. Encryption that is written at home
usually has a hole that its author does not see, so it comes from
[cryptography](https://cryptography.io) (AES-GCM) and
[argon2-cffi](https://argon2-cffi.readthedocs.io) (Argon2id).

The third dependency is [passaudit](../01-passaudit), project 01 of this repository. In
`pyproject.toml` it is not only a name, but the address of this repository with one fixed commit. The
name `passaudit` is not taken on PyPI, where `pip` looks for names. So a stranger could upload a
package with this name, `pip` would install it here, and it would see every password in the vault. This
attack is called dependency confusion.

## Commands

| Command | What it does |
|---|---|
| `create VAULT` | Make a new, empty vault. The master password needs 15 characters or more, and it must not be easy to guess |
| `add VAULT NAME` | Ask for a password and store it. `--username`, `--url`, `--note` (asks for it), `--generate` |
| `get VAULT NAME` | Show an entry. `--show` prints the password and the note too |
| `list VAULT` | Show the names of all entries |
| `delete VAULT NAME` | Delete an entry |
| `audit VAULT` | Find weak and repeated passwords. `--wordlist` for more common passwords |
| `generate` | Print a random password and store nothing |
| `change-master VAULT` | Choose another master password |
| `upgrade VAULT` | Make every guess more expensive. `--memory` in MiB, `--passes` |
| `backup VAULT BACKUP` | Check the vault and copy it to a new file |
| `restore BACKUP VAULT` | Check a backup and make it a vault again |

**Copy a password** without showing it. The question goes to the terminal and only the password goes
into the pipe, without a line break at the end. In a website, a line break would press Enter.

```bash
vaultlite get my.vault bank --only-password | wl-copy    # Linux with Wayland. macOS: pbcopy
```

**In a script**, `--stdin` reads the answers from a pipe or a file, one on each line, in the order of
the questions. The number of lines must be exactly right. Otherwise, somebody could store a private
key with 30 lines, only the first line would be taken, and there would be no error. Do not write
`echo "password" | vaultlite`, because then it is in the history again.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | There is no entry with this name, or the name is taken |
| 2 | Usage error, or an answer that cannot be used |
| 3 | The file could not be read or saved, or it is damaged |
| 4 | Wrong master password |
| 5 | `audit` found a password that should be changed |
| 130 | Stopped with Ctrl+C |

## Find weak passwords

```console
$ vaultlite audit my.vault
Master password: 
'forum'
  - Too easy to guess: about 10^5 guesses.
  - Contains a common word or password. Swapping letters for symbols does not help.
  - Contains a year, which attackers append first.
  - The same as for 'mail'. A thief tries it there too.
'mail'
  - Too easy to guess: about 10^5 guesses.
  - Contains a common word or password. Swapping letters for symbols does not help.
  - Contains a year, which attackers append first.
  - The same as for 'forum'. A thief tries it there too.
'shop'
  - Easy to guess with the name, the username or the URL of this entry.
To change: 3 of 5 passwords, the master password included. Compared with 219 common words.
```

[passaudit](../01-passaudit) counts how many guesses an attacker needs. Here, 10<sup>10</sup> is the
minimum. This is what ten random characters get, because passaudit counts strictly. vaultlite adds what
passaudit alone cannot know:

- **The same password twice.** If the forum loses it, a thief tries it for the mail too. This is worse
  than a password that is a bit too short.
- **Words of the entry itself.** The password of `shop` was `ShoesRt5!v9x`, and the URL was
  `https://tiger-shoes.example.com`. Without this URL, it would be a good password.
- **The master password.** It is checked like the others, and it must not be the password of an entry.
  `create` and `change-master` refuse a weak one, for example `aaaaaaaaaaaaaaa`, which has 15 characters:

```console
$ vaultlite create my.vault
New master password: 
New master password again: 
vaultlite: choose another master password. Too easy to guess: about 10^2 guesses. Contains repeated characters or a repeated block.
```

The built-in list has only 219 words, so take a longer one. The first 200,000 lines are used:

```bash
gunzip -c /usr/share/wordlists/rockyou.txt.gz > rockyou.txt    # Kali
vaultlite audit my.vault --wordlist rockyou.txt
```

A packed list is an error. It has almost no word that can be read, so every password would look good.

**A wrong alarm** is rare. Of 200,000 random passwords with 12 characters, 14 were reported, because
there was a short word or a pattern in them by chance. Of 20,000 with the default of 20 characters, it
was none. 10,000 entries take 3.3 seconds.

**To change a password**, add a new entry with `--generate`, change the password on the website, and only
then delete the old entry.

### Why it does not ask for known breaches

passaudit can ask Have I Been Pwned if a password is in a known breach. It sends only the first 5
characters of the SHA-1 hash. One password in 1,048,576 has the same 5, so this is almost nothing about a
password alone. But together with a stolen vault, it is a filter. SHA-1 is fast, and only the guesses with
the right 5 characters need the slow Argon2id. I tried it with my example password:

| 10,000,000 wrong guesses against a stolen vault | Argon2id runs | Time |
|---|---|---|
| The attacker has only the vault | 10,000,000 | 39 days |
| The attacker also saw the 5 characters | 13 | 9 seconds |

So vaultlite never sends anything. For the password of one entry, you can decide to ask. This one is only
as safe as the website that stores it, and passaudit reads it from a pipe:

```bash
vaultlite get my.vault mail --only-password | ../01-passaudit/.venv/bin/passaudit --stdin
```

Take the passaudit from its own folder, like here. The copy inside vaultlite is an older commit. If the
answer of the server is cut in the middle, the old one can say "not found". vaultlite does not use this
part of it.

## Random passwords

```console
$ vaultlite generate
d:2QhY!dramY:HVFFyjf
$ vaultlite generate --length 30 --no-symbols
vj8S6iwffWg4ZS6F5oNa28kAb3dPLg
```

Every character comes from `secrets.choice`, which asks the operating system for random numbers. There
are 67 characters: letters, digits and 10 symbols, without `l`, `I`, `O`, `0` and `1`, because
somebody may have to read them on a phone. Every password has at least one of each group. If one is
missing, the whole password is thrown away and made again.

How long does it take to find such a password, if a website lost its hash and the hash is a fast one,
such as MD5? I calculated this with 100 billion guesses per second, like in
[passaudit](../01-passaudit):

| Length | Possible passwords | Half of all guesses |
|---|---|---|
| 8, which vaultlite refuses | 2<sup>47</sup> | 14 minutes |
| 10, which vaultlite refuses | 2<sup>60</sup> | 58 days |
| 12, the minimum | 2<sup>72</sup> | 850 years |
| **20, the default** | **2<sup>121</sup>** | **more than 10<sup>17</sup> years** |

## Backup and restore

```console
$ vaultlite backup my.vault usb/backup.vault
Master password: 
The backup is done. Entries: 2. It will always open with the master password of today, also after you change the one of the vault.
$ vaultlite list my.vault
Master password: 
vaultlite: the password is right, but the file was changed or damaged
$ mv my.vault damaged.vault
$ vaultlite restore usb/backup.vault my.vault
Master password of the backup: 
The vault is back. Entries: 2
```

A backup has exactly the same bytes as the vault. So it is encrypted, and every command works with it,
for example `vaultlite list usb/backup.vault`. Then why not `cp`? It also copies a damaged vault, maybe
over the last good backup, and nobody sees it until the day when it is needed. `backup` opens the vault
first. A damaged file or a wrong master password is an error now, and not on that day.

Both commands are the same function in two directions, and they never replace a file. A restore over
the vault would delete every entry that is newer than the backup:

```console
$ vaultlite restore usb/backup.vault my.vault
vaultlite: the name 'my.vault' is taken. Nothing is ever replaced, so rename it first
```

## Change the master password

```console
$ vaultlite change-master my.vault
Master password: 
New master password: 
New master password again: 
Changed the master password. Backups and other copies still open with the old one. If somebody else may know it, change the passwords in the vault too.
$ vaultlite list my.vault
Master password: 
vaultlite: wrong password, or the header of the file was changed
$ vaultlite list usb/backup.vault
Master password: 
bank
mail
```

The second and the third command got the old password. On a website, a new password stops the old one
everywhere, because there is only one server that decides. Here, every copy of the file decides for
itself. If somebody has a copy and the old password, no command on this computer can change that. Only
new passwords on the websites help. After the change, make a new backup and delete the old ones.

The change is one save, like all others, so a crash cannot lock you out. I killed the program 200 times
at a random moment while it changed the master password. Every time, exactly one of the two passwords
opened the vault with all entries: 79 times the old one and 121 times the new one.

## Make every guess more expensive

Computers become faster, so a cost that is good today is too low in ten years. `upgrade` brings an old
vault to the default of today, or higher:

```console
$ vaultlite upgrade my.vault --memory 512
Master password: 
One guess now takes 512 MiB of memory and 3 passes. Before, it was 256 MiB of memory and 3 passes.
$ vaultlite upgrade my.vault
Master password: 
Nothing to upgrade. One guess already takes 512 MiB of memory and 3 passes.
```

It never makes a guess cheaper. You pay the same price each time you open the vault: on the computer
where I ran this, 0.33 seconds with 256 MiB, 0.66 with 512 MiB and 1.35 with 1 GiB. Every other computer
that opens this vault needs the memory too. And an old copy keeps its old cost.

## Use it from Python

The same operations are functions, and the command line is only a layer around them:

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

A backup first. Then one changed bit in the file, and a file from an attacker that asks for 4 TiB of
memory:

```pycon
>>> from vaultlite import change_master, copy, upgrade
>>> backup = Path("backup.vault")
>>> copy(vault, master, backup)
2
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

Bring the backup back, and change the master password and the cost:

```pycon
>>> vault.unlink()
>>> copy(backup, master, vault)
2
>>> change_master(vault, master, "a new and longer password")
>>> before, after = upgrade(vault, "a new and longer password", memory_kib=300 * 1024)
>>> after
Cost(memory_kib=307200, passes=3, lanes=4)
>>> names(vault, "a new and longer password")
['bank', 'mail']
>>> names(backup, master)
['bank', 'mail']

```

And find the weak ones. The result has names and reasons, but no password:

```pycon
>>> from vaultlite import audit
>>> found = audit(vault, "a new and longer password")
>>> found.master
[]
>>> for name, problems in found.entries.items():
...     print(name, problems)
bank ['Too easy to guess: about 10^8 guesses.', 'Contains a common word or password. Swapping letters for symbols does not help.']
mail ['Too easy to guess: about 10^7 guesses.', 'Contains a common word or password. Swapping letters for symbols does not help.']

```

These examples are part of the tests, so they always show what really happens.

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
| `vault.py` | The operations, from `create` to `audit` |
| `weakness.py` | What is wrong with a password, with the help of passaudit |
| `generator.py` | Random passwords |
| `prompts.py` | The hidden questions, and the same answers from `--stdin` |
| `cli.py` | The commands and the output |
| `errors.py` | The seven kinds of errors |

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
| Save until a disk of 64 KiB is full | The error `No space left on device`, and all older entries are there |
| A backup of 70 KB to a disk of 64 KiB | The same error, and no half backup |

In Python, an `add` takes 1.3 seconds with the default cost. This is two runs of Argon2id, one to open
and one to save. The size does not matter much: with 10,000 entries, everything else takes less than
0.1 seconds. The command `vaultlite add` has a third run, because it opens the vault before it asks for
the new password. So a wrong master password is an error before you type the rest. On a faster computer
(2.6 GHz), the function takes 0.9 seconds and the command 1.4.

## A question that nobody can read

These are the system calls of one question, recorded with `strace` (shortened):

```text
openat("/dev/tty", O_RDWR|O_NOCTTY) = 3                         the terminal, also if the output is a pipe
ioctl(3, TCSETSF, {c_lflag=ISIG|ICANON|ECHOE|ECHOK|...})        ECHO is off now
write(3, "Master password: ")
read(3, "my long master password\n")
ioctl(3, TCSETSF, {c_lflag=ISIG|ICANON|ECHO|ECHOE|ECHOK|...})   ECHO is on again
```

The terminal shows what you type because the system sends every letter back. This is `ECHO`. It must be
off before the question is written, and on again after an error or Ctrl+C. `getpass` from Python does
both. The tests start vaultlite in a real terminal and look at everything that is on the screen.

`strace` shows the password too. If the system allows it, every program of the same user can read it.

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
hashes. A bad password is still bad: a list of 10,000 common passwords takes 90 minutes. This is why
`create` refuses one.

## Threat model

**What is protected:** everything inside the file, also the names of the entries. Without the master
password, nobody can read it, and nobody can change it without an error the next time.

**The attacker** has a copy of the file, for example from a stolen laptop, a lost USB stick, a cloud
folder or an old backup. They know how vaultlite works, they have fast computers and a lot of time. But
they are not on your computer while you use the vault.

| The attacker | Result |
|---|---|
| Reads the file | They see that it is a vault, how large it is and what one guess costs. Nothing else |
| Tries master passwords | One guess is one run of Argon2id. The weakest one that `create` accepts needs about 10<sup>10</sup> guesses. For half of them, the computer where I ran this needs 54 years. **1,000 of these computers need 20 days**, so take a better one than the minimum |
| Changes one byte, or cuts the file | An error, and nothing is saved over it |
| Gives you a file that asks for 4 TiB of memory, a link or a pipe | Refused before any work |
| Has another account on the same computer | They cannot open the file (mode 0600). In the list of programs, they see the name of an entry, but never a password |
| Steals the passwords of one website | They get this one. If `audit` finds no repeated password, it opens nothing else |
| Uploads a package with the name `passaudit` | It is never installed, because the address and the commit are fixed |

**What it does not protect against:**

| The attacker | Why it does not help |
|---|---|
| **Runs programs as you, or is root** | Malware can read the keyboard and the memory, or replace vaultlite with a program that looks the same. No password manager can stop this |
| Is behind you, or at your unlocked computer | The vault asks for the master password every time. But what `--show` printed is still on the screen, and a copied password is still in the clipboard |
| Puts back an older copy of the vault | **Accepted.** It is a correct vault, only an old one. Nothing in the file can say that there is a newer one |
| Has an old copy and the old master password | It opens for ever, also after `change-master` |
| Deletes the file, or encrypts it and wants money | The vault is gone. Only a backup in another place helps |
| Sends you to a false website | vaultlite does not know where you paste a password. A password manager in the browser compares the address, and this is a real advantage |
| Puts bad code into Python, `cryptography` or `argon2-cffi` | It would run as a part of vaultlite. For these, `pip` takes the newest version, and nothing here checks it |
| Forces you to say the master password | The file shows what it is, and there is no second, hidden vault |
| Nobody: you forget the master password | There is no other way in. That is the idea, and it is also a risk |

I tried the second user, the older copy, the changed bytes, the cut file and the list of programs with
the real program. The others follow from how it works.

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
| A save keeps the cost of the file, and `upgrade` can only raise it | Otherwise a stronger vault would become weaker, and nobody would see it |
| `upgrade` does not change the lanes | They say how many cores can share the work of one guess. More of them would not make it more work |
| `upgrade` uses the new cost before the old file is replaced | If this computer does not have the memory, the vault stays as it was |
| `change-master` refuses the old password as the new one | The user would believe that the old password is worth nothing now |
| A backup is the bytes that were checked, and the file is not read again | To check the password takes some time, and somebody could replace the file in this moment |
| `backup` and `restore` never replace a file | It could be the only good copy, or a newer vault |
| A vault that is too large to be read is not saved | The save would work, and the vault could never be opened again |
| Names cannot have control characters, and the list of these is fixed | They could hide a line in a list. My first version asked Python what is printable. Python 3.11 does not know the newest emoji, so it would have refused a whole vault from Python 3.13 |
| Stored passwords are not changed at all, not even a space | Only the master password and the names are normalized. A website compares the exact text |
| Unicode passwords are normalized with NFC | `é` can be one character or two, depending on the system. The owner would be locked out on the second computer |
| Without a terminal that can hide the answer, nothing is asked | `getpass` from Python only prints a warning in this case, and then it reads the password visibly |
| A typed answer with a control character is refused | An arrow key does not move here. It writes `\x1b[D` into the hidden password, and then no website accepts it |
| A typed answer has at most 1,000 bytes | A Linux terminal cuts a line after 4,095 bytes and says nothing. The vault would store a password without its end |
| `get` hides the password and the note until `--show` | Who only looks up a username should not show the password to the whole room |
| On a terminal, control characters in an entry are printed as `\x1b` | Another program can have written them. A terminal would obey them, for example delete the screen |
| A generated password without a digit is thrown away as a whole | To put a digit in afterwards also works, but then some passwords are more likely than others. The tests measure this |
| `audit` never says how a password looks, only what is wrong with it | The output can end up in a ticket or a photo. It is still a list of your weakest accounts, so do not share it |
| `audit` has its own exit code | A script must not mistake "found a weak password" for an error, or an error for "nothing found" |
| A weak entry is stored, a weak master password is refused | A website can demand a PIN of 4 digits. But the master password is only your choice, and everything depends on it |
| vaultlite never uses the network | See [above](#why-it-does-not-ask-for-known-breaches). A test checks that the part of Python that opens connections is not even loaded |
| passaudit is one fixed commit, not a name or a branch | A name can be taken by a stranger, and a branch can change. The price: an improvement in passaudit only arrives here when somebody changes the commit |
| `secrets` and not `random` | After 624 numbers of 32 bits from `random`, all following numbers can be calculated |
| Too little memory is its own error | "Wrong password" would make the user doubt the right one |

## Limits

- **The names are only secret inside the vault.** `add my.vault mail --username iji` is in the history
  of the shell, and other users can see it while the program runs. The password and the note never are.
- After `--show`, the password stays in the window of the terminal until you close it. And vaultlite
  does not clear the clipboard.
- **`audit` finds bad passwords, but it cannot prove that one is good.** It does not know your pet or
  your birthday, only what is in the entry, and from there only words with 4 letters or more. A sentence
  from a famous song looks very strong to it.
- Two passwords that are almost the same, such as `...2025` and `...2026`, are not reported as repeated.
- There is no way to say that a weak entry is fine. A PIN is reported every time.
- Only a new master password is checked. An old, weak one still opens the vault, and `audit` reports it.
- `create` from Python does not check the master password. The command does.
- After a wrong master password, the program ends. Run it again.
- **It does not help on a computer with malware.** Whoever can read the keyboard or the memory has
  the password and the content.
- Python cannot reliably delete a password or a key from memory. They stay there for some time
  after the work is done, and can end up in swap or in a crash dump.
- An old copy of the vault is still a correct vault, with its old master password and its old cost. If
  somebody puts back last month's file, vaultlite does not notice.
- vaultlite does not make backups on its own, and it does not say that a backup on the same disk as
  the vault is lost together with it. It also does not read the backup again. Take the USB stick out,
  put it back and run `vaultlite list` on it.
- Next to a backup there is an empty file too, such as `backup.vault.lock`. There you can delete it.
- There is no command to make guesses cheaper again, for example for a small computer.
- The lock is not fair. If other programs save again and again without a pause, one program can wait
  until it gives up after 10 seconds. It says so, and nothing is lost.
- The size of the file shows the size of the content, exactly to the byte. Who has the file from
  before and after an `add` knows how long the new entry is. The header shows that it is a vault,
  and what a guess costs.
- The lock works between programs on one computer. If a cloud folder changes the same vault on two
  computers, one of the changes is lost.
- A deleted entry is gone from the file, but not from backups or from old blocks on the disk. The same
  is true for a vault with the old master password.
- After a crash, a file `.vaultlite-...` can stay in the folder. It is encrypted and private, but it
  keeps the master password of that day. You can delete it.
- A vault with open permissions, for example after a copy, is still opened without a warning. The
  next save makes it private again.
- There is no command to change an entry. Delete it and add it again.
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

Others open a real terminal, type passwords, arrow keys and Ctrl+C, and check that nothing secret is on
the screen.

I also broke the code to see if the tests notice. For the file and the operations I did this in 261
ways, and the tests miss 48. In 30 of them, only the words of a message are different. The other 18
change a number that is a choice, such as the 16 MiB or the 10 seconds of waiting, or they make no
difference that a user can see. For the commands, the questions and the random passwords it was 316
ways, and the tests miss 37. In 32 of them, only words of the help or of a message are different.

Later I did it again for the new master password, the upgrade and the backup, in 231 ways. The tests miss
37. In 31 of them, only words of a message are different, and the other 6 make no difference at all. For
`audit`, it was 153 ways, and the tests miss 13: 6 are only words, and 7 make no visible difference.
