# peek

Looks at a suspicious file without running it: what it is, its hashes, how random it is, what a Windows
or Linux program is made of, the addresses and paths in it, and signs that it hides something. The first ten
minutes of malware analysis, in one command.

**In progress.** Today peek knows the format of a file, reads Windows and Linux programs, and finds URLs, IP
addresses, paths and registry keys. YARA rules and a risk score are the next steps in the [roadmap](../../ROADMAP.md).

These files are harmless. `python tests/samples.py demo` writes them. All that the programs in them can do
is to end at once.

```console
$ peek demo/invoice.pdf.exe
demo/invoice.pdf.exe
  type              Windows program or library (pe)
  size              161,504 bytes
  md5               441bf3b4ebcddad091c66cfa9c9def0f
  sha1              807f468d810a99a4b3d5e7742d51d110ad643550
  sha256            e4964fa8d640b5774f497f749f21808f52da6ebce878e9c4f1b4f583bdd9b361
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           1.53 of 8. Compressed, encrypted or random parts: 7 of 64
  parts             7888888820000000000000000000000000000000000000000000000000000000
  program           program for the terminal, 64-bit x86
  compiled          2023-11-14 22:13:20 UTC, but the author can write any time here
  starts at         0x17000, section CODE1
  section           CODE0     rwx  entropy 0.00            0 bytes, 90,000 in the memory
  section           CODE1     rwx  entropy 7.95       20,480 bytes, 20,001 in the memory
  section           .idata    rw-  entropy 1.21          512 bytes, 134 in the memory
  import            KERNEL32.dll: LoadLibraryA, GetProcAddress, VirtualProtect
  imphash           6859c1fbd5011b39e2b3c5ccd6eda491
  overlay           140,000 bytes behind the program, from byte 21,504: unknown data, entropy 0.00
  signature         none
  hidden_extension  Windows hides .exe, so the name seems to end in .pdf (T1036.007)
  writable_code     the program can write new code into CODE0, CODE1 and run it (T1027.002)
  packed            CODE0 is for code, but it is empty in the file (T1027.002)
  packed            CODE1 is for code, but parts of it are compressed or encrypted (T1027.002)
$ peek demo/cat.gif
demo/cat.gif
  type              GIF picture (gif)
  also              Java program (jar)
  size              264 bytes
  md5               3a00b0dee53afd17daf78d55dce5cc8a
  sha1              c2fe05e757e183bdcd15e718217626aa5d761ddc
  sha256            97ccf2162469fe51b2deeda1739ba781a2e522703f275c182d7978eaf7cfa159
  begins            47 49 46 38 39 61 01 00 01 00 00 00 00 2c 00 00  GIF89a.......,..
  entropy           3.78 of 8. Too small to say more
  parts             4
  two_formats       this is: GIF picture, and it is also: Java program (T1036.008)
```

**`parts`** is the most useful line. The file is cut into up to 64 equal parts, and each digit is the
entropy of one: 0 is always the same byte, 8 is like dice. Malware is often encrypted, so that
scanners cannot read it. Here, somebody added many zeros behind the encrypted code. The entropy of the
whole file is only 1.53, which looks harmless. But the 8s at the beginning are still there.

**`section`** is the most useful part for a Windows program. Each section is a piece of the program with its own
rights: `r` read, `w` write, `x` run. A normal program has `r-x` for code and `rw-` for data, and never
both. This one has two sections with `rwx`. One is empty, and the other one is full of random bytes. This is how a
**packed** program looks: at the start, it unpacks the real code from `CODE1` into `CODE0` and jumps there.
And it only imports three functions, because the real list is packed too.

**`cat.gif`** is a picture *and* a program. A picture is read from its beginning, and a ZIP archive from
its end. A Java program is a ZIP archive. I made a real one: Chromium shows a picture, `file`
says only `GIF image data`, and `java -jar cat.gif` starts the program.

The next one has a signature that does not belong to it. In the demo, this is only a block of the same format,
and not a real signature:

```console
$ peek demo/update.exe
demo/update.exe
  type              Windows program or library (pe)
  size              2,304 bytes
  md5               a12bfaefe77be4c0f895a1cdaa8a353e
  sha1              f177b0d54eafee5038c30162a8ed46878e0fde0a
  sha256            2108c8d2194f97d838f85f160de80c00c01d68c8e8a05ff77e5475da15262f06
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           1.35 of 8
  parts             12
  program           program with windows, 32-bit x86
  compiled          2023-11-14 22:13:20 UTC, but the author can write any time here
  starts at         0x1000, section .text
  section           .text     r-x  entropy 0.02          512 bytes, 1 in the memory
  section           .data     rw-  entropy 0.16          512 bytes, 8 in the memory
  section           .idata    rw-  entropy 0.92          512 bytes, 118 in the memory
  import            KERNEL32.dll: ExitProcess
  import            WS2_32.dll: connect, WSAStartup
  imphash           3cbd0e4f05eec8fe473fe0ca3da40343
  signature         does not fit this file
  bad_signature     the signature is from another file, or somebody changed this file later (T1036.001)
```

In a signature, there is a hash of the program. Anybody can copy the signature of a known company to another
file. A tool that only looks if there is one says "signed". peek calculates the hash and looks if it is in the
signature.

The next one has texts in it, as a program for a remote attacker often has:

```console
$ peek demo/service.exe
demo/service.exe
  type              Windows program or library (pe)
  size              1,536 bytes
  md5               bec5bbea39facdc8f101b36137374ae9
  sha1              a890887147fee235022b02c32c672c8ab266d09a
  sha256            7a664e8a5970d9e30832938760093f2e087d3401b3d1b8d867e5c10372ab0cf6
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           1.38 of 8
  parts             1
  program           program for the terminal, 64-bit x86
  compiled          2023-11-14 22:13:20 UTC, but the author can write any time here
  starts at         0x1000, section .text
  section           .text     r-x  entropy 0.02          512 bytes, 1 in the memory
  section           .rdata    r--  entropy 2.52          512 bytes, 304 in the memory
  imphash           none, because there are no imports
  signature         none
  url               0x428       utf-16  hxxp[://]updates[.]example[.]com/gate[.]php?id=%s
  ip                0x47c       utf-16  192[.]0[.]2[.]7:4444
  registry          0x49a       utf-16  Software\Microsoft\Windows\CurrentVersion\Run
  path              0x400       ascii   C:\Users\dev\loader\Release\loader.pdb
  path              0x4f6       utf-16  %APPDATA%\service.exe
```

These five rows show where to look next: two addresses, the key `Run` (what is there starts after every login), a
place where a program can copy itself, and the name of the project of the author, `loader.pdb`. `0x428` is the place in the
file, for a hex editor. A text is no proof that the program uses it. Here, it uses none of them.

- **UTF-16.** Windows writes most texts with a zero byte after each letter: `h.t.t.p`. From these five, `strings demo/service.exe`
  shows only the path of the author. For the others, you must know that you need `strings -el`. peek always looks for both.
- **`hxxp[://]updates[.]example[.]com`** is a *defanged* address. Somebody will copy this report into a chat or a mail,
  and there nobody can open it with a click. The JSON has the real address, because a program that blocks it needs that one.
- The program also has the text `4.0.0.0`. This is a version and no address, so it is not in the report. `--strings` shows it.

And this is a Linux program that lies:

```console
$ peek demo/backup
demo/backup
  type              Linux program or library (elf)
  size              8,720 bytes
  md5               7e6d26989ccd4e9a87c927d61fdc1f72
  sha1              0443ca1a49cd37d306640850552fc082bf6637f9
  sha256            c9116ca1a07bc0d4594dfc106c1d59a3aa6f753e20ff6e1763c44b9f6d027d12
  begins            7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  .ELF............
  entropy           0.42 of 8
  parts             20000001
  program           program, 64-bit x86
  loader            /lib64/ld-linux-x86-64.so.2
  starts at         0x1000, rights r-x
  segment           0x0             rw-  entropy 1.92          960 bytes, 960 in the memory
  segment           0x1000          r-x  entropy 2.64            9 bytes, 9 in the memory
  library           libc.so.6
  imports           3: socket, connect, execve
  symbols           none (stripped)
  hardening         PIE yes, NX no, RELRO full, canary not found
  path              0x1c8       ascii   /lib64/ld-linux-x86-64.so.2
  false_sections    the sections show other libraries or functions than the ones that Linux uses (T1027)
```

Such a file has two lists of its parts. Linux starts a program with the list of **segments**. The list of
**sections** is for compilers and debuggers, and Linux never looks at it. But many tools do. In this file, the
sections show a harmless function: `nm -D demo/backup` and `readelf --dyn-syms demo/backup` print only `puts`.
Linux uses `socket`, `connect` and `execve`. It is a real program, so you can check this:
`chmod +x demo/backup` and then `LD_DEBUG=bindings ./demo/backup`. peek reads what Linux reads, and says that the two lists do not fit.

**`hardening`** says how hard it is to use a bug in this program for an attack:

| | Meaning |
|---|---|
| PIE | Linux puts the program at another random address each time |
| NX | Nobody can run code on the stack. Here it is `no` |
| RELRO | The addresses of the functions of other libraries become read-only. `partial` protects only some of them |
| canary | A function notices that somebody wrote too much on the stack. `not found` is normal for many programs |

The next name is a trick. On the screen, it is `photo_rcs.png`:

```console
$ peek demo/photo_*
demo/photo_\u202egnp.scr
  type              Windows program or library (pe)
  size              1,024 bytes
  md5               70d98a444ac9f1da426ad5ad6babeadc
  sha1              b0d54eec6cc226756284246618ed6aaf66e82fcb
  sha256            cb28f625d44100a23ec176a413a9ae419fcf2d8bb303ee73bc51d14a13f6ff2b
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           0.45 of 8
  parts             0
  program           program for the terminal, 64-bit x86
  compiled          2023-11-14 22:13:20 UTC, but the author can write any time here
  starts at         0x1000, section .text
  section           .text     r-x  entropy 0.02          512 bytes, 1 in the memory
  imphash           none, because there are no imports
  signature         none
  reversed_name     hidden characters change the order of the letters. Without them: photo_gnp.scr (T1036.002)
```

There is an invisible character in it that turns the text around, made for Arabic and Hebrew. The real
ending is `.scr`, a Windows program. peek always prints such characters as a code.

## Install and run

Needs Python 3.11 or newer. I tested it on Linux. It should run on macOS too, but not on Windows.
The only dependency is [pefile](https://github.com/erocarrera/pefile), which reads the headers of Windows programs.
For Linux programs there is none, see [below](#why-no-module-for-linux-programs).

```bash
cd projects/08-peek
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

python tests/samples.py demo
peek demo/*
unzip -p mail.zip invoice.exe | peek -                  # the file never touches the disk
peek --format json demo/* | jq -ac '[.sha256, .file]'   # -a, or a name could control the terminal
peek --format json demo/*.exe | jq -a '.pe.imports'     # all functions, and not only the first four
peek /usr/bin/* 2>/dev/null | grep 'NX no'              # programs with a dangerous stack
peek --strings 6 demo/service.exe                       # also every text with 6 letters or more
peek --format json demo/* | jq -a '.indicators[] | select(.kind == "ip") | .value'    # a list to block
```

| Option | Default | Meaning |
|---|---|---|
| `--format text\|json` | text | `json` is one line for each file |
| `--max-size MB` | 100 | A larger file is an error, and nothing is said about it |
| `--strings N` | off | Also show every text with N letters or more, in ASCII and UTF-16. N is 4 or more |

| Exit code | Meaning |
|---|---|
| 0 | Every file was read. **This does not mean that they are harmless** |
| 2 | Usage error |
| 3 | A file or a part of it could not be read, or the result could not be written |

1 is not used, because Python says 1 when a program crashes. In JSON, a file that could not be read has
an `error` and nothing else, so a script sees that it is missing. If only a part is missing, for example the
end of a program, there is a report with `problems`.

If you look at real malware, do it in a virtual machine without a network. peek never runs a file, but a
double click on it does.

## What it finds

| Finding | ATT&CK | Meaning |
|---|---|---|
| `hidden_extension` | T1036.007 | `invoice.pdf.exe`. Windows normally hides the last one, so people see `invoice.pdf` |
| `reversed_name` | T1036.002 | The name has a character that turns the text around |
| `wrong_extension` | T1036.008 | The name promises a format, and the content is another one |
| `two_formats` | T1036.008 | One file is two things at once |

And in Windows programs:

| Finding | ATT&CK | Meaning |
|---|---|---|
| `writable_code` | T1027.002 | A section can be written and run, so the program can make new code |
| `packed` | T1027.002 | A section for code is empty, or it has compressed or encrypted parts |
| `strange_start` | T1027 | The first instruction is not in a section for code |
| `bad_signature` | T1036.001 | The signature is damaged, or it does not fit this file |
| `hidden_in_signature` | T1027.009 | There are bytes behind the signature, and Windows still accepts it |

For a Windows program, it also shows the sections, the imports, the compile time, the overlay (bytes behind the program) and the
**imphash**. This is one hash for all imported functions in their order. Two programs from the same source code
often have the same one, also if every other byte is different. So it helps to find relatives.

And in Linux programs:

| Finding | ATT&CK | Meaning |
|---|---|---|
| `writable_code` | T1027.002 | A segment can be written and run, so the program can make new code |
| `packed` | T1027.002 | A segment for code is empty, or 25% of it or more is compressed or encrypted |
| `strange_start` | T1027 | The first instruction is not in a segment for code |
| `false_sections` | T1027 | The list for debuggers does not fit what Linux really uses |
| `no_sections` | T1027.008 | This list is missing or damaged. The program runs, and many debuggers cannot open it |
| `false_header` | T1027 | The header says 32 instead of 64 bits, or the wrong order of the bytes. Linux ignores this too |

It also shows the segments, the libraries, the imported and exported functions, and the hardening. Weak
hardening is not a finding: it makes a program easier to attack, but it is no sign that the program is evil.

And in every file, it looks for these. They are no findings, because honest programs have them too:

| Row | Examples |
|---|---|
| `url` | 16 kinds, such as `http`, `ftp`, `ldap` and `ws`. Also `http://%s/gate.php`, where the program adds the address later |
| `ip` | `192.0.2.7`, `192.0.2.7:4444`, `2001:db8::1` |
| `registry` | `HKCU\Software\...`, and also `Software\...`, because a program names the first part with a number |
| `path` | `C:\...`, `\\server\share`, `\\.\PhysicalDrive0` (a whole disk), `%TEMP%\...`, `/etc/...`, `~/.ssh/...` |
| `certificate url` | An address inside a certificate. Signed programs normally have about 11 of them, so they come last |

The text shows the first 10 of each kind, and only 3 from certificates. The JSON has all of them.

A finding is a fact with its evidence, and not a verdict. Honest files do this too, for example an
installer that is a program with a ZIP archive behind it.

It knows 37 kinds of files. The list is in [`kinds.py`](src/peek/kinds.py): programs, scripts, documents,
archives and pictures, and also what attackers like to send now: shortcuts (`.lnk`), OneNote and CD
images (`.iso`). Everything else is `unknown data`, and this is a correct answer.

## How it works

1. **Read** (`sample.py`). The whole file goes into memory, or nothing. Half a file has another hash.
2. **Identify** (`identify.py`, `kinds.py`). Most formats have fixed first bytes, for example `%PDF-`. Some
   need a second look. Both a DOS and a Windows program begin with `MZ`, and byte 60 says where to look
   for `PE`. A Word document is a ZIP archive with a certain name in it. For a ZIP, peek starts at the end,
   finds the list of files and reads only the names. It unpacks nothing.
3. **Measure** (`entropy.py`). Count how often each of the 256 bytes comes, for each part and for the whole.
4. **Compare** (`disguise.py`). Only here, the name of the file matters.
5. **Read a Windows program** (`pe.py`, `imports.py`, `signature.py`). pefile finds the headers, the sections and
   the imports. peek checks that no import is missing, finds the overlay, measures each section, and
   calculates the hash for the signature. This hash leaves out three places that change when somebody signs a file.
6. **Read a Linux program** (`elf.py`, `elffile.py`, `symbols.py`). `elffile.py` reads the raw tables, and
   answers one question: which bytes will be at this address in the memory? `symbols.py` does what the loader of
   Linux does, and finds the libraries and functions. `elf.py` puts it together, and compares it with the sections.
7. **Find tricks** (`tricks.py`, `elftricks.py`). Simple rules about what the other files have read.
8. **Find texts and addresses** (`strings.py`, `indicators.py`). Four patterns, one for each kind, go over the whole file, and
   then over every UTF-16 text without its zeros. Each kind has its own search. If there was only one, the path
   `C:\a http` would take the beginning of the URL behind it, and the URL would be lost.
9. **Report** (`report.py`). SHA-256 is the name of a file for everybody. MD5 and SHA-1 are broken, because
   two different files can have the same one. But old lists of malware still use them.

## Measured on real files

I compared it with `file`, which knows many more formats, on all 269,254 files in `/usr`, `/opt`, `/etc`
and `/home` of one Linux computer. Without the different kinds of text, they disagree on 6 files about
a format that both know. Three times `file` is wrong: two JavaScript files that write PDFs are not PDFs,
and a Greek text is not a DOS program. Three times peek knows too little: it says `unknown data` for a tar
archive in the format of 1979 and for two very unusual sound files.

All these files are honest. My first version had 1,867 findings on them. Now there are 48, and there
the name really does not fit, such as a text file with the name `libc.so`. What I had to learn:

| False alarm | Files | Now |
|---|---|---|
| Empty files, such as `__init__.py` | 1,535 | An empty file is not a disguise |
| HTML in `.md`, XML in `.conf`, a `#!` line in `.ps1` | 170 | All of this is text, and only the name says which one |
| JavaScript for browsers has a few control characters | 49 | Up to 1% of them is still text. Random data has 10% |
| `zip.js` and `/usr/bin/tar`: the `zip` and `tar` are not an ending | 53 | There must be a dot in front of it |
| Old `.xls` files with a small Office package inside | 2 | Normal for these files |
| Three other rare cases | 9 | For example a `.jar` without a manifest |

And the entropy, for up to 400 random files of each kind, from 4 KB to 20 MB. "High" is 7.5 or more:

| Kind | Files | Median of the whole file | At least one high part |
|---|---|---|---|
| Text | 400 | 4.8 | 0% |
| Linux program or library | 400 | 5.1 | **19%** |
| Windows program or library | 56 | 6.1 | 5% |
| PNG picture | 207 | 7.9 | 94% |
| gzip archive | 400 | 8.0 | 96% |

So a high part in a program is a reason to look, and not a proof. In a second sample, 84 of 400 Linux
files had one, and 67 of these have compressed debug information. This is why peek only says `normal for
this type` for archives and pictures, and nothing for programs.

### Windows programs

I took 1,867 different Windows programs up to 200 MB, most of them from packages on PyPI and npm: 517 with .NET,
1,048 with a signature.
YARA reads Windows programs with its own code. So I compared seven answers for every file: the imphash, the start,
the time, the number of sections, imports and delayed imports, and the size of everything behind the last section.
**All of them are the same.**

One honest file has a false alarm: a library of OpenCV has a table of numbers for its mathematics between the code. The rules
also found `upx.exe`, which really is packed, and a file from the tests of Go, which really has no end. Three things
that I had to learn from the honest files:

| What I thought | What the files say | Now |
|---|---|---|
| pefile reads all imports | It stops at 8,192 entries with only a warning. Five imphashes were wrong | The limit is 100,000, and more is a problem with exit code 3 |
| High entropy in the code means packed | 43 of 517 .NET programs have it, because pictures and data are in the same section | This rule is not for .NET. Without .NET, it is 1 honest program of 1,349 |
| A compile time in the future is a lie | 479 programs have one. All of them have a checksum in this place, so that every build gives the same file | peek sees the mark for this, and says `unknown` |

All 1,047 signatures that can be read fit their files, and none has hidden bytes.

### Why no module for Linux programs?

The plan was to use `pyelftools`. Then I made copies of a small program of mine, and changed one thing in each.
Linux starts all of them:

| What I changed | Linux | `readelf` 2.42 | `pyelftools` 0.33 |
|---|---|---|---|
| The header says 32 bits | Runs | No libraries | No libraries |
| The header says another order of the bytes | Runs | Error | Error |
| The list of sections is damaged | Runs | An error, but still shows the libraries | Error |
| The table for the loader has a false place in the file. Linux uses only its address | Runs | **No libraries, and no warning** | **No libraries, and no warning** |

These tools read what the file says about itself. For triage, only what Linux does is important. An ELF file has
simple tables, so peek reads them itself, in the same way as Linux. The other tools were good for something else:
they are independent, so I could compare my results with theirs.

### Linux programs

I took all 5,297 ELF files of one Linux computer, and 417 more for other processors: from packages on PyPI, and
some that I compiled myself. Together these are 15 kinds of machines, such as ARM, MIPS and IBM Z. For all 5,714
files, peek and `readelf` have the same segments, start, loader, libraries, folders, imported and exported
functions, and hardening.

There are 6 findings in all of them. Four are test files of Go: programs without any code, so their start really
is nowhere. And two are files for SPARC, where the loader writes code into the program. What I had to learn from the honest files:

| What I thought | What the files say | Now |
|---|---|---|
| A table is in one segment | In the Python of the Google Cloud SDK, the names begin in one segment and go on in the next one. My version found no libraries | peek follows the memory, and not the file |
| The table of hashes looks the same everywhere | On IBM Z, its numbers can have 8 bytes instead of 4. I had names that do not exist. [LIEF](https://lief.re), another module, still has them | Fixed |
| Compressed parts in the code mean packed | 53 files have some, up to 16%. In 51 of them, the compiler put other data into the same segment as the code | It is a finding from 25% on. A smaller part is only in the line of the segment |
| An empty segment for code means packed | 275 files have only names for debuggers, and all their code is empty | peek knows these files |
| A program without a canary is badly made | 36% have none, for example most files in Rust, and small libraries that do not need one | `not found`, and not `no` |

A program that has all its libraries inside always has a canary, because the libraries have one. So there, peek
says `unknown`.

### Texts and addresses

First the texts. For 924 programs, I compared `--strings 4` with the program `strings` of GNU: 13,483,102 texts in ASCII and
940,676 in UTF-16. **All of them are the same**, also their places.

Then the addresses, in 45,798 honest files: 578 Windows programs from PyPI and npm, 5,220 Linux programs, and 40,000 other
files. For 837 of the programs, I also searched with `strings` and `grep` for the names of servers and the beginnings of paths and keys.
Of these 3,214 values, 6 are different: 5 have a dot at the end, and `http://https://` is two URLs for peek. What I had to learn:

| What I thought | What the files say | Now |
|---|---|---|
| A URL ends at a letter that is not allowed | In a certificate, the next part begins at once, and often with the letter `0`. So `strings` shows `http://ocsp.digicert.com0C`, and this server does not exist. It is the same for all 2,969 of these URLs in 263 programs | The certificate also has the length of the URL in front of it. peek uses it |
| Four numbers with dots are an IP address | 369 of the 578 Windows programs have such numbers. Nearly all are versions (`6.12.1.0`) or names for the parts of a certificate (`2.5.4.3`) | Without a port, these two and `127.0.0.1` are left out. 24 programs still have one |
| ASCII is enough | In Windows programs, 27% of the registry keys and 10% of the URLs are only there in UTF-16 | It always looks for both |
| UTF-16 texts are separate from the others | An ASCII text ends with its last letter and a zero, and this looks like a UTF-16 letter too. So the next text begins one letter too early, and `eC:\a.exe` was no path | It also tries without this letter |
| With the other order of the bytes (big-endian), I can save the last letter | This rule added a false letter to many normal texts, because the first byte of `ı` (a Turkish letter) is a `1` | I removed the rule, see [Limits](#limits) |

Nearly all addresses in honest files are harmless: licences, manuals and names of formats. One of them is interesting: `dirmngr`
of GnuPG has the IPv4 addresses of all 13 root servers of the DNS in it, and peek shows them.

## An attacker against peek

| Attack | Result |
|---|---|
| 5 TB of zeros behind the malware, so that a scanner skips it ([T1027.001](https://attack.mitre.org/techniques/T1027/001/)) | An error and exit code 3 after 0.1 seconds. Never silence |
| A ZIP with 2,173,912 entries in 100 MB | 3.7 seconds, 116 MB of memory. The module `zipfile` needs 882 MB for this |
| 100 MB with 16,000 false ZIP ends, or with sizes such as 2<sup>64</sup> - 1 | 3 seconds |
| A program behind a picture, and then a false empty ZIP end | Still found |
| A Word document without its end, which Word can repair | Still a ZIP archive, and the name `.docx` does not fit |
| A named pipe with the name `invoice.pdf` | Refused. It would wait for ever |
| A link `invoice.pdf` to `~/.ssh/id_rsa` in an archive | Refused. The report would be about another file |
| The file changes while it is read | An error, also if the attacker sets the time back |
| A line break or codes for the terminal in the name | Printed as `\n` and `\x1b`, still one line |
| 3,000 files with random damage | No crash |
| A program with 2,000,000 imports, or 500,000 libraries | 4 seconds, 230 MB, and exit code 3 because the list is not complete |
| Two lists of imports: Windows uses the first one. It has `VirtualAlloc` 17 times, and this looks so strange to pefile that it shows the second one, `harmless`, without a warning | peek sees that the list is not the one of Windows, and says so with exit code 3 |
| 2,000 sections that are all the same part of the file | It stops when it has read as many bytes as the file has, and says so |
| A false size in a table that Windows ignores, to hide the overlay. pefile believes it | Still found |
| Zeros in the section with the encrypted code | Still found, because each section is also measured in 64 parts |
| A function that Windows loads later (`delayed import`), so that it is not in the normal list | It is in the report |
| 326,000 Windows programs with random damage | No crash |
| A Linux program with false sections, a false header, or none of the two | The report shows what Linux uses, and the lie is a finding |
| A table of hashes that is too short, so that the program seems to need no functions | Still found. The loader must also have a list of the places where it writes the addresses, and peek reads this too |
| A library that is not in the normal list, but in one of four other entries (`AUDIT`, `FILTER` and two more) | It is in the report. Linux loads it too |
| Two segments at the same address. Linux takes the later one, and other tools perhaps show the other one | A `problem` and exit code 3. No compiler does this |
| 4,000,000 imported functions in 100 MB | 9 seconds, 474 MB |
| 2,000,000 functions that all have the same name of 40 MB | 5 seconds, and exit code 3. The text report cuts such a name |
| 1,000 segments that are all the same 99 MB. My first version copied them only to count them, and needed 38 seconds | 6 seconds, and exit code 3 |
| 300,000 Linux programs with random damage | No crash |
| `http://www.google.com@192.0.2.7/`. The real server is behind the `@` | The report has all of it, and the address again as `ip` |
| `http://3221225991/`. This is `192.0.2.7` as one number, and browsers accept it | It is in the report as a URL |
| Almost 6,000,000 harmless URLs to hide the real one | The first 20,000 are in the report, and then there is a `problem` and exit code 3. Every kind has its own limit, so the other kinds are complete. The most in an honest file were 5,280 |
| A path in front of a URL, so that the path takes a part of it | Both are found |
| Bytes in front of a URL that look like a certificate with a wrong length, so that the report shows only the beginning | The length can take away only a `0` and one more letter, and nothing if a zero follows, as in a normal program |
| An address as the name of a library or a function | Defanged too. This is for all rows, and not only for the ones with addresses |
| 100 MB of `hkey_hkey_hkey_`. My first pattern needed 11 seconds for 0.2 MB, and 44 seconds for 0.4 MB | 19 seconds for 100 MB. The time now grows only with the size |
| 100 MB of UTF-16 texts with four letters | 26 seconds. This is the slowest file that I found |

The times for the other files in this table are older than the search for addresses. It needs 2 to 9 seconds more for normal files with
100 MB, and up to 23 for hostile ones.

## Security decisions

| Decision | Reason |
|---|---|
| It never runs, unpacks or changes a file | The file is an enemy |
| The type comes only from the content | The sender chose the name |
| A file that is too large is an error, and not a shorter file | Attackers know the limits of scanners |
| It lists *all* formats of a file | Each program looks at another place. The mail filter and Java see two different files |
| `{\rt` is enough for RTF, and not `{\rtf1` | Word opens `{\rtxyz` too, and malware uses this |
| A damaged Windows program is `DOS program, or a damaged Windows program` | "Unknown" would hide that somebody tried |
| If the list of imports is not complete, this is a `problem` with exit code 3 | A list that stops too early looks like a harmless program |
| For Linux programs, it reads what Linux reads. The sections are only there to compare | An attacker can write there what he wants, and the program still runs |
| `fits this file`, and never `valid` | peek does not check who signed it. A thief can have a real certificate too |
| In the text, no address can be opened with a click. In the JSON, they are real | People copy the text into chats and mails. A program needs the real address |
| `\\server\share` is defanged too | Windows opens it like a link and tries to log in there. The attacker can use this login to find the password |
| What is left out has a simple rule: versions, `127.0.0.1` and parts of certificates. There is no list of harmless servers | An attacker can also put his files on a server that everybody trusts |
| No part is smaller than 1,024 bytes | 256 random bytes have only 7.2, because there are not enough of them |

## Limits

- **It cannot say that a file is harmless.** A Word document with an evil macro is only `Office document`,
  and malware that is not packed has no finding.
- `signature: none` is normal for many files of Windows itself. Their signatures are in a separate catalog.
- An attacker can change the compile time, the names of the sections and the order of the imports. Another
  imphash proves nothing. And packed programs often have the imphash of the packer.
- For .NET programs, the imports and the imphash say nearly nothing. The real code is in another format, and
  peek does not read it.
- The list of imports is only what Windows loads at the start. A program can ask for more functions later with
  `GetProcAddress`, and then only their names are somewhere in the file, or not even that.
- I could not try anything on Windows itself. So what I say about Windows comes from documentation, and not from a test.
- I tested the tricks with harmless files that I built, and with one real packed program, `upx.exe`. Not with
  real malware.
- For Linux, I could test the lies on a real system: Linux 6.18 with glibc on 64-bit x86. For other machines, I only
  compared the results with `readelf`. If a file for another machine says nothing about the stack, NX is `unknown`.
- I did not test with a Linux program that is really packed. A program with a lot of normal data between the
  encrypted parts stays under the 25%. The line of the segment still shows the smaller number.
- peek does not look for bytes behind the end of a Linux program. Only the line `parts` can show them.
- Programs for SPARC can have `writable_code`, because the loader writes code there.
- A canary that is there says only that *one* function uses it.
- If a program loads a library later with `dlopen`, it is not in the list.
- **Malware that hides its texts has no addresses here.** Most real malware does this: the texts are encrypted, or the program makes them letter
  by letter. For peek, also Base64 is only a text. No row does not mean that there is no address.
- The same for everything that is compressed: a `.docx`, a `.jar`, most PDFs and packed programs. peek does not unpack them.
- It finds only ASCII letters. A URL or a path ends at the first `é` or at an Arabic letter.
- In big-endian UTF-16, the last letter can be missing if no zero follows. Windows does not use this order, but certificates do.
- Go keeps its texts without an end between them. So behind a URL, there can be the beginning of the next text. And a path or an IP
  address directly behind another word is not found.
- A server without `http://`, such as `evil.example`, is not in the report, and `--strings` does not defang it. Too many normal names look like this,
  for example `libc.so`.
- An IP address that ends in `.0`, or that looks like a part of a certificate, is only shown with a port or in a URL.
- Nobody knows where a Windows path with spaces ends. So `C:\a.exe was not found` is shown as one path.
- 100 MB of random bytes have 1 to 8 false paths, such as `A:\#p)Fu`.
- Base64 hides from the entropy. It never has more than 6, like machine code. So does encrypted data with
  many normal bytes mixed in.
- It knows few formats. For a name such as `song.mp3`, it cannot say if the content fits.
- UTF-16 text without a mark at the beginning is `unknown data`.
- A tar archive from before 1988 is `unknown data`.
- Programs do not agree on damaged ZIP archives. Java refuses `cat.gif` if there is other text behind it,
  and peek still calls it a Java program.
- The whole file is in memory. A Windows program with 100 MB needs 307 MB, and a hostile Linux program 577 MB. Normal files with 100 MB need
  5 to 13 seconds, and hostile ones up to half a minute.
- Reading changes the access time of a file on some systems. For evidence, work on a copy.

## Tests

```bash
pytest
```

The tests build every file in code, and no real malware is in this repository. One test compares the texts with the program
`strings`, if it is installed. On 64-bit x86, they also start
some of the Linux programs, to see that Linux really accepts the lies. These programs only end with 0.
I also broke the code in 837 small ways, to see if a test notices. 761 are noticed. The other 76 are
mostly the texts of descriptions and help, and changes that make no difference. And 463,728 files with
random damage did not crash it. For the part about Windows programs, there were 367 changes, and the tests noticed
315. After that, I added tests for the real gaps. For Linux programs, it was 611 of 663. Most of the others are
the numbers of rare machines, and changes that make no difference. For the texts and addresses, it was 888 of 956. Four of the others
were real gaps, and now there are tests for them. And in 419,335 more files with random damage, every address was at the place
in the report, and none could be opened with a click.
