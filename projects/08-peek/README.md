# peek

Looks at a suspicious file without running it: what it is, its hashes, how random it is, and signs
that it pretends to be something else. The first ten minutes of malware analysis, in one command.

**In progress.** Today peek knows the format of a file, but not what is inside. Windows programs, Linux
programs, strings, YARA rules and a risk score are the next steps in the [roadmap](../../ROADMAP.md).

These files are harmless. `python tests/samples.py demo` writes them, and none of them can run.

```console
$ peek demo/invoice.pdf.exe
demo/invoice.pdf.exe
  type              Windows program or library (pe)
  size              160,088 bytes
  md5               e44ff59e12cfc53e59e03791e975fec6
  sha1              51d6fbdbebc88c3c823f46edeb55ab1946d08b9b
  sha256            1dc239741f53933994d7d10145b7dcbab705fef4e9c88d5f717d88cb3f86cd07
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           1.54 of 8. Compressed, encrypted or random parts: 8 of 64
  parts             8888888800000000000000000000000000000000000000000000000000000000
  hidden_extension  Windows hides .exe, so the name seems to end in .pdf (T1036.007)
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
whole file is only 1.54, which looks harmless. But the eight 8s at the beginning are still there.

**`cat.gif`** is a picture *and* a program. A picture is read from its beginning, and a ZIP archive from
its end. A Java program is a ZIP archive. I made a real one: Chromium shows a picture, `file`
says only `GIF image data`, and `java -jar cat.gif` starts the program.

The next name is a trick. On the screen, it is `photo_rcs.png`:

```console
$ peek demo/photo_*
demo/photo_\u202egnp.scr
  type              Windows program or library (pe)
  size              88 bytes
  md5               151a4e71aee883f96d9058a490c6e4b3
  sha1              293ab06513ef71a7072555afd250136d86f45fc6
  sha256            e682d1dd1efb4e28cc31ba2aabfb725e75c0658428aed4d1aeccdadc7c79fe08
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           0.71 of 8. Too small to say more
  parts             1
  reversed_name     hidden characters change the order of the letters. Without them: photo_gnp.scr (T1036.002)
```

There is an invisible character in it that turns the text around, made for Arabic and Hebrew. The real
ending is `.scr`, a Windows program. peek always prints such characters as a code.

## Install and run

Needs Python 3.11 or newer. I tested it on Linux. It should run on macOS too, but not on Windows.
There are no runtime dependencies.

```bash
cd projects/08-peek
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

python tests/samples.py demo
peek demo/*
unzip -p mail.zip invoice.exe | peek -                  # the file never touches the disk
peek --format json demo/* | jq -ac '[.sha256, .file]'   # -a, or a name could control the terminal
```

| Option | Default | Meaning |
|---|---|---|
| `--format text\|json` | text | `json` is one line for each file |
| `--max-size MB` | 100 | A larger file is an error, and nothing is said about it |

| Exit code | Meaning |
|---|---|
| 0 | Every file was read. **This does not mean that they are harmless** |
| 2 | Usage error |
| 3 | A file could not be read, or the result could not be written |

1 is not used, because Python says 1 when a program crashes. In JSON, a file that could not be read has
an `error` and nothing else, so a script sees that it is missing.

If you look at real malware, do it in a virtual machine without a network. peek never runs a file, but a
double click on it does.

## What it finds

| Finding | ATT&CK | Meaning |
|---|---|---|
| `hidden_extension` | T1036.007 | `invoice.pdf.exe`. Windows normally hides the last one, so people see `invoice.pdf` |
| `reversed_name` | T1036.002 | The name has a character that turns the text around |
| `wrong_extension` | T1036.008 | The name promises a format, and the content is another one |
| `two_formats` | T1036.008 | One file is two things at once |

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
5. **Report** (`report.py`). SHA-256 is the name of a file for everybody. MD5 and SHA-1 are broken, because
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

## Security decisions

| Decision | Reason |
|---|---|
| It never runs, unpacks or changes a file | The file is an enemy |
| The type comes only from the content | The sender chose the name |
| A file that is too large is an error, and not a shorter file | Attackers know the limits of scanners |
| It lists *all* formats of a file | Each program looks at another place. The mail filter and Java see two different files |
| `{\rt` is enough for RTF, and not `{\rtf1` | Word opens `{\rtxyz` too, and malware uses this |
| A damaged Windows program is `DOS program, or a damaged Windows program` | "Unknown" would hide that somebody tried |
| No part is smaller than 1,024 bytes | 256 random bytes have only 7.2, because there are not enough of them |

## Limits

- **It cannot say that a file is harmless.** It knows the outside. A Word document with an evil macro is
  only `Office document`, and a normal `.exe` with malware in it has no finding.
- Base64 hides from the entropy. It never has more than 6, like machine code. So does encrypted data with
  many normal bytes mixed in.
- It knows few formats. For a name such as `song.mp3`, it cannot say if the content fits.
- UTF-16 text without a mark at the beginning is `unknown data`.
- A tar archive from before 1988 is `unknown data`.
- Programs do not agree on damaged ZIP archives. Java refuses `cat.gif` if there is other text behind it,
  and peek still calls it a Java program.
- The whole file is in memory. 100 MB of UTF-16 text need 326 MB. Every 100 MB need 3 to 4 seconds.
- Reading changes the access time of a file on some systems. For evidence, work on a copy.

## Tests

```bash
pytest
```

The tests build every file in code, and no real malware is in this repository.
I also broke the code in 837 small ways, to see if a test notices. 761 are noticed. The other 76 are
mostly the texts of descriptions and help, and changes that make no difference. And 463,728 files with
random damage did not crash it.
