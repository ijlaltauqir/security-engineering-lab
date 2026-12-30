# peek

Looks at a suspicious file without running it: what it is, its hashes, how random it is, what a Windows
or Linux program is made of and what it can do, the addresses and paths in it, and signs that it is dangerous or
hides something. Then it adds up a score, and shows where each point comes from. The first ten minutes of malware
analysis, in one command.

The parsers run in a second process with limits, because the file is an enemy. The report is text, JSON or one HTML page:

![The HTML report about the demo files](docs/report.png)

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
  few_imports       it imports only 3 functions, but GetProcAddress can find all others when it runs (T1027.007)
  score             75 of 100, high: 40 hidden_extension, 15 packed, 10 writable_code, 10 few_imports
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
  score             15 of 100, low: 15 two_formats
```

**`score`** is the last line. It is only a sum, so everybody can check it: 40 + 15 + 10 + 10 = 75. It says which file to look at
first, and it can never say that a file is harmless. All points are [below](#the-score).

**`parts`** is the most useful line for any file. The file is cut into up to 64 equal parts, and each digit is the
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
  can               connect to another computer: connect (T1095)
  bad_signature     the signature is from another file, or somebody changed this file later (T1036.001)
  score             40 of 100, medium: 40 bad_signature
```

In a signature, there is a hash of the program. Anybody can copy the signature of a known company to another
file. A tool that only looks if there is one says "signed". peek calculates the hash and looks if it is in the
signature.

The next one has the functions and texts that a program for a remote attacker often has. It uses none of them:

```console
$ peek demo/service.exe
demo/service.exe
  type              Windows program or library (pe)
  size              2,048 bytes
  md5               385febdbb4bfc068f9af58bbc257d70f
  sha1              57525617edbe8839db765d17a714af3f0b2cde4d
  sha256            e857ee15ae2fb9316709f9d24f8e3c4a2dd59d886b2e29cbe2e77c3d13ac84d6
  begins            4d 5a 00 00 00 00 00 00 00 00 00 00 00 00 00 00  MZ..............
  entropy           2.01 of 8
  parts             13
  program           program for the terminal, 64-bit x86
  compiled          2023-11-14 22:13:20 UTC, but the author can write any time here
  starts at         0x1000, section .text
  section           .text     r-x  entropy 0.02          512 bytes, 1 in the memory
  section           .rdata    r--  entropy 2.98          512 bytes, 384 in the memory
  section           .idata    rw-  entropy 2.72          512 bytes, 352 in the memory
  import            KERNEL32.dll: OpenProcess, WriteProcessMemory, CreateRemoteThread
  import            USER32.dll: OpenClipboard, GetClipboardData
  import            ADVAPI32.dll: RegSetValueExW
  import            WS2_32.dll: connect, WSAStartup
  imphash           220b1708e6b8f33700d3bacc95f3c0ae
  signature         none
  can               write code into another process and start it: WriteProcessMemory, CreateRemoteThread (T1055)
  can               change the registry: RegSetValueExW (T1112)
  can               read the clipboard: GetClipboardData (T1115)
  can               connect to another computer: connect (T1095)
  url               0x428       utf-16  hxxp[://]updates[.]example[.]com/gate[.]php?id=%s
  ip                0x47c       utf-16  192[.]0[.]2[.]7:4444
  registry          0x49a       utf-16  Software\Microsoft\Windows\CurrentVersion\Run
  path              0x400       ascii   C:\Users\dev\loader\Release\loader.pdb
  path              0x4f6       utf-16  %APPDATA%\service.exe
  delete_backups    commands that delete the backups of Windows: "Delete Shadows /" at 0x54c (T1490)
  score             70 of 100, high: 50 delete_backups, 15 write code into another process and start it, 5 read the clipboard
```

**`can`** says what the program can do, and the functions after it are the evidence. A program cannot write into another
program by itself. It must ask Windows, and for this it needs `WriteProcessMemory`. So the list of imports is like a list of
tools: a man with a ladder and a crowbar is perhaps no thief, but now you know what to ask him. `T1055` is the number of this trick
in [MITRE ATT&CK](https://attack.mitre.org), a public list of what attackers do. This is a hint, and no finding: honest programs can do these things too.

**`delete_backups`** is a finding from a **YARA rule**. YARA is a language for texts and bytes that are typical for malware. Ransomware
deletes the backups of Windows first, so that nobody can bring the files back. Of 284,026 honest files, not one has this command.

The five rows between them show where to look next: two addresses, the key `Run` (what is there starts after every login), a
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
  can               start other programs: execve (T1106)
  can               connect to another computer or program: connect (T1095)
  path              0x1c8       ascii   /lib64/ld-linux-x86-64.so.2
  false_sections    the sections show other libraries or functions than the ones that Linux uses (T1027)
  score             40 of 100, medium: 40 false_sections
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
  score             50 of 100, medium: 50 reversed_name
```

There is an invisible character in it that turns the text around, made for Arabic and Hebrew. The real
ending is `.scr`, a Windows program. peek always prints such characters as a code.

## Install and run

Needs Python 3.11 or newer, and Linux. On macOS, the limits for the second process work in another way, and I could not try them.
If one cannot be set, there is an error and no report. Do not run it as root, because root can take every limit back.
It needs two modules: [pefile](https://github.com/erocarrera/pefile) reads the headers of Windows programs, and
[YARA-X](https://github.com/VirusTotal/yara-x) searches with the rules. For Linux programs there is none, see
[below](#why-no-module-for-linux-programs).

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
peek --format json demo/*.exe | jq -a '.capabilities[] | [.technique, .action]'          # what they can do
peek --format json demo/* | jq -a '.indicators[] | select(.kind == "ip") | .value'    # a list to block
peek --format html demo/* > report.html                 # one page, the highest score first
# What a person should look at. A file without a score was not read, and this is a reason too.
peek --format json demo/* | jq -ac 'select(.error or .score.points >= 30 or .score.complete == false) | [.file, .score.points]'
```

| Option | Default | Meaning |
|---|---|---|
| `--format text\|json\|html` | text | `json` is one line for each file. `html` is one page for all files, without scripts, and it works offline |
| `--max-size MB` | 100 | A larger file is an error, and nothing is said about it |
| `--strings N` | off | Also show every text with N letters or more, in ASCII and UTF-16. N is 4 or more |

| Exit code | Meaning |
|---|---|
| 0 | Every file was read. **This does not mean that they are harmless** |
| 2 | Usage error |
| 3 | A file or a part of it could not be read, for example because it broke the parser, or the result could not be written |

The score does not change the exit code. 1 is not used, because Python says 1 when a program crashes. In JSON, a file that could not be read has
an `error` and nothing else, so a script sees that it is missing. If only a part is missing, for example the
end of a program, there is a report with `problems`.

If you look at real malware, do it in a virtual machine without a network. peek never runs a file, but a
double click on it does.

The HTML page has only links to MITRE ATT&CK. All addresses from the file are defanged.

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
| `few_imports` | T1027.007 | It has less than 20 functions in its list, but also `GetProcAddress`, which can find every other one later |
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

The next ones are YARA rules. They are in [`rules.yar`](src/peek/rules.yar), and peek uses them for every file, also for scripts and
documents:

| Finding | ATT&CK | Meaning |
|---|---|---|
| `delete_backups` | T1490 | Commands that delete the backups of Windows |
| `disable_defender` | T1685 | Commands that switch off Microsoft Defender |
| `clear_logs` | T1685.005 | Commands that delete the event logs of Windows |
| `hidden_powershell` | T1059.001 | PowerShell that hides its window or its commands |
| `skip_question` | T1548.002 | Registry keys that start a program as administrator without a question |
| `sandbox_check` | T1497.001 | Names of virtual machines, sandboxes or tools of an analyst |
| `saved_passwords` | T1555.003 | The places where browsers keep passwords |
| `dump_passwords` | T1003.001 | Commands that read the passwords of Windows from the memory |
| `memory_loader` | T1620 | A reflective loader, which starts a library in the memory without a file |
| `ransom_note` | T1486 | A letter that wants money for encrypted files |
| `crypto_miner` | T1496.001 | The address of a pool for mining cryptocurrency |
| `chat_key` | T1567 | An address with a key, to send data into a chat |
| `network_shell` | T1059.004 | A command that gives a shell to another computer |
| `web_shell` | T1505.003 | A web page that runs what a visitor sends |
| `encoded_program` | T1027.013 | Another Windows program that is hidden with XOR or Base64 |
| `upx` | T1027.002 | The marks of UPX, a program that packs other programs |

For a program, it also says what the program **can** do. The table is in [`capabilities.py`](src/peek/capabilities.py). The last column says how many
honest files can do the same, see [below](#rules-and-capabilities). Most of these are libraries, so the numbers are small:

| System | It can | ATT&CK | Honest files |
|---|---|---|---|
| Windows | Write code into another process and start it | T1055 | 0.2% |
| Windows | Write the memory of a process into a file | T1003.001 | 0.1% |
| Windows | Change its own rights | T1134 | 0.9% |
| Windows | Act as another user | T1134 | 0.3% |
| Windows | Notice a debugger | T1622 | 0.3% |
| Windows | List the programs that are running | T1057 | 0.9% |
| Windows | Start other programs | T1106 | 7.8% |
| Windows | Run commands of the command line | T1059.003 | 0.1% |
| Windows | Add or change a service | T1543.003 | 0.2% |
| Windows | Change the registry | T1112 | 1.3% |
| Windows | Change the time of a file | T1070.006 | 2.5% |
| Windows | Read the keyboard, also for other windows | T1056.001 | 1.2% |
| Windows | Read the clipboard | T1115 | 0.9% |
| Windows | Take a picture of the screen | T1113 | 1.4% |
| Windows | Record sound | T1123 | 0.6% |
| Windows | Read saved passwords | T1555 | 0.3% |
| Windows | Download a file | T1105 | 1 file |
| Windows | Talk to a web server | T1071.001 | 0.1% |
| Windows | Connect to another computer | T1095 | 2.3% |
| Windows | Wait for connections | T1095 | 1.5% |
| Windows | Go through folders and encrypt data | T1486 | 0.4% |
| Windows | Shut down the computer | T1529 | 0.2% |
| Linux | Connect another program to the network | T1059.004 | 1.6% |
| Linux | Start other programs | T1106 | 6.6% |
| Linux | Run commands of the shell | T1059.004 | 2.8% |
| Linux | Run a program that is only in the memory | T1620 | 0.2% |
| Linux | Read and change another process | T1055.008 | 0.3% |
| Linux | Write into the memory of another process | T1055 | 0.1% |
| Linux | Load a part of the kernel | T1547.006 | 1 file |
| Linux | Become another user | T1548.001 | 2.8% |
| Linux | Read the passwords of all users | T1003.008 | 0.4% |
| Linux | Change the time of a file | T1070.006 | 3.2% |
| Linux | Read the traffic of the network | T1040 | none |
| Linux | Read the keyboard, also for other windows | T1056.001 | 0.1% |
| Linux | Take a picture of the screen | T1113 | 0.3% |
| Linux | Connect to another computer or program | T1095 | 4.1% |
| Linux | Wait for connections | T1095 | 2.4% |
| Linux | Shut down the computer | T1529 | 0.1% |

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

## The score

| Level | Points | Meaning |
|---|---|---|
| `high` | 60 or more | Look at this first. There are always two reasons or more |
| `medium` | 30 to 59 | Look at this next |
| `low` | 1 to 29 | Many honest programs have this too |
| `nothing found` | none | **This does not mean that the file is harmless** |
| `unknown` | Less than 60, and a part of the file was not read | The real number can be higher, so nobody can say `low` |

| Points | Finding | The program can |
|---|---|---|
| 50 | `delete_backups`, `dump_passwords`, `ransom_note`, `reversed_name`, `web_shell` | |
| 40 | `bad_signature`, `clear_logs`, `crypto_miner`, `disable_defender`, `false_header`, `false_sections`, `hidden_extension`, `hidden_in_signature`, `hidden_powershell`, `memory_loader`, `network_shell`, `saved_passwords`, `skip_question` | |
| 30 | `chat_key`, `encoded_program` | |
| 20 | `sandbox_check` | |
| 15 | `no_sections`, `packed`, `strange_start`, `two_formats`, `wrong_extension` | write code into another process and start it |
| 10 | `few_imports`, `writable_code` | connect another program to the network; go through folders and encrypt data; load a part of the kernel; read saved passwords; read the passwords of all users; run a program that is only in the memory; write into the memory of another process; write the memory of a process into a file |
| 5 | `upx` | act as another user; download a file; notice a debugger; read and change another process; read the clipboard; read the keyboard, also for other windows; read the traffic of the network |

There are only four rules:

- **It is a sum.** The same finding counts once, also if it is there twice. More than 100 is shown as 100.
- **No finding alone is `high`.** Every rule can be wrong, so this needs a second reason.
- **From what a program can do, only the two heaviest count.** These are hints. A large honest program can do many things, and
  hints alone are never `medium`. An action that is not in the table has no points, because too many honest programs do it.
- **An incomplete report is never `low`.** What is missing could be the worst part.

`packed`, `writable_code`, `few_imports` and `upx` are often one trick that is seen four times. So they have few points, and together
they are `medium`. There are honest packed programs too.

In the JSON, `score` has the `points`, the `level`, `complete` (true or false) and all `reasons`.

I chose the points by hand, and then I [measured](#the-score-of-honest-files) honest files. 70 does not mean "70% malware".
To say something like this, somebody must count findings in thousands of malware files, and I have none.

## Two processes

Programs that read hostile files have bugs. In a parser, one bug can be enough for the attacker who made the file.
So peek has two processes for each file:

```text
first process                        second process, a copy of the first one
-------------                        ---------------------------------------
copies the file into the memory
starts the second process     ---->  closes everything except one pipe
                                     gives up its rights
                                     takes the file apart
checks every value            <----  sends the report as JSON
writes the text or the page          ends
```

| Limit for the second process | Value | Why |
|---|---|---|
| Memory (`RLIMIT_AS`) | 1 GB, and 10 times the size of the file | A small file can ask for all the memory of the computer |
| Time (`RLIMIT_CPU`, and a clock in the first process) | 120 seconds, and 1 more for each MB | The limit of Linux does not count while a process only waits. So there are two clocks |
| Open files (`RLIMIT_NOFILE`) | 0 | Every file and every connection needs a number, and there are none left. So it cannot read `~/.ssh/id_rsa`, or send something |
| New processes (`RLIMIT_NPROC`) | 0 | It cannot start another program |
| Copy of the memory after a crash (`RLIMIT_CORE`) | 0 | The file would be on the disk again |

If the file breaks the second process, there is an error for this file and exit code 3. The next file has a new process. This costs a few
milliseconds for each file, because Linux copies a process only when something changes.

**The answer is hostile too.** Perhaps the file has taken over the second process. So the answer is JSON, and never `pickle`: Python can run code
while it opens a pickle. [`message.py`](src/peek/message.py) checks the type of every value, and the first process writes the report and makes
all texts harmless. A hijacked process can lie about its own file. It cannot do more with the answer, not even name another file.

This is **not** a sandbox as in a browser. See [Limits](#limits).

## How it works

1. **Read** (`sample.py`). The whole file goes into memory, or nothing. Half a file has another hash. The next steps are in the
   [second process](#two-processes) (`worker.py`).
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
8. **Say what it can do** (`capabilities.py`). A table with the functions for each action. Some actions need a combination: many programs
   can read the names of files, and many can encrypt, but a program that does both can encrypt your files. Windows has two versions of most
   functions, `CreateProcessA` and `CreateProcessW`. The table has only `CreateProcess`, and the report shows the real name.
9. **Search with YARA** (`rules.py`, `rules.yar`). YARA-X looks for all texts of all rules at the same time, so 100 MB need less than a second.
   Then peek shows the first place of each text.
10. **Find texts and addresses** (`strings.py`, `indicators.py`). Four patterns, one for each kind, go over the whole file, and
    then over every UTF-16 text without its zeros. Each kind has its own search. If there was only one, the path
    `C:\a http` would take the beginning of the URL behind it, and the URL would be lost.
11. **Send** (`message.py`). The report goes to the first process as JSON.
12. **Rate** (`score.py`). Add up the points.
13. **Report** (`report.py`, `webpage.py`). SHA-256 is the name of a file for everybody. MD5 and SHA-1 are broken, because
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

Later I took a second sample for the YARA rules, 2,679 programs. There, the rule for packed code is wrong for 7 of the 2,532 without .NET. Most of
these are libraries for encryption, such as `libcrypto`, which have large tables of numbers between the code. So `packed` alone is no proof.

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

### Rules and capabilities

I searched with the YARA rules in 284,026 honest files: 2,679 Windows programs, 5,283 Linux programs, and nearly all other files of one
Linux computer. There are two findings, and both are right: `nircmd.exe` really is packed with UPX, and a test file of Go really is
a Windows program in Base64. This only says that there are few false alarms. **It does not say how much malware the rules find**, because I have no malware.

Then I put the texts of the tests at random places into 6,600 honest files. peek found all of them. The old YARA, which is another program with its own
code, found the same rules at the same places in all of these files, and also in the 284,026. In a first try, I put up to three texts into one file, and there the two were
different in 4 files. This was because of damaged Base64, but it showed me a real gap, the first one in this table:

| What I thought | What the files say | Now |
|---|---|---|
| I can find a program in Base64 by the text `This program cannot be run in DOS mode` | Base64 in mails and scripts has a line break after 64 or 76 letters, and this is in the middle of the text | The rule also knows the first bytes, `TVqQ...`. They are in the first line |
| `powershell` and ` -e ` with 20 letters behind it is a hidden command | `uv.exe` has the text ` -e _OLD_VIRTUAL_PYTHONHOME` | Base64 has no `_`, so the rule does not allow it |
| `IsDebuggerPresent` means that a program looks for a debugger | 1,618 of 2,679 honest programs have it. Microsoft's compiler puts it into nearly every program | It is not in the table. `CheckRemoteDebuggerPresent` is, and only 8 programs have this or a similar one |
| `GetProcAddress` means that a program hides its imports | One third of the honest programs have it. But they have 29 functions or more in their list. Only the packed `nircmd.exe` has 13 | `few_imports` is a finding below 20 |
| `ConnectEx` is a function that a program imports | No Windows library offers it. I compared all names with the lists of MinGW | Removed |

The capabilities are right for the programs that I know: only 6 of the 2,679 can `write code into another process and start it`. These are
four copies of `inject_dll.exe` from a debugger for Python, which does exactly this, and two modules that give Python these functions of Windows.
All 16 Linux files that can `read and change another process` are parts of debuggers, `strace`, `sudo` or similar tools.

### The score of honest files

I took a new sample: 3,203 different Windows programs from packages on PyPI and npm, all 5,221 ELF files of one Linux computer, and 30,000 random other
files of it. 27 of the programs are larger than 100 MB, so they needed `--max-size`.

| Honest files | Number | Nothing found | Low | Medium | High | Unknown |
|---|---|---|---|---|---|---|
| Windows programs | 3,203 | 3,126 | 73 | 4 | **0** | 0 |
| Linux programs | 5,221 | 5,092 | 125 | 2 | **0** | 2 |
| Other files | 30,000 | 29,995 | 5 | 0 | **0** | 0 |

The six with `medium` show what the score can do and what it cannot:

| File | Points | Why |
|---|---|---|
| `nircmd.exe`, and two versions of `upx.exe` | 40 | They really are packed with UPX |
| `pnpm.exe` | 50 | This is `node.exe` with other code in it. The signature is still the one for `node.exe`, so it does not fit. The finding is right, and the file is honest |
| `pandoc` | 50 | It can give source code its colors, so it has a list of all commands of PowerShell. `Clear-EventLog` is one of them |
| `chrome` | 55 | It has the names of the files where browsers keep passwords, because it is a browser |

The two with `unknown` are test files of Go, where two segments want the same place in the memory. The numbers for `high` say only that there are few false
alarms. They do not say how much malware gets `high`.

### Why not yara-python?

The plan was `yara-python`. It uses the old YARA, which is written in C. It had security bugs before, such as
[CVE-2021-3402](https://nvd.nist.gov/vuln/detail/CVE-2021-3402), and a program that reads malware is a good target for an attacker. The new version YARA-X is from the same people and is written in Rust, where this kind of bug is much harder to make. There is also a
practical reason: the last `yara-python` is from May 2025, and it has no ready package for Python 3.14.

But YARA-X has a trap too. If a file has a million places for one text, it needs hundreds of megabytes to remember them. So peek stops after
the first one. But then a rule such as `#a > 5` ("more than 5 times") is never true, and **there is no error**. No rule of peek counts, and a test looks for this.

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
| 100 MB of `shadowcopy delete recoveryenabled no ...`, so that the rules have millions of places | 10 seconds, 240 MB. Only the first place of each text is remembered |
| 100 MB of ` -e  -e  -e `, or other beginnings of a rule | Up to 3 seconds more for the rules. My first rule for `procdump` needed 10, so I made it simpler |
| A rule that does not come to an end | It stops after 60 seconds. This is a `problem` with exit code 3, and never "nothing found" |
| 45,000 times `CreateProcessA` and `CreateProcessW` in the imports | 1 second, and exit code 3 because the list is not complete. Each name is only once in the evidence |
| `nc`, then codes for the terminal and an address, and then `-e /bin/sh`. The rule shows this text | The codes are printed as `\x1b`, and the address is defanged |

| A file that crashes the parser, wants all the memory, or never comes to an end | An error for this file, exit code 3, and a report for all the others. The tests do all three |
| The file takes over the second process. Then it wants to read a file, open a connection, or start a shell | Linux refuses, because there is no number left for an open file. A new program starts, but it cannot open its own libraries |
| It sends a pickle with code, half of an answer and then nothing, an answer of 2 GB, or `NaN` | An error and exit code 3. And I changed one value in 4,000 real reports. Each one is refused, or it is only a wrong report |
| It sends a good report about `system32.dll` | The report has the name of the file that peek really read |
| It writes codes for the terminal | Its terminal is closed |
| It sends the first process a signal to end it. Then nobody looks at the time any more | The limit of Linux still stops it |
| `<script>` in the name of a file, a library, a function or a section | It is text on the page. In a second step, I put a script, a style and a picture into the page by hand. The policy of the page stopped all three in Chromium |
| 100,000 harmless files in one archive, to hide the bad one | The page shows the 500 with the highest score, and says how many are missing |
| Harmless texts and files behind the program, to make the score smaller | Nothing changes, because no part of the table takes points away. But he can avoid a finding, and then he also avoids its points |

The second process never came near its limits. For files with 100 MB, it could use 2,000 MB and 220 seconds. The worst ones needed 778 MB and 41 seconds.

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
| `can ...` is a hint and no finding | It says what a program is able to do, and not that it does it. Honest programs can do these things too |
| If the rules cannot be loaded, peek ends with an error | A report without the rules would look harmless |
| YARA-X instead of the old YARA | The file is an enemy, and C forgives no mistake |
| Each file has a new process | Otherwise, one file could falsify the reports about all files after it |
| The reports go from one process to the other as JSON, and never as a pickle | A pickle can run code in the first process, which has no limits |
| A finding without points in the table is an error, and not 0 points | With 0, nobody would notice that somebody forgot it |
| The score is a sum, and not a formula that a computer has learned | An analyst must be able to explain why a file is `high` |
| No part is smaller than 1,024 bytes | 256 random bytes have only 7.2, because there are not enough of them |

## Limits

- **It cannot say that a file is harmless.** A Word document with an evil macro is only `Office document`,
  and malware can be without any finding.
- **The score is no probability.** I chose the points by hand, and I could only measure honest files. How many malware files get `high`, I do not know.
- An attacker who knows the table can stay under 30. And many files that attackers send have no points at all, such as a shortcut (`.lnk`) or a
  document with a macro.
- A text about malware has a high score too. `rules.yar` itself has 100.
- **The second process is no sandbox as in a browser.** If a file takes it over, it still runs with your name. It can lie in its report, and it can
  end your other programs. It only cannot open anything. For more, Linux has `seccomp` and namespaces. So use a virtual machine for real malware.
- **The rules know only a few common tricks**, and I did not test them with real malware. An attacker who knows them can write `vssad^min`, or
  put the text together when the program runs. Then no rule finds it.
- The rules also find texts *about* malware: an article, the source code of an antivirus, or `rules.yar` itself. And an antivirus can
  complain about `rules.yar` and the demo files, because they have the same texts as malware.
- What a program can do comes only from the list of imports. So nothing is said about .NET, about Linux programs with all libraries inside, about
  most programs in Go, and about functions that a program asks for later.
- Some functions of Windows can be imported by a number without a name. pefile knows the names for the network and one more library. For
  others, such a function gives no `can`.
- `connect` in Linux is also for two programs on the same computer.
- The numbers of ATT&CK are from December 2026. Version 19 changed some of them: `T1685` was `T1562.001`, and `T1685.005` was `T1070.001`. Older lists still have these.
- You cannot add your own rule files yet. For this, use the program `yr` of YARA-X.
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
- The whole file is in memory, but both processes share it. A normal file with 100 MB needs about 230 MB, and a hostile Linux program 621 MB. With
  `--strings 4`, the first process also needs up to 740 MB. Files with 100 MB need 9 to 13 seconds, and hostile ones up to 31. With `--strings 4`, it is up to 41.
- The first process has no limit for its memory. It only refuses an answer that is larger than the limit of the second one.
- The HTML page shows 500 files, and 1,000 texts of each file. The JSON has all of them.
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

For the rules and the capabilities, the tests notice 479 of 492 changes. In the first run, a third of the changes in the table of
functions were not noticed. A name with a spelling mistake is never found, and there is no error. So now every name is in the tests for a
second time, and I compared them with the lists of MinGW, glibc and X11. And 226,463 more files with random damage did not crash it.

For the score, the page and the second process, the tests play the attacker: they crash the second process, let it wait for ever, and send false reports.
They notice 510 of 567 changes. In the first run, it was 438. For example, no test looked at the titles of the tables on the page. Most of the
others are texts of messages. One change is only noticed by a normal user, because Linux has no limit for the processes of root. So I ran all tests
in both ways, with Python 3.11, 3.12 and 3.13 as root, and with 3.13 as a normal user. And 104,311 files with random damage did not crash it. For all of them,
the score was the sum of its reasons, and no incomplete report was `low`, `medium` or `nothing found`.
