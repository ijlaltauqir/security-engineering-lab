# secretsniff

Finds leaked passwords, tokens and private keys in a folder, and never prints them.

**In progress.** It scans a file, a folder, or the output of another program. Scanning the Git
history is the next step in the [roadmap](../../ROADMAP.md).

This makes a repository with three common mistakes, all with fresh secrets:

```console
$ git init -q shop && cd shop
$ echo "DB_PASSWORD=$(openssl rand -hex 16)" > .env
$ git add .env && echo ".env" > .gitignore                         # too late, Git already has .env
$ echo "TOKEN = 'ghp_$(openssl rand -hex 18)'" > build.py
$ python3 -m py_compile build.py && echo "TOKEN = ''" > build.py   # still in the compiled file
$ echo "api_key = '$(openssl rand -hex 16)'" | iconv -t UTF-16 > settings.ps1
$ ln -s /etc/passwd users
$ secretsniff scan .
./.env:1:13: Password, token or key with a random value (generic-secret), entropy 3.7
./__pycache__/build.cpython-313.pyc:2:51: GitHub token (github-token), entropy 4.1
./settings.ps1:1:12: Password, token or key with a random value (generic-secret), entropy 3.5
secretsniff: not scanned: link 1
secretsniff: files 5, binary 1, lines 7, rules 10, secrets 3
```

The two numbers behind the name are the line and the column. It also works on the changes that
you are going to commit:

```console
$ git diff --cached | secretsniff scan -
<stdin>:8:14: Password, token or key with a random value (generic-secret), entropy 3.3
secretsniff: files 1, binary 0, lines 8, rules 10, secrets 1
```

## Install and run

Needs Python 3.11 or newer, and `git` to scan a Git repository. There are no other runtime
dependencies.

```bash
cd projects/04-secretsniff
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

secretsniff scan .                               # a folder and everything in it
secretsniff scan config.py                       # one file
git show HEAD~3:config.py | secretsniff scan -   # an old version of a file
```

| Option | Meaning |
|---|---|
| `--ignore PATTERN` | Do not scan these files. `docs/*.html` starts at the scanned folder, `**/*.svg` works at any depth, `docs` covers a whole folder. Can be repeated |
| `--no-gitignore` | Do not ask Git for the list of files, and also scan what `.gitignore` covers |
| `--show-skipped` | Name every file that was not scanned, with the reason |
| `--max-size MB` | The largest file, 10 MB if not set |
| `--rules TOML` | Own rules in place of the built-in ones |

Secrets go to standard output, and the summary goes to standard error.

| Exit code | Meaning |
|---|---|
| 0 | No secret found |
| 1 | At least one secret found |
| 2 | Usage error, or a mistake in the rules |
| 3 | A file was not read or was too large, Git had a problem, there was no file to scan, or the result could not be written |

Code 3 wins over code 1, because there can be more secrets than the ones on the list.

## Which files are scanned

| File | Scanned? |
|---|---|
| Tracked by Git | Yes, also if `.gitignore` has it |
| New, and not in `.gitignore` | Yes, the next `git add .` takes it |
| New, and in `.gitignore` | No. A local `.env` is the right place for a secret |
| Binary, such as `.pyc` or a database | Yes, all text in it that is not compressed or encrypted |
| UTF-16, as PowerShell 5 writes it | Yes |
| Larger than 10 MB | No, and this gives exit code 3 |
| Cannot be opened | No, and this gives exit code 3 |
| A link | No. Git stores only the path, and it can lead to any file of the computer |
| In another Git repository, such as a submodule | No, it needs a scan of its own |

In a folder without Git, every file is scanned. Everything with a "No" is counted in the summary.

## How it works

Every rule asks three questions, from cheap to strict:

1. **Is a keyword in the text?** Most files have none, and then the slow regex is not needed.
   On 72,342 real files this gave the same result in 26 seconds in place of 57.
2. **Does the regex match?** It knows the shape of the secret, and marks it with
   `(?P<secret>...)`. The rest of the match is context, such as the name in front of it.
3. **Does the secret look random?** This is the entropy, in bits for each character. It
   removes placeholders such as `xxxxxxxx`.

| File | Job |
|---|---|
| `rules.toml` | The ten rules |
| `rules.py` | Reads rules, and refuses every mistake in them |
| `entropy.py` | Measures how evenly a text uses its characters |
| `engine.py` | Asks the three questions, and turns positions into lines and columns |
| `tree.py` | Decides which files of a folder are scanned |
| `ignore.py` | The patterns of `--ignore` |
| `files.py` | Reads a file with a maximum size, and makes text out of any bytes |
| `cli.py` | Prints the places, counts, sets the exit code |

## Rules

| Rule | Finds | Entropy |
|---|---|---|
| `aws-access-key-id` | `AKIA` or `ASIA` and 16 characters | 2.5 |
| `aws-secret-access-key` | 40 characters of base64 after a name such as `aws_secret_access_key` | 4.1 |
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, and the long `ghs_` tokens of 2026 | 3.0 |
| `gitlab-token` | `glpat-`, `gldt-`, `glrt-` and five more | 3.0 |
| `slack-token` | `xoxb-`, `xoxp-`, `xapp-` and others | 3.0 |
| `stripe-live-key` | `sk_live_` and `rk_live_`, but no test keys | 3.0 |
| `google-api-key` | `AIza` and 35 characters, or `AQ.Ab` and 48 | 3.0 |
| `private-key` | PEM and PGP keys, also encrypted, indented, or on one line in JSON | 3.0 |
| `url-password` | `scheme://user:password@host` | 2.8 |
| `generic-secret` | A value of 12 or more characters with a digit, after a name with `password`, `token`, `api_key` or similar | 3.0 |

The shapes were compared with two other scanners, secretlint 13.1.0 and detect-secrets 1.5.0.
The keys of OpenSSL, GnuPG and OpenSSH were made for real and scanned.

An own rule looks like this:

```toml
[[rules]]
id = "npm-token"
description = "npm token"
keywords = ["npm_"]
regex = '(?P<secret>npm_[A-Za-z0-9]{36})'
min_entropy = 3
```

A mistake stops the program, because a rule that finds nothing looks like good news:

```console
$ secretsniff scan leak.env --rules typo.toml
usage: secretsniff scan [-h] [--rules TOML] [--max-size MB] [--ignore PATTERN]
                        [--no-gitignore] [--show-skipped]
                        PATH
secretsniff scan: error: argument --rules: rule 1: unknown name 'regexp'. Known here: id, description, keywords, regex, min_entropy
```

## Entropy is weaker than it sounds

Entropy measures how evenly the characters are used, not if they are random. `abcdefghijklmnop`
has 4 bits, more than most random hex keys. There is also a hard upper limit: hex has only 16
symbols, so it never has more than 4 bits.

The general rule had to separate random keys from names in programs, such as
`config.default_token`. I tried it on 72,342 text files of a normal Linux computer (733 MB of
programs, settings and documentation), and on 20,000 random keys of each kind:

| General rule | Alarms in real files | Random hex keys found (32 characters) | Random keys found (letters and digits, 20 characters) |
|---|---|---|---|
| Entropy 3.0 | 754 | 100% | 100% |
| Entropy 3.5 | 323 | 81% | 99.9% |
| Entropy 3.75 | 103 | 15% | 96% |
| **Entropy 3.0, and at least one digit** | **46** | **100%** | **97%** |

A higher limit loses real keys faster than false alarms. The question "is there a digit?" is
much better, because names in programs seldom have one. Many of the last 46 are example tokens
in documentation.

On the same files, the nine other rules gave 15 alarms. One was a real private key of this
computer, and two were a Google key written into a program of TeX Live.

## Binary files

Many scanners skip binary files. But in 2024 a GitHub token of a PyPI administrator got out in a
compiled `.pyc` file, [after it was removed from the source](https://blog.pypi.org/posts/2024-07-08-incident-report-leaked-admin-personal-access-token/).
So the question was how many false alarms they give. I tried it on 23 public Python packages with
18,367 files, 4,475 of them binary (763 MB, one minute): 2 binary files gave false alarms. One of
them is a program with a class `Highs`. Its function names have `ghs_` in them, the start of a
GitHub token.

UTF-16 has a zero byte next to every letter, so no rule matches. The usual way is to look at the
mark in the first two bytes and decode the file. That fails for a file in two encodings, and these
are easy to make: `>>` in PowerShell 5 adds UTF-16 to a normal `.env`. So `to_text` does not trust
the mark. It removes the zero bytes wherever four or more letters in a row have them.

## Security decisions

| Decision | Reason |
|---|---|
| The output has the place and the kind of the secret, and no part of the secret | It often ends in the log of a build server, where many people can read it |
| `Finding` does not hold the secret | What is not there cannot be printed by mistake, not even in a traceback |
| A misspelled name, an unknown value or an empty list of rules is an error | The scan would find nothing and look clean |
| Git makes the list of files, not a parser of our own for `.gitignore` | `.gitignore` does not work for a file that is already tracked. A parser would skip a tracked `.env`, and that is a real leak |
| Git runs with `core.fsmonitor=false` and may not use any protocol | The settings of the scanned repository can name a program, and `git ls-files` starts it. Unpacking an archive of an attacker and scanning it would be enough |
| A warning of Git gives exit code 3 | If Git cannot open a folder, it leaves it out, prints a warning and ends with code 0 |
| If there is a `.git` but Git does not work, the scan stops | Without a list from Git, nobody knows what `.gitignore` covers. `--no-gitignore` is a choice that the user makes |
| No file to scan gives exit code 3 | A folder that `.gitignore` covers has an empty list. That must not look like a clean folder |
| A file that is too large is an error | Half a scan must not look like a whole one. If the file is harmless, `--ignore` says so in a place where others can see it |
| Links are not followed, also not on the way to a file | Otherwise the scan could leave the folder, or never end |
| File names are escaped, and start with the scanned folder | A line break in a name could fake a line of the report. `::add-mask::x` at the start of a line is a command for GitHub Actions |
| A secret in a file name is reported, and the rest of the name is not printed | Otherwise the report itself would leak it |
| A wrong character is replaced, and the scan goes on | One `ë` in an old encoding must not hide a token in the same file |
| After a refused value, the search goes on at the value, not behind it | In `password: secret_key = "..."` the first value is `secret_key`. Jumping over it would jump over the real secret |
| No boundary in front of a token | In JSON, a line break is `\n` as text. The `n` touches the token, and a rule that wants a gap there misses it |
| Every repeat in a built-in regex has a maximum | Otherwise a text made on purpose can keep a regex busy for hours. The worst text I found needs less than a second for 1 MB |
| If two rules find the same secret, only the first counts | One leak should be one line. The precise rules come first |
| A private key needs the first line of the key itself | `BEGIN PRIVATE KEY` alone is in every program that reads keys |
| `--rules` replaces the built-in rules, and the summary shows how many are used | Two sets that mix would make it hard to say what was checked |
| Fake secrets in the tests are made at run time | GitHub refuses a push with a token in it. A test scans the files of this project and wants no result |

## Limits

- **It finds accidents, not tricks.** Who wants to hide a secret can split it, reverse it or
  write it in base64, and no rule will see it.
- **"No secret found" means that no rule matched.** There are ten rules, and
  many more kinds of tokens. An unknown token is only found if there is a name such as `token` in front of it.
- The general rule wants 12 characters, so `password = "hunter2"` is not found. It also wants a
  digit, so it misses 3% of random keys with 20 letters and digits, and 13% of those with 12.
- It often misses a password with a bracket, a quote, a space or one of `: ; ,` in it, and always
  one that starts with `$`, `%`, `/` or `.`. Most values like these are code, variables or paths.
- A password in a URL is found from about 7 different characters on, so `hunter2` is found there,
  but `password` is not.
- **A finding is not a proof.** The tool never asks the service if a key works, because that
  would send the secret away. Example tokens in documentation look like real ones.
- A leaked secret must be replaced at the service that gave it out. Deleting the line is not
  enough, because the old version stays in the Git history.
- **It scans the files as they are now.** A secret that was deleted is still in the Git history,
  and a secret that was added with `git add` and then removed from the file goes into the next
  commit. Use `git diff --cached | secretsniff scan -` for that.
- Compressed content cannot be seen, for example `.zip`, `.docx`, `.gz` and most of a `.png`. Such
  files are only counted as `binary`.
- In a UTF-16 file, letters that are not ASCII can make the line or column wrong. The secret is
  still found.
- Each file is read into memory. A file of 10 MB needed about 150 MB in my tests.
- `--ignore` cannot silence a warning of Git about a folder without permission. Put such a folder
  in `.gitignore`, or use `--no-gitignore` together with `--ignore`.
- A folder without Git that holds many repositories is scanned as normal files. The `.gitignore`
  files in it mean nothing then, and the `.git` folders are left out.
- `git diff | secretsniff scan -` gives exit code 0 if git fails, because there is no text then.
  In scripts, use `set -o pipefail`.
- In own rules, a keyword that does not fit the regex makes the rule blind, and a regex without
  maximum can be very slow. The program cannot see either, so test an own rule with a fake secret.
- The `AQ.Ab` shape comes from reports of other people. I found no description by Google.

## Tests

```bash
pytest
```

For each way to write a secret, 200 random ones must be found, by the right rule and at the right
place. Other tests hold more than 30 lines that look like secrets and are none, and texts that try
to keep a regex busy.

The folder tests use a real `git`. Two of them build a repository that starts a program when Git
lists its files, and check that the trap works with plain Git and not with secretsniff.

I also broke the code to see if the tests notice: the rules and the engine in 141 ways, and the
files for folders and output in 234 ways. The tests missed 6. None of them changes what a scan
finds on Linux.
