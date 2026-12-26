# secretsniff

Finds leaked passwords, tokens and private keys in a folder, in the whole Git history and in the
next commit, and never prints them.

Deleting a secret does not remove it from Git. This repository looks clean, but it is not:

```console
$ git init -q shop && cd shop
$ echo "DB_PASSWORD=$(openssl rand -hex 16)" > .env
$ git add . && git commit -qm "first version"
$ git rm -q .env && echo ".env" > .gitignore
$ git add . && git commit -qm "remove .env"
$ git switch -qc bot                                               # nobody merges this branch
$ echo "TOKEN = 'ghp_$(openssl rand -hex 18)'" > bot.py
$ git add . && git commit -qm "try a bot"
$ git switch -q main
$ secretsniff scan .
secretsniff: files 1, binary 0, lines 1, rules 10, secrets 0
$ secretsniff history .
c2db161c6978:.env:1:13: Password, token or key with a random value (generic-secret), entropy 3.6
505187682d98:bot.py:1:10: GitHub token (github-token), entropy 3.9
secretsniff: commits 3, files 3, binary 0, lines 3, rules 10, secrets 2
```

Each line has the commit that brought the secret in, the file, the line and the column.
`git show c2db161c6978` says who made this commit and when.

`scan` looks at the files as they are now. This makes a repository with three common mistakes, all
with fresh secrets:

```console
$ git init -q shop2 && cd shop2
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

## Stop a secret before the commit

After a push, a secret must be replaced. Before the commit, it is enough to delete a line. `staged`
scans the next commit, and [`hooks/pre-commit`](hooks/pre-commit) runs it every time:

```console
$ cp ~/security-engineering-lab/projects/04-secretsniff/hooks/pre-commit .git/hooks/
$ echo "TOKEN = 'ghp_$(openssl rand -hex 18)'" >> config.py
$ git commit -qam 'add the bot'
config.py:2:10: GitHub token (github-token), entropy 4.0
secretsniff: files 1, binary 0, lines 2, rules 10, secrets 1
Nothing was committed: secretsniff found a secret, or it failed.
$ sed -i '/TOKEN/d' config.py && echo 'import os; TOKEN = os.environ["BOT_TOKEN"]' >> config.py
$ git commit -qam 'add the bot'
secretsniff: files 1, binary 0, lines 2, rules 10, secrets 0
```

It reads the files as `git add` stored them, because the files in the folder can be different by
now. Every file that the commit changes is read as a whole, so an old secret in it is reported too.
Write `--baseline` into the hook if the project has [known secrets](#known-and-allowed-secrets).
The hook needs `secretsniff` in the `PATH`. If it is not there, nothing can be committed.

## Scan every push

Everybody can turn off a hook on the own computer. So [a workflow](../../.github/workflows/secrets.yml)
scans all commits of this repository again, after every push and for every pull request. The
important part:

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0   # all commits. Without this, the scan stops with exit code 3
          persist-credentials: false
      - run: pip install ./projects/04-secretsniff
      - run: secretsniff history .
```

It may only read the code (`contents: read`), and it has no secret of its own.

## How good is it?

**Precision:** how many of the alarms are right? **Recall:** how many of the secrets are found?

First I scanned 50 public packages, to see what goes wrong. 9,875 of 16,839 alarms were one mistake:
in JSON, the Japanese word for password is `\u30d1\u30b9\u30ef\u30fc\u30c9`, and in a translated
program it comes after `"password":`. I repaired this, and then the rules stayed as they are.

Only then I measured, on 80 other packages that I chose before I looked into any of them: 45 for
Python, 20 from npm and 15 for Rust, with 47,967 files and 17.5 million lines. secretsniff gave 1,266
alarms, with 554 different values. I took 251 of them at random, at most 10 for each package, and
read every one. "Right" is a value that opens something, also if it is only for a test. A name, a
hash, an ID or a public key is wrong.

| Rule | Alarms checked | Precision |
|---|---|---|
| `private-key` | 64 | 97% |
| `url-password` | 45 | 89% |
| `generic-secret` | 129 | 38% |
| `aws-access-key-id` | 12 | 8% |
| `github-token` | 1 | 1 of 1 |
| **All** | **251** | **61%** |

The general rule often reports a name in a program that has a digit, such as `config.password2`. And
an AWS key ID is no secret alone. Most of the 12 are from recorded uploads, where it is public.

For the recall I needed secrets that somebody else found. So detect-secrets 1.5.0 and secretlint
15.3.0 scanned the same packages, and I read 610 of their alarms in the same way. Half of them were
secrets:

| Secrets that the others found | Checked | Also found by secretsniff |
|---|---|---|
| Made by a machine, with a known shape or a name such as `token` | 76 | 89% |
| Made by a person, such as `hunter2` or `secret` | 217 | 10% |
| Reported only because they look random | 12 | 1 of 12 |

So it is a tool for keys and tokens, and not for weak passwords. What no tool found is not in the
table, so the real recall is lower. Five of the eight missed keys are JSON Web Tokens without a name
such as `token` in front of them.

### Why not find `hunter2` too?

[`tests/sample.toml`](tests/sample.toml) has 71 lines with a label. The shapes are from the packages
above, and the values are made at run time. So everybody can measure a change of a rule:

```console
$ python tests/measure.py
secret  group                                         lines  reported
yes     a kind of key that has a rule of its own          9      100%
yes     a random value after a name such as password     10       70%
yes     a random value without such a name                6        0%
yes     a password that a person made                    10       10%
no      a name in a program                              10       30%
no      a hash, an ID or a public key                    10       45%
no      help, a placeholder or a translation             10       10%
no      a number or a setting                             6       14%
precision 64%, recall 49%
```

With this I tried other versions of the general rule. The last column is the 80 packages again:

| General rule | Precision, sample | Recall, sample | Alarms in 80 packages |
|---|---|---|---|
| **As it is: 12 characters, a digit, entropy 3.0** | **64%** | **49%** | **1,266** |
| Entropy 3.5 | 68% | 48% | 1,126 |
| 8 characters, entropy 2.5 | 67% | 57% | 1,404 |
| No digit needed | 59% | 49% | 5,860 |
| 6 characters, no digit, entropy 2 | 65% | 69% | 22,465 |

In the sample, the last one looks like the best rule. In real code it gives 18 times more alarms,
and nobody reads 22,465 alarms. The reason is the mix: half of the lines in the sample have a secret,
but in real code it is about one line in 10,000. So the sample can show that a change is bad. That
a change is good, only real code can show.

The rules were not changed after this measurement. If I repair them until these 80 packages look
good, the numbers say nothing about the next package.

## Known and allowed secrets

An old project has findings from the first day on: example keys, test passwords, tokens that were
replaced long ago. If every scan fails because of them, soon nobody looks at the result. There are
two ways to say "I have seen this one".

**A comment** behind the secret, in the same line, with the name of the rule:

```python
KEY = "ghp_..."  # secretsniff:allow github-token, made up for this test
```

One comment allows one secret. It does nothing in front of the secret, in another line, or for
another rule. So a comment in a file with only one long line does not allow the whole file.

**A baseline**, a file with a list of all secrets that are there now. After that, only new ones are
reported:

```console
$ secretsniff scan . --write-baseline .secretsniff.json
./docs/example.env:1:13: Password, token or key with a random value (generic-secret), entropy 3.6
secretsniff: wrote .secretsniff.json, known secrets: 1
secretsniff: files 2, binary 0, lines 2, rules 10, secrets 1, allowed 1
$ cat .secretsniff.json
{
  "version": 1,
  "salt": "c5117b2d6483c973de7e6415a3334efc",
  "known": [
    {
      "path": "docs/example.env",
      "rule": "generic-secret",
      "hash": "4a67a1b91ff739c89dc94c6593a2cc401d9bad3647ba3b1b25dc5a72ebbcd64a"
    }
  ]
}
$ secretsniff scan . --baseline .secretsniff.json
secretsniff: files 3, binary 0, lines 13, rules 10, secrets 0, allowed 1, known 1
$ echo "DB_PASSWORD=$(openssl rand -hex 16)" >> docs/example.env   # a new one, in the same file
$ cp tests/test_bot.py bot.py && sed -i 's/ *#.*//' bot.py         # a copy without the comment
$ secretsniff scan . --baseline .secretsniff.json
./bot.py:1:8: GitHub token (github-token), entropy 4.1
./docs/example.env:2:13: Password, token or key with a random value (generic-secret), entropy 3.4
secretsniff: files 4, binary 0, lines 15, rules 10, secrets 2, allowed 1, known 1
```

An entry is one secret of one rule in one file. The line is not in the list, because it changes
with every edit. I wrote a baseline for Django 5.0 and scanned Django 5.2 with it, 16 months later.
All 12 findings were known. A list with file and line would have known only 6 of them.

Run it at the top of the repository, then one file works for `scan .` and `history .`. The paths in
it start at the scanned folder. `--write-baseline` for a file that exists already keeps its salt, so
old entries stay the same and a reviewer sees only the new ones.

**Put no real secret in the list before it is replaced.** The list makes the tool quiet, not the
secret harmless.

## SARIF for GitHub and editors

`--format sarif` prints the result as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
the format of GitHub code scanning. The start of a result looks like this:

```console
$ secretsniff scan . --baseline .secretsniff.json --format sarif 2>/dev/null | grep -A 14 results
      "results": [
        {
          "ruleId": "github-token",
          "level": "error",
          "message": {
            "text": "GitHub token."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "bot.py"
                },
                "region": {
                  "startLine": 1,
```

The file says itself if something was not scanned (`executionSuccessful`), because who opens it
later does not see the exit code. I checked it with the validator of Microsoft
(`@microsoft/sarif-multitool` 5.10.0), with its rules for SARIF and for GitHub. It found one real
error, a text that GitHub wants for every rule. Now there are only notes about style. Two of them
ask for the code around each result, but here that is the secret.

## Install and run

Needs Python 3.11 or newer, and `git` to scan a Git repository. There are no other runtime
dependencies.

```bash
cd projects/04-secretsniff
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

secretsniff history .                            # all commits of a Git repository
secretsniff scan .                               # a folder and everything in it
secretsniff staged                               # the next commit, for the hook
secretsniff scan config.py                       # one file
git show HEAD~3:config.py | secretsniff scan -   # an old version of a file
```

| Option | Meaning |
|---|---|
| `--ignore PATTERN` | Do not scan these files. `docs/*.html` starts at the scanned folder, or for `history` and `staged` at the top of the repository. `**/*.svg` works at any depth, `docs` covers a whole folder. Can be repeated |
| `--no-gitignore` | Only for `scan`: do not ask Git for the list of files, and also scan what `.gitignore` covers |
| `--show-skipped` | Name every file that was not scanned, with the reason |
| `--baseline JSON` | Do not report the known secrets in this file. For a folder, `history` and `staged` |
| `--write-baseline JSON` | Report every secret, and write them to this file as known. Not together with `--baseline`, and not for `staged` |
| `--no-allow` | Also report secrets with a `secretsniff:allow` comment. Use it for code of somebody else |
| `--format sarif` | Print the result as SARIF, not as text |
| `--max-size MB` | The largest file, 10 MB if not set |
| `--rules TOML` | Own rules in place of the built-in ones |

Secrets go to standard output, and the summary goes to standard error.

| Exit code | Meaning |
|---|---|
| 0 | No secret found, or all of them are known or allowed |
| 1 | At least one new secret found |
| 2 | Usage error, or a mistake in the rules or in the baseline |
| 3 | A file was not read or was too large, Git had a problem, a part of the history is missing, there was no file to scan (but not for `staged`, because a commit can only delete files), or the result or the baseline could not be written |

Code 3 wins over code 1, because there can be more secrets than the ones on the list.
`--write-baseline` does not change the code. If it did, a build with this option would always pass.

## Which files `scan` reads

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

## What `history` reads

Git does not store changes. It stores the whole content of every version of a file. So this tool
does not search in the output of `git log -p`, it reads every version like a normal file:

1. `git rev-list` lists the commits of all branches, tags and stashes, the oldest first.
2. `git diff-tree` says which files each commit added or changed. A content that was already at the
   same path is not read again.
3. One `git cat-file` gives the content of all of them, and the messages of the commits.

A secret is reported once, at the first place. All later copies stay silent, in other files too.

| Case | Found? |
|---|---|
| Deleted later, or only in a branch that nobody merged | Yes |
| Added by hand while merging two branches | Yes. `git log -p` shows nothing for a merge |
| In the message of a commit, or in the name of a file | Yes |
| In a file that `.gitattributes` calls binary | Yes. `git log -p` prints only `Binary files differ` |
| Hidden with `git replace` | Yes. That changes what you see, but a push sends the real content |
| In a shallow clone, which has only the newest commits | The rest is missing, so this gives exit code 3. GitHub Actions makes such clones, and needs `fetch-depth: 0` |
| In a commit that no branch or tag has any more | No, see [Limits](#limits) |

I made Git repositories from the public releases of five Python packages, one commit for each
release: `requests`, `cryptography`, `ansible-core`, `django` and `numpy`. These are 265 commits
with 44,153 versions of files. They have 305 places that look like a secret, but only 79 different
values, most of them in tests and documentation. Django needed the longest, 19 seconds and 169 MB
of memory for 80 commits with 6.5 million lines.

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
| `engine.py` | Asks the three questions, looks for the comment, and turns positions into lines and columns |
| `baseline.py` | Reads and writes the list of known secrets |
| `tree.py` | Decides which files of a folder are scanned |
| `history.py` | Lists every version of every file in a repository, or in the next commit, and reads them |
| `git.py` | Starts Git in a way that the repository cannot attack |
| `ignore.py` | The patterns of `--ignore` |
| `files.py` | Reads a file with a maximum size, and makes text out of any bytes |
| `places.py` | Says where a secret is: in a file, in a file name, or in the message of a commit |
| `report.py` | Decides if a finding is new, known or allowed, prints it, counts, and sets the exit code |
| `sarif.py` | Writes the result as SARIF |
| `cli.py` | The options, and the way from a folder or a repository to the report |
| `hooks/pre-commit` | Starts `staged` before every commit |
| `tests/sample.toml`, `tests/measure.py` | Lines with a label, and the program that counts |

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

Two secrets are the same if everything from the secret to the end of the match is the same. The
rule for private keys shows why this matters. It marks only the first line of a key. But SSH keys of
one type without a passphrase start with the same 82 or more characters, so this line is always the
same. If only the marked part counted, the second leaked key would look like a copy of the first.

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
usage: secretsniff scan [-h] [--rules TOML] [--max-size MB] [--no-allow]
                        [--format {text,sarif}] [--ignore PATTERN] [--show-skipped]
                        [--baseline JSON | --write-baseline JSON] [--no-gitignore]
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
| To see that two secrets are the same, it holds an HMAC with a key that is new in every run | A plain hash of a weak password is no protection, because anybody can hash a list of passwords and compare |
| The baseline has an scrypt hash, with a salt of its own | It is committed, so everybody can try to guess what is in it. On my test computer, one core tried 779,000 passwords in a second with the fast HMAC, and 6 with scrypt. For a list of a million passwords that is 1.3 seconds or 46 hours |
| An entry in the baseline needs the same file, the same rule and the same secret | The password of a test is harmless in the test. The same password in the settings of a server is a new problem |
| A baseline that is missing, damaged or has an unknown name in it is an error | An empty list would report too much, but a wrong one can hide something |
| No baseline is written if a part was not scanned | Nobody would know that the list is not complete |
| `--write-baseline` never overwrites a file that is no baseline | A wrong name would destroy the file |
| A comment must name the rule, and allows only the secret in front of it | It should cover as little as possible. A comment for everything stays there when the line changes |
| Known and allowed secrets are always counted in the summary | They are blind spots, and somebody should see when the number grows |
| `--no-allow` ignores all comments | The comments belong to the scanned code. Somebody who hides a secret there can also write a comment |
| SARIF output has no code, no end of the secret and no fingerprint | The file is uploaded and stored. The standard has fields for all three, but the first is the secret, the second says how long it is, and the third could be guessed |
| Paths in SARIF are escaped as in a web address | A file with the name `javascript:alert(1)` must stay a file name |
| A misspelled name, an unknown value or an empty list of rules is an error | The scan would find nothing and look clean |
| Git makes the list of files, not a parser of our own for `.gitignore` | `.gitignore` does not work for a file that is already tracked. A parser would skip a tracked `.env`, and that is a real leak |
| `staged` keeps `GIT_INDEX_FILE` and `GIT_DIR`, and `scan` and `history` remove them | For `git commit -a`, Git makes a second list of staged files, and only this variable says where it is. The first list looks clean. But a scan of another folder must not read the list of this one |
| `staged` reads the stored content, not `git diff --cached` | The repository can say in `.gitattributes` that a file is binary. Then `git diff` shows nothing of it. And its settings can start a program |
| The hook stops the commit for every exit code other than 0, also if `secretsniff` is missing | A hook that says nothing if it is broken looks the same as a clean commit |
| The hook is a copy in `.git/hooks`, not a path to a folder in the repository | With `core.hooksPath` on such a folder, a branch of somebody else could change the program that Git starts here |
| The workflow has no secret, may only read, and names its actions by commit | A pull request can change every file that it runs. So there must be nothing to steal |
| Git runs with `core.fsmonitor=false` and may not use any protocol | The settings of the scanned repository can name a program, and `git ls-files` starts it. Unpacking an archive of an attacker and scanning it would be enough |
| `history` uses `rev-list`, `diff-tree` and `cat-file`, not `git log` | `git log -p` follows many settings of the repository, and `gpg.program` and `textconv` start a program. The three others are made for scripts and ignore them |
| `git replace` and `.git/info/grafts` are turned off | Both can hide a secret or all older commits from Git, but not from somebody who gets the repository |
| A shallow clone gives exit code 3 | It looks like a repository with one clean commit |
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
| Every repeat in a built-in regex has a maximum | Otherwise a text made on purpose can keep a regex busy for hours. The worst text I found needs about 3 seconds for 1 MB |
| If two rules find the same secret, only the first counts | One leak should be one line. The precise rules come first |
| A private key needs the first line of the key itself | `BEGIN PRIVATE KEY` alone is in every program that reads keys |
| `--rules` replaces the built-in rules, and the summary shows how many are used | Two sets that mix would make it hard to say what was checked |
| Fake secrets in the tests are made at run time | GitHub refuses a push with a token in it. A test scans the files of this project and wants no result |

## Limits

- **4 of 10 alarms are wrong in real code**, and 9 of 10 passwords that a person made are not found.
  See [How good is it?](#how-good-is-it)
- I put the labels on all values alone. Another person would decide some of them differently, for
  example for a password such as `secret` in a test.
- **The hook helps against accidents only.** `git commit --no-verify` skips it, Git does not start it
  for `git merge` and `git cherry-pick`, and a new clone does not have it. It also does not see the
  message of the commit. The workflow finds all of these, but after the push.
- A pull request can change the rules, the comments and the workflow that check it. So look at these
  files in a review.
- For a file in Git LFS, Git itself has only a short text with a hash. `history` and `staged` do not
  see the real content, but `scan` does.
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
  enough, and also a new history without it does not help if somebody already has a copy.
- **The baseline can still be guessed, only slowly.** A password such as `summer2024` is on every
  list, and 6 guesses in a second are enough for it. The file also says where to look. So first
  replace the secret, then put it in the list.
- Nobody signs the baseline. Who can change it can also change the code, so look at both in a
  review. Do not use a baseline from a repository that you do not trust.
- A renamed file is a new file for the baseline, and its secrets are reported again. That is
  annoying, but never silent.
- A private key with many lines has no place for a comment, and JSON has no comments at all. Use the
  baseline or `--ignore` there.
- A comment works only for the version of the file that has it. `history` still reports the older
  versions without it. Use the baseline for those.
- I checked the SARIF output with a validator, but did not upload it to GitHub yet. For `history` it
  also names deleted files, and for a secret in a message the ID of the commit in place of a file. I
  do not know how GitHub shows these two.
- `history` names only the first place of a secret. There can be copies in later commits and in
  other files. After cleaning, run it again.
- **Commits that no branch, tag or stash has any more are not read**, for example the old one after
  `git commit --amend`. A push does not send them. But if they were pushed before, the server
  may still show them.
- `history` does not read the messages of tags, or the names of authors.
- `history` does not see files that are not committed, and `scan` does not see a secret that was
  added with `git add` and then removed from the file. Use
  `git diff --cached | secretsniff scan -` for that.
- If one object of a repository is damaged in the middle, Git stops, and the rest is not read. This
  gives exit code 3.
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
  And if the regex matches only the start of a secret, `history` takes two secrets with the same
  start for one.
- The `AQ.Ab` shape comes from reports of other people. I found no description by Google.

## Tests

```bash
pytest
```

For each way to write a secret, 200 random ones must be found, by the right rule and at the right
place. Other tests hold more than 30 lines that look like secrets and are none, and texts that try
to keep a regex busy.

The tests for folders and history use a real `git`. Four of them build a repository that starts a
program when Git reads it, and check that the trap works with plain Git and not with secretsniff.

`history` was also compared with a slow and simple search through all files of every commit, on
250 random repositories with 409 merges. Both found the same 632 secrets, and no commit before the
reported one had the secret.

`staged` was compared with a simple search too, on 600 random commits. Both found the same 923 secrets.
The tests of the hook make real commits, with `git commit -a`, `git commit FILE`, `--amend`, from a
subfolder, from a second working tree, and without an installed `secretsniff`.

The baseline was compared with a simple set of file and secret, on 300 random projects with 828 new
secrets. `scan` reported exactly these, and a baseline from `history` also worked for `scan`. The
tests use a cheap setting of scrypt, only one of them uses the real one.

I also broke the code to see if the tests notice: the rules, the engine and the files for folders
and output in 375 ways, and the changes for the history in 574 ways. The tests missed 6 and 53. Five
of the 53 were real gaps, and are closed now. The others are help texts, type hints, or changes that
do nothing to the result on Linux. For the baseline, the comments and SARIF it was 807 ways, and the
tests missed 42. For `staged` and the measurement it was 490 ways, and the tests missed 93. In each of
these two rounds, two were real gaps, and are closed now.
