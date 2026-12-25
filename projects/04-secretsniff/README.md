# secretsniff

Finds leaked passwords, tokens and private keys in a text, and never prints them.

**In progress.** Today it scans one text file, or the output of another program. Scanning a
whole folder and the Git history are the next steps in the [roadmap](../../ROADMAP.md).

This makes a file with two real, fresh secrets and scans it:

```console
$ { echo "debug = false"; echo "DB_PASSWORD=$(openssl rand -hex 16)"; openssl genpkey -algorithm ed25519; } > leak.env
$ secretsniff scan leak.env
line 2, column 13: Password, token or key with a random value (generic-secret), entropy 3.6
line 4, column 1: Private key (private-key), entropy 5.2
secretsniff: lines 5, rules 10, secrets 2
```

It also works on the changes that you are going to commit:

```console
$ git diff --cached | secretsniff scan -
line 7, column 13: Password, token or key with a random value (generic-secret), entropy 4.5
secretsniff: lines 7, rules 10, secrets 1
```

## Install and run

Needs Python 3.11 or newer. There are no runtime dependencies.

```bash
cd projects/04-secretsniff
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

secretsniff scan config.py                       # one file
git show HEAD~3:config.py | secretsniff scan -   # an old version of a file
secretsniff scan config.py --rules own.toml      # own rules in place of the built-in ones
```

Secrets go to standard output, and the summary goes to standard error.

| Exit code | Meaning |
|---|---|
| 0 | No secret found |
| 1 | At least one secret found |
| 2 | Usage error, or a mistake in the rules |
| 3 | The text could not be read, or the result could not be written |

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
| `cli.py` | Reads the text, prints the places, sets the exit code |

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
usage: secretsniff scan [-h] [--rules TOML] FILE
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

## Security decisions

| Decision | Reason |
|---|---|
| The output has the place and the kind of the secret, and no part of the secret | It often ends in the log of a build server, where many people can read it |
| `Finding` does not hold the secret | What is not there cannot be printed by mistake, not even in a traceback |
| A misspelled name, an unknown value or an empty list of rules is an error | The scan would find nothing and look clean |
| A file with zero bytes gives exit code 3 | In UTF-16 there is a zero byte between two letters. No rule would match, and the file would look clean. PowerShell 5 writes such files |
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
- UTF-16 and binary files cannot be scanned yet.
- The whole text is read into memory, and there is no maximum size yet.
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
to keep a regex busy. I also broke the code and the rules in 141 ways, to see if the tests notice. They
missed one, a keyword without its last character, which still finds the same.
