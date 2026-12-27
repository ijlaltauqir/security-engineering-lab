# passaudit

Audits a password the way a cracker would look at it, and checks whether it has
leaked before, without sending the password anywhere.

`Password1!` has a capital, a digit and a symbol, so most sign-up forms accept it.
passaudit puts it at about 100 guesses.

```console
$ printf 'Password1!\nkT9#vLq2Zx!8mWrD\n' | passaudit --stdin --offline
Password #1 (10 characters): FAIL
  Strength     0/4 (trivial), ~10^2 guesses
  Login form   15 seconds (10 guesses/s)
  Stolen hash  under a second (100 billion guesses/s)
  Breaches     skipped (--offline)
  - Shorter than the minimum of 15 characters.
  - Too easy to guess.
  - Contains a common word or password. Swapping letters for symbols does not help.

Password #2 (16 characters): PASS
  Strength     4/4 (strong), ~10^16 guesses
  Login form   over a million years (10 guesses/s)
  Stolen hash  14 hours (100 billion guesses/s)
  Breaches     skipped (--offline)
```

Password #2 also shows why sites must hash passwords slowly. Even a random
16-character password gets an estimate of hours if the site stored fast hashes.
The estimate is deliberately strict (see Limits).

## Install and run

Needs Python 3.11 or newer. There are no runtime dependencies.

```bash
cd projects/01-passaudit
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

passaudit                                        # hidden prompt
passaudit --stdin --json < passwords.txt         # batch, one per line
passaudit --wordlist /usr/share/wordlists/rockyou.txt   # stricter, on Kali
```

| Exit code | Meaning |
|---|---|
| 0 | Every password passed |
| 1 | At least one failed |
| 2 | Usage error |
| 3 | The breach check could not run, so there is no verdict |

## How it works

1. **Find patterns.** Common words (also reversed, or with swaps like `@` for `a`),
   keyboard walks, sequences, repeats and years. Each has a guess count.
2. **Find the cheapest cover.** Dynamic programming picks the set of patterns that
   covers the password with the fewest total guesses, because that is what an
   attacker would do. This is the idea behind Dropbox's zxcvbn, rebuilt small.
3. **Check breaches with k-anonymity.** Only the first 5 characters of the SHA-1
   hash go to [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords).
   It answers with every suffix for that prefix, and the comparison happens locally.

## Security decisions

| Decision | Reason |
|---|---|
| Passwords are never accepted as arguments | Arguments are saved in shell history and visible in `ps` |
| Output shows position and length only | Reports get pasted into tickets and logs |
| A failed breach lookup gives `INCOMPLETE`, not `PASS` | A security check should fail closed |
| A reply that was cut, or that could have been cut, is a failed lookup | A missing row looks exactly like "not found". Before version 1.0.1, a cut reply could give `PASS` |
| Padding is requested from the API | Reply size would otherwise hint at the prefix |
| No "one symbol, one digit" rule, minimum 15 characters | Follows NIST SP 800-63B-4 for single-factor passwords |

## Limits

- The bundled wordlist is tiny. Use `--wordlist` for a realistic audit.
- A character outside any pattern counts as 10 guesses. That is too low for truly
  random passwords, so strong ones look weaker than they are.
- It does not know the user's name, pet or birthday. A real attacker might.

## Tests

```bash
pytest
```

The tests fake the network, so they run offline. One test cuts the reply of the server at every byte,
and "not found" is never the answer.
