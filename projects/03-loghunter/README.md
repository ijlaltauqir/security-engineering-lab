# loghunter

Reads the log of an SSH server and finds attacks in it.

**In progress.** It finds brute force, password spraying, and logins after many failures, and
gives one alert for each attack. Next in the [roadmap](../../ROADMAP.md) are readable reports.

```console
$ cd tests/fixtures
$ loghunter detect attacks.log --ends 2026-01-02 --timezone Asia/Karachi | jq -c '[.severity, .source, (.rules | keys), .failures, [.logins[].user]]'
loghunter: lines 38, login events 38, other from sshd 0, other programs 0, bad 0
loghunter: alerts 4 (critical 1, medium 3), hidden by the allowlist 0
["critical","203.0.113.7",["brute_force","login_after_failures"],8,["root"]]
["medium","192.0.2.50",["password_spraying"],6,[]]
["medium","2001:db8:bad:1::/64",["brute_force"],6,[]]
["medium","198.51.100.30",["brute_force"],6,[]]
```

The first line is the important one: the eighth guess was wrong, but the ninth was right.
Two normal users are also in this log and give no alert. One mistyped twice, and the client
of the other offered five wrong keys first.

`jq` only makes the output shorter here. A full alert also has the MITRE ATT&CK numbers, the
times, and the line numbers where the evidence is:

```json
{"severity": "critical", "source": "203.0.113.7", "rules": {"brute_force": "T1110.001", "login_after_failures": "T1078"}, "first": "2026-01-02T05:00:01+00:00", "last": "2026-01-02T05:00:20+00:00", "first_line": 4, "last_line": 8, "failures": 8, "accounts": 1, "users": ["root"], "logins": [{"user": "root", "kind": "accepted", "time": "2026-01-02T05:00:20+00:00", "line": 8}], "hosts": ["web1"]}
```

`users` are the names that were tried most, `accounts` is the number of all names, and `logins`
are the accounts that were opened.

## What it finds

sshd never logs the password, so the rules can only count wrong passwords from one source.
The window is 10 minutes long and slides over the log.

| Rule | ATT&CK | Broken when |
|---|---|---|
| `brute_force` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | 5 wrong passwords for one account in one window |
| `password_spraying` | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Wrong passwords for 5 different accounts in one window |
| `login_after_failures` | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | A right password for any account, after 5 wrong ones in one window or while an attack is going on |

10 minutes and 5 failures are also the defaults of fail2ban.

**One attack is one alert.** It is opened when a source breaks the first rule, and takes the
wrong passwords in the window with it. It ends when there was no wrong password for 60 minutes.
Everything in between goes into the same alert, also when more rules are broken.

**The severity says how far the attacker came**, not how loud the attack was:

| Severity | Meaning |
|---|---|
| `critical` | Logged in |
| `high` | Found a right password, but a second factor was still needed |
| `medium` | No right password, but at least one of the accounts exists |
| `low` | None of the names can log in here, so no guess could be right |

What is a wrong password, and what is not:

| In the log | Counts | Reason |
|---|---|---|
| `Failed password`, `error: PAM: ... for` | Yes | Somebody tried a password |
| `Failed publickey` | No | A key cannot be guessed. A client offers all its keys, and most of them fail |
| `Failed none` | No | Only the question which methods the server allows. Many clients ask it first, so one guess would count twice |
| `Accepted none` | As a login | The account has an empty password |
| `Partial password` | As a login | The password is known now, and only the second factor stops the attacker |

## Settings

The limits and an allowlist can be in a TOML file. The last alert above is a backup server with
an old password. [loghunter.example.toml](loghunter.example.toml) shows all settings with their
defaults, and allows this server:

```toml
[allowlist]
sources = [
  "198.51.100.30",       # backup server, still has an old password
  "2001:db8:aaaa::/48",  # our own security scanner
]
```

```console
$ loghunter detect attacks.log --ends 2026-01-02 --timezone Asia/Karachi --config ../../loghunter.example.toml | jq -r .source
loghunter: lines 38, login events 38, other from sshd 0, other programs 0, bad 0
loghunter: alerts 3 (critical 1, medium 2), hidden by the allowlist 1
203.0.113.7
192.0.2.50
2001:db8:bad:1::/64
```

An allowed attack is still detected and counted, so it cannot disappear in silence. To see it,
run the same command without the allowlist. A mistake in the file stops the program:

```console
$ loghunter detect attacks.log --config typo.toml
usage: loghunter detect [-h] [--ends YYYY-MM-DD] [--timezone NAME]
                        [--config FILE]
                        FILE
loghunter detect: error: argument --config: unknown setting 'failurs'. Known here: window_minutes, failures, accounts, quiet_minutes
```

## Logs that lie

A client can choose its user name, and a user name can hold a full fake address. The file
[hostile.log](tests/fixtures/hostile.log) has three tricks. All of them try to blame
198.51.100.7, which did nothing:

```console
$ loghunter events hostile.log --ends 2026-01-01 --timezone Asia/Karachi
{"line": 1, "time": "2025-12-31T19:02:00+00:00", "host": "web1", "pid": 2160, "kind": "failed", "user": "root from 198.51.100.7 port 22 ssh2", "valid_user": false, "address": "192.0.2.10", "port": 45077, "method": "password", "count": 1}
loghunter: lines 3, login events 1, other from sshd 0, other programs 0, bad 2
loghunter: the result is incomplete, because of bad lines:
  line 2: two possible source addresses, one of them may be fake
  line 3: login result written by uid 1000, not by sshd
```

`events` shows what loghunter understands of a log, without judging it.

| Line | Trick | Result |
|---|---|---|
| 1 | The user name is `root from 198.51.100.7 port 22 ssh2` | The real address is the last one on the line |
| 2 | The *name of a certificate* holds the fake address. It comes after the real one, so now the last address is false | Refused. The line does not tell which one is real |
| 3 | A normal user ran `logger -t sshd "Accepted password for root from ..."` | Refused. journald recorded who really wrote it |

I tried all three against a real OpenSSH 9.6 server on a closed test network.

## Install and run

Needs Python 3.11 or newer. There are no runtime dependencies.

```bash
cd projects/03-loghunter
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

journalctl -t sshd -t sshd-session -o json | loghunter detect -    # best, see Limits
loghunter detect /var/log/auth.log                                 # /var/log/secure on Red Hat
loghunter detect /var/log/auth.log --config loghunter.toml         # with own limits
zcat /var/log/auth.log.2.gz | loghunter detect -                   # an old, packed log
```

Reading these logs usually needs root or the `adm` group. Every line may have its own format:

| Format | Example | Year and zone in the line |
|---|---|---|
| journald JSON | `journalctl -o json` | Yes |
| syslog with ISO time | `2026-01-01T00:00:02+05:00 web1 sshd[2144]: ...` | Yes |
| Classic syslog | `Jan  1 00:00:02 web1 sshd[2144]: ...` | **No** |

For classic lines, `--ends YYYY-MM-DD` says on which day the log ends (default: today), and
`--timezone NAME` says where the server is (default: the zone of this computer).

Every event has a kind:

| Kind | Meaning |
|---|---|
| `accepted` | A login |
| `partial` | One factor was right, such as the password, but a second one is still needed |
| `failed` | A wrong attempt. `count` is more than 1 if syslog folded equal lines into one |
| `invalid_user` | The name is unknown or not allowed. Logged once per connection, before the first attempt |

Events and alerts go to standard output, and the summary to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The whole log was understood. With `detect`: and there is no attack, or only from the allowlist |
| 1 | `detect` found an attack |
| 2 | Usage error, or a mistake in the settings |
| 3 | A part could not be read or trusted, or there was nothing from sshd |

Code 3 wins over code 1, because then the list of attacks may be too short. The attacks that
were found are still printed.

## How it works

1. **Read** (`reader.py`). One line at a time, as bytes.
2. **Split** (`records.py`). Each line becomes time, host, process and message. Lines from
   other programs are counted and skipped.
3. **Find the year** (`timestamps.py`). A classic line gets the newest year that does not
   put it in the future.
4. **Understand** (`sshd.py`). Patterns turn the message into a typed `Event`.
5. **Count.** Every line is an event, a skipped line or a bad line. Nothing disappears.
6. **Detect** (`detect.py`). Events are sorted by time and split by source. A `Window` moves
   over each list and keeps running totals, so an event costs the same in a quiet hour and in
   a flood. The first broken rule opens an `Alert`, and later events of the attack go into it.

The settings are read in `config.py`.

As a check, I attacked a real OpenSSH 9.6 server with rsyslog on a closed test network, with a
window of 1 minute. The attacker made 5 wrong guesses, waited 70 seconds, and then used the
right password. loghunter gave one critical alert. The version before this one did not see that
login. Spraying with six unknown names was `low`, an allowed backup job was only counted, and a
user who mistyped twice gave no alert.

## Security decisions

| Decision | Reason |
|---|---|
| The last address on the line counts, not the first | Everything before it can be a user name |
| A line with two possible addresses is refused | Blocking the wrong address helps the attacker. A guess is worse than no answer |
| With journald, a login result must come from uid 0 | Any local user can write to the log with the name `sshd` |
| The process id comes from `_PID`, not `SYSLOG_PID` | The sender chooses the second one |
| A message that starts like a login result but does not fit is an error | A new log format must not look like a quiet day |
| A log without any line from sshd gives exit code 3 | It is most likely the wrong file |
| The year is found for each line alone | If December after January meant "next year", one false line would move all lines after it |
| A login does not reset the count | An attacker with an own account could log in after every fourth guess and never be seen. I tried this on the real server |
| A login while an attack is going on is always reported | The attacker may slow down before the last guess, until the window is almost empty |
| Only wrong passwords keep an attack open, not logins | In an office somebody logs in every hour, and the attack would never end |
| The severity does not depend on the number of guesses | The attacker chooses this number. A loud attack without a chance must not hide a quiet one that worked |
| Attacks from the allowlist are counted in the summary | An allowed computer can be hacked too. Hiding is fine, hiding in silence is not |
| The allowlist is compared with the address, not with the /64 network | One allowed IPv6 address must not excuse its neighbours |
| `--config` must be given, no file is found automatically | An attacker could leave a file with their own address in a folder where an admin runs loghunter |
| Unknown settings and strange values are errors | With a misspelled `failurs = 3`, the owner would believe in a limit that does not exist |
| `0.0.0.0/0` and `192.0.2.10/24` are refused in the allowlist | The first one allows everybody. The second one does not say if one address or 256 are meant |
| An IPv6 source is a /64 network, not an address | One customer gets 2^64 addresses, enough for a new one for every guess |
| IPv4 addresses written as IPv6 are changed back first | `::ffff:0:0/96` is inside one /64, so the whole IPv4 internet would be one source |
| Events are sorted by time | A tool that only looks forward would empty its window at every line with a false time |
| All servers in a log are counted together | One guess on each of many servers is still an attack |
| Folded lines keep their `count` | `message repeated 5 times` hides five attempts |
| Messages over 2,048 characters are refused | sshd cannot write them, and one made on purpose kept the patterns busy for 2 seconds |
| Only a newline ends a line | Python's `splitlines()` also splits at characters that can be inside a message |
| Log text is printed only as JSON, and error messages never quote it | A user name can hold terminal codes that hide or fake output |

## Limits

- **An alert is a reason to look, not a proof.** A person who forgot a password and a backup
  script with an old one look the same as an attacker. Many people behind one address are one
  source, and while one of them is guessing, the logins of all others are in the alert too. Do
  not block addresses automatically because of these alerts.
- **A slow attacker is not seen.** 4 guesses for each of 4 accounts in 10 minutes stay below the
  limits. That is up to 16 guesses. Only if one is right, the login is an alert, and only after
  5 failures. An attacker who waits more than an hour before the right guess is not seen as
  logged in, only as guessing.
- **An attack from many addresses is not seen** if each address stays below the limits. The same
  is true for an attacker with many IPv6 networks.
- `password_spraying` means many accounts. The log cannot show if it was the same password.
- One alert is one source. If the same attacker comes from three addresses, there are three.
- **The allowlist is a blind spot.** A hacked computer on it is only a number in the summary.
  Who can write to the settings file can also hide an attack, so only its owner should.
- With `AuthenticationMethods password,publickey`, the alert stays `high` even if the attacker
  has the key too and gets in. The last step is then a key, and keys are not looked at.
- `detect` keeps all login events in memory to sort them. A log with a million failed logins
  (110 MB) took 13 seconds and 620 MB of memory. `events` needs only 17 MB for the same log.
- On a server that does not allow passwords there are no wrong passwords, so there are no alerts.
- **A text log can be forged.** In `auth.log`, a false line from `logger` looks the same as a
  real one. Only journald JSON shows who wrote it. Against root, neither helps.
- A normal sshd does not log everything. Wrong keys for an existing user are mostly missing,
  unless `sshd_config` has `LogLevel VERBOSE`.
- An attacker can make bad lines on purpose, and so cause exit code 3.
- A log without years must cover less than one year. With a wrong `--ends` or `--timezone`,
  the times are wrong and the tool cannot notice it.
- When summer time ends, one hour happens twice. Classic lines from it may be one hour off.
- With `UseDNS yes`, some lines have a host name in place of the address. They are bad lines.
- PAM messages are understood in English only. In other languages they are bad lines.
- `last message repeated 3 times`, from old syslog programs, does not say what was repeated.
  It is not counted.
- User names look as sshd wrote them, so `ü` is shown as `\303\274`.

## Tests

```bash
pytest
```

The logs in `tests/fixtures` are made up and use example addresses only. The same attack is
there in all three formats, and must give the same events. Other tests damage these lines in
3,000 random ways, and none may crash the reader. The detection is also tested against tricks:
new addresses, logins between the guesses, a break before the right guess, false times, lines in
a random order, and a flood of 100,000 wrong passwords in one minute.
