# loghunter

Reads the log of an SSH server and finds attacks in it.

**In progress.** Today it turns log lines into clean events, and it refuses lines that it
cannot trust. Finding brute force and password spraying in these events is the next step in
the [roadmap](../../ROADMAP.md).

```console
$ cd tests/fixtures
$ loghunter events auth.log --ends 2026-01-01 --timezone Asia/Karachi
...
{"line": 8, "time": "2025-12-31T19:00:02+00:00", "host": "web1", "pid": 2144, "kind": "failed", "user": "root", "valid_user": true, "address": "203.0.113.7", "port": 40120, "method": "password", "count": 1}
{"line": 9, "time": "2025-12-31T19:00:09+00:00", "host": "web1", "pid": 2144, "kind": "failed", "user": "root", "valid_user": true, "address": "203.0.113.7", "port": 40120, "method": "password", "count": 2}
{"line": 12, "time": "2025-12-31T19:01:15+00:00", "host": "web1", "pid": 2150, "kind": "accepted", "user": "root", "valid_user": true, "address": "203.0.113.7", "port": 40188, "method": "password", "count": 1}
loghunter: lines 12, login events 6, other from sshd 4, other programs 2, bad 0
```

Three wrong passwords for `root`, and then the right one. That is what the next step will
look for.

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

journalctl -t sshd -t sshd-session -o json | loghunter events -    # best, see Limits
loghunter events /var/log/auth.log                                 # /var/log/secure on Red Hat
zcat /var/log/auth.log.2.gz | loghunter events -                   # an old, packed log
```

Reading these logs usually needs root or the `adm` group. Every line may have its own format:

| Format | Example | Year and zone in the line |
|---|---|---|
| journald JSON | `journalctl -o json` | Yes |
| syslog with ISO time | `2026-01-01T00:00:02+05:00 web1 sshd[2144]: ...` | Yes |
| Classic syslog | `Jan  1 00:00:02 web1 sshd[2144]: ...` | **No** |

For classic lines, `--ends YYYY-MM-DD` says on which day the log ends (default: today), and
`--timezone NAME` says where the server is (default: the zone of this computer).

| Kind | Meaning |
|---|---|
| `accepted` | A login |
| `partial` | One factor was right, such as the password, but a second one is still needed |
| `failed` | A wrong attempt. `count` is more than 1 if syslog folded equal lines into one |
| `invalid_user` | The name is unknown or not allowed. Logged once per connection, before the first attempt |

Events go to standard output and the summary to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The whole log was understood |
| 2 | Usage error |
| 3 | A part could not be read or trusted, or there was nothing from sshd |

Code 1 is kept for "attack found".

## How it works

1. **Read** (`reader.py`). One line at a time, as bytes. A log with a million lines (103 MB)
   took 13 seconds and 17 MB of memory.
2. **Split** (`records.py`). Each line becomes time, host, process and message. Lines from
   other programs are counted and skipped.
3. **Find the year** (`timestamps.py`). A classic line gets the newest year that does not
   put it in the future.
4. **Understand** (`sshd.py`). Patterns turn the message into a typed `Event`.
5. **Count.** Every line is an event, a skipped line or a bad line. Nothing disappears.

As a check, I sent 24 wrong passwords and 2 good logins to a real server. loghunter found
exactly these in the journal, with the right addresses.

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
| Folded lines keep their `count` | `message repeated 5 times` hides five attempts |
| Messages over 2,048 characters are refused | sshd cannot write them, and one made on purpose kept the patterns busy for 2 seconds |
| Only a newline ends a line | Python's `splitlines()` also splits at characters that can be inside a message |
| Log text is printed only as JSON, and error messages never quote it | A user name can hold terminal codes that hide or fake output |

## Limits

- **It does not detect attacks yet.** It only prepares the events.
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
3,000 random ways, and none may crash the reader.
