# honeytrap

A honeypot: a server that nobody should use. It has no real service and no real data, so everybody
who connects to it is worth a look. honeytrap records who came, and what they sent.

**In progress.** Today there are two traps: `http`, a false web server, and `silent`, an open port that
never answers. The trap for SSH is the next step in the [roadmap](../../ROADMAP.md). All traps use the
same core: the limits and the event log on this page.

```console
$ honeytrap run --log events.jsonl --http 8080 --tcp 2222
honeytrap: http trap on 127.0.0.1 port 8080
honeytrap: silent trap on 127.0.0.1 port 2222
```

## The HTTP trap

Programs that search for open servers often ask for `/.env`. In this file, web applications keep their
passwords. Here it exists, and the password in it is false:

```console
$ curl -s --interface 127.0.0.2 http://127.0.0.1:8080/.env | head -4
APP_ENV=production
DB_HOST=127.0.0.1
DB_DATABASE=shop
DB_USERNAME=shop
```

The fifth line is `DB_PASSWORD`. The client reads the file again, and the password is the same. Then another
address tries two passwords on the login page, and one more sends an attack. The log has all of it. The
last two values are the password that the client sent, and the false one that it got:

```console
$ jq -ac 'select(.event == "request") | [.source, .kind, .target, .status, .password, .bait]' events.jsonl
["127.0.0.2","env","/.env",200,null,"2426726babbf1219"]
["127.0.0.2","env","/.env",200,null,"2426726babbf1219"]
["127.0.0.3","login","/login",403,"wrong",null]
["127.0.0.3","login","/login",403,"2426726babbf1219",null]
["127.0.0.1","traversal","/cgi-bin/.%2e/.%2e/bin/sh",404,null,null]
```

In the fourth line, 127.0.0.3 sends the password that only 127.0.0.2 has seen. **Every address gets another
one**, so these two belong together. Nobody could see this from the addresses alone. A command that finds it:

```console
$ jq -sac '(map(select(.bait) | {(.bait): .source}) | add) as $given | .[]
    | select(.password | in($given)?) | {given_to: $given[.password], used_by: .source}' events.jsonl
{"given_to":"127.0.0.2","used_by":"127.0.0.3"}
```

**Nothing that a client sends is executed, opened, or sent back.** All answers are written in
`decoys.py`, and a request can only choose one of them. These pages exist: `/`, `/login`, `/admin`,
`/wp-login.php`, `/phpmyadmin`, `/manager/html`, `/robots.txt`, `/.git/HEAD`, `/.git/config` and `/.env`. All
others are a 404. A login always fails.

The `kind` says what a request wants. It is found with simple words in the address (`PROBES` in
`decoys.py`). It is only for the log, and it does not say if the attack would work:

| `kind` | Examples |
|---|---|
| `env` | `/.env`, `/api/.env.production` |
| `git` | `/.git/config`. With this folder, somebody can download the source code |
| `secrets` | `/.aws/credentials`, `/id_rsa`, `/wp-config.php` |
| `backup` | `/shop.sql`, `/site.zip`, `/index.php.old` |
| `traversal` | `/?file=../../etc/passwd`, also with the dots encoded once or twice |
| `exploit` | `/vendor/phpunit/eval-stdin.php`, `/cgi-bin/`, `/shell?cd+/tmp` |
| `wordpress` | `/wp-login.php`, `/xmlrpc.php` |
| `database` | `/phpmyadmin/`, `/adminer.php` |
| `tomcat` | `/manager/html`. It asks for a password with HTTP Basic |
| `router` | `/HNAP1`, `/boaform/admin/formLogin` |
| `server` | `/server-status`, `/actuator/env`, `/solr` |
| `login` | `/login`, `/admin`, `/signin` |
| `crawler` | `/robots.txt`, `/favicon.ico` |
| `proxy` | `CONNECT example.com:443`. The client wants to reach others through us |
| `home` | `/` |
| `other` | HTTP, but none of these |
| `malformed` | Not HTTP: TLS, Remote Desktop, or `GET` without a `/` |

## The silent trap

Many programs speak first, so even a port that says nothing learns a lot. In another run, I used
`curl`, `ssh`, a client that sends a false log line and codes for the terminal, and `nmap -sV`, which asks
"what are you?" in many languages. `nmap` tried 46 times. Some of the 49 results:

```console
$ jq -ac 'select(.event == "data") | .data[:60]' events.jsonl
"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n"
"root\n{\"event\": \"stopped\"}\n\u001b[2J\u00c2\u009b2J"
"GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n"
"\u0003\u0000\u0000*%\u00e0\u0000\u0000\u0000\u0000\u0000Cookie: mstshash=nmap\r\n\u0001\u0000\b\u0000\u0003\u0000\u0000\u0000"
"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom"
```

The first line tells the version and the system of the client. The second one is still one line, so
the false `stopped` event did not work. The others are a web server, Windows Remote Desktop and
telephony, all asked on the same port within minutes. No honest program does this.

**Read the log with `jq -a`.** Without `-a`, `jq` prints the byte `9b` as it is, and in some
terminals this begins a command. `jq -r` even prints the escape character.

## Install and run

Needs Python 3.11 or newer. I tested it on Linux. It should run on macOS too, but not on Windows.
There are no runtime dependencies.

```bash
cd projects/07-honeytrap
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

honeytrap run --log events.jsonl --http 8080 --tcp 2222     # stop it with Ctrl+C
curl http://127.0.0.1:8080/.env                             # in a second terminal
```

Only your own computer can reach it. To open it for others, use `--host` with an address of this
computer. **Do this only in a network where you are allowed to**, and only on a computer that has
nothing else on it. A container for this is a later step in the roadmap.

| Option | Default | Meaning |
|---|---|---|
| `--log FILE` | | Add the events to this file |
| `--http PORT` | | A port for the HTTP trap. Repeat it for more ports |
| `--tcp PORT` | | The same for the silent trap. At least one port is necessary |
| `--host ADDRESS` | 127.0.0.1 | An IPv4 or IPv6 address, not a name |
| `--max-connections N` | 200 | Clients at the same time |
| `--max-per-address N` | 10 | Of these, from one address |
| `--max-per-minute N` | 60 | New connections from one address |
| `--idle-seconds N` | 30 | End a client that sends nothing |
| `--max-seconds N` | 300 | End every client after this time |
| `--max-bytes N` | 16,384 | Read this much from a client |
| `--max-log-mb N` | 1,000 | Stop when the log has this size |

| Exit code | Meaning |
|---|---|
| 0 | Stopped with Ctrl+C or SIGTERM |
| 2 | Usage error |
| 3 | It could not start, or it stopped because an event could not be written |

## The event log

| Event | When | Fields |
|---|---|---|
| `started` | All ports are open | `version`, `listeners`, `limits` |
| `connect` | A client comes in | `source_port`, `trap`, `address`, `port` |
| `request` | The HTTP trap has a request, or the client left in the middle of it | See below |
| `data` | At the end of a client who sent something | `data` |
| `error` | A trap has a bug | `type`, `function`, `line` |
| `disconnect` | The client is gone | `reason`, `seconds`, `received` (bytes) |
| `status` | Every 60 seconds, also if nothing happens | The numbers below |
| `stopped` | The end | `reason`, and the numbers below |

`connect`, `request`, `data`, `error` and `disconnect` also have the `id` of the connection and the `source`.

A `request` has the `kind`, the `method`, the `target` (the address with everything after `?`), the
`agent` (the program, as it says itself), the `username` and `password` if there are any, the `bait` if
the false password was sent, and the `status` of the answer. `null` means that there was none. Each of
them is cut after 200 characters. This is only for a quick look: `data` always has every byte.

| `reason` | Who ended the connection |
|---|---|
| `client` | The client closed it |
| `lost` | The network, or a client that did not say goodbye. Port scanners do this |
| `idle`, `time`, `size` | A limit: no new byte, too long, too much |
| `server` | The trap was finished |
| `stopped`, `error` | The honeypot was stopped, or the trap has a bug |

`status` and `stopped` have the number of `open` clients, and what happened since the start:
`accepted`, `refused_full` (no free place), `refused_address` (too many open connections from one
address), `refused_rate` (too many in this minute), `accept_errors` and `trap_errors`.

If the log ends without `stopped`, the program crashed or somebody killed it.

In `data` and `request`, each character is one byte (latin-1), so nothing is lost. In Python,
`event["data"].encode("latin-1")` gives the bytes back.

## How it works

1. **Accept** (`server.py`). One task for each port waits for clients. `_admit` checks the three
   limits for connections. A client that is over a limit is closed at once, and only counted.
2. **Serve.** Every client has its own `asyncio` task. This is one program that takes turns, and not
   200 threads. A client that is slow holds only itself.
3. **Read** (`connection.py`). The trap gets a `Connection` and never the socket. `read()` checks the
   time and the size, and it raises `Ended` when the connection is over. So a new trap cannot
   forget a limit. The `Connection` also keeps every byte, and the server writes them at the end. So
   a trap cannot forget the evidence either, also if it has a bug.
4. **Understand** (`httptrap.py`). It waits for the end of the request and splits it into its parts.
   It writes the `request` first, and answers then.
5. **Answer** (`decoys.py`). `answer_for` looks for the page, and `classify` for the `kind`. These are
   two questions: what is there, and what did they want?
6. **Record** (`eventlog.py`). One event is one line of JSON, and it is written at once.
7. **Stop.** All tasks are in one `TaskGroup`. If the log fails, the task that notices it raises
   `LogFailed`, and the group cancels all others.

## An attacker against the honeypot

The limits are here because the client is an enemy. I tried these attacks on the running program:

| Attack | Result |
|---|---|
| One byte every half second, for ever (Slowloris) | Never idle, but ended by `--max-seconds`. What it sent is in the log |
| 100,000 bytes at once | The first 16,384 are read and recorded, then closed |
| 300 single bytes | One `data` event, not 300 |
| 2,000,000 connections in a minute from 4 addresses | 480 accepted, all others counted. 24 MB of memory. A quiet client in the middle of a flood was still ended after exactly 30 seconds |
| A new line, a false event and terminal codes in the data | Escaped, still one line |
| 200 clients who send 16,000 bytes and wait | 27 MB of memory. The next client is refused |
| `nmap -sV` | On the silent port, 46 connections, all recorded. On the HTTP port, `nmap` says: `nginx` |
| `hydra`, 8 guesses for the login page and 8 for `/manager/html` | All 16 are in the log, each one once. It found no valid one |
| 480,575 HTTP connections in 20 seconds from 4 addresses | 480 of them answered. 26 MB of memory. Somebody else got the page in less than 1 ms |
| 2,214 requests of the scripts `http-enum` and `http-git` of `nmap` | No error in the trap |
| 1 MB of `"`, `%`, `&` or `\` in one request, with a larger `--max-bytes` | Less than 0.2 seconds, and with the normal 16 KB less than 3 ms |

The flood showed that my first version was too weak. It limited only how many connections are open at
the same time. 4 clients with short connections wrote **250 MB of log in each second**, because an unusual
byte needs 6 characters in JSON (`\u0000`). The log was full after 4 seconds, and then the honeypot
stops. So there is now a limit for new connections in a minute. One address now needs more than 2.5
hours.

`nmap` showed the second mistake. At first, every address with `/admin` or `/login` in it had the login
page, to catch more passwords. `http-enum` found **323 admin folders**, and also Cisco, Citrix and
McAfee, all on one server. Nobody believes this. Now it finds 7 pages.

## Security decisions

| Decision | Reason |
|---|---|
| It listens on 127.0.0.1 if you do not say more | Nobody should open a honeypot to the world by accident |
| No log, no honeypot: it stops if an event cannot be written | It would only be an open port, and nobody would notice |
| The log has a maximum size, and old lines are never deleted | Or a flood could wash away the real attack, or fill the disk of the computer |
| The last 1,024 bytes are only for the `stopped` event | A full log can still say that it is full |
| It notices when somebody deletes the log | Linux keeps an open file without a name. Every write would work and be lost |
| Refused clients are counted, but not written | One line for each of them would help the flood. Their address is in the log already, because the limit is for addresses with other connections |
| An IPv6 network (/64) counts as one address | One customer has 2<sup>64</sup> addresses |
| All answers are fixed, and none has a part of the request in it | Or the honeypot could be used to attack others, for example with a link that runs a script |
| The false password is made with HMAC from the address of the client | It needs no memory, and a client that asks twice sees the same file. The key is random and new at each start |
| Everything unusual is a 404, and not a page that invites | See above. A trap that nobody believes catches nobody |
| The login page says `noindex` | A real person should not find it with a search engine, and try a real password |
| One request for each connection | Then there is no question where the second one begins. Whatever comes later is still in `data` |
| No `json.loads` and no XML parser for what a client sends | Thousands of brackets, or an entity that grows, must not be a problem here |
| It does not send a request for anybody | A real proxy would hide attackers behind this address |
| `data` is one event at the end | One event for each piece would make 200 bytes of log from 1 byte |
| It does not use the streams of `asyncio` | They read up to 256 KB from a client before I can count it |
| The accept loop gives the other tasks a turn, each time | `sock_accept()` does not wait if the next client is already there. In a flood, no timeout would end |
| An error in a trap ends one client, not the program | Whoever finds a bug must not get an off switch |
| `error` has the type and the place, not the message | The message can quote the attacker |
| No free file descriptors is a pause of a second, not the end | The same reason. And the program checks at the start if the system allows enough |
| The log has mode 0600 | Real people try real passwords on the wrong server |
| It warns if it runs as root | Then a bug in it would give the whole computer |

## Limits

- **It does not see a half-open scan** (`nmap -sS`). The system answers it, and no connection ever
  reaches the program. [netsentry](../06-netsentry) finds these scans in a recording.
- **Whoever has enough addresses can still stop it.** 20 addresses can take all 200 places. Then the
  honeypot sees nobody else, but `status` shows it. 100 addresses can fill 1,000 MB in 2 minutes, and
  an IPv6 customer with a /48 has 65,536 networks.
- **An attacker can find out that this is a honeypot.** The login page is the same at five addresses,
  `/.git` has only two files, and there is one answer for each connection. It is good enough for
  programs that try every server, but it does not fool a careful person.
- **The `kind` is a guess from the address.** An attack in a header, such as Log4Shell in the
  `User-Agent`, is in `data`, but its `kind` is `home` or `other`. A normal page called `/shelley` is an
  `exploit`.
- A body in chunks (`Transfer-Encoding: chunked`) is only in `data`. There, no login is found. The same
  is true for XML and for uploaded files.
- There is no HTTPS. A client that tries it gets a 400, and the first bytes are in the log.
- The log has passwords as they were typed. This is the purpose, and the reason for mode 0600.
- After a restart, the false passwords are other ones. The log still knows the old ones.
- The source is the last computer on the way. It can be a proxy, or a victim itself. It is not a proof
  of who did it.
- IP addresses are personal data in many countries. The legal notes are a later step.
- After a `kill -9` or a power cut, what the open clients have sent is lost. Their `connect` is there.
- The log is written by the same task that serves the clients. If the disk is slow, everybody waits.
- For a new log, stop the program, move the file and start again. If you only rename the file, it
  goes on in the old one.
- If the log had another mode before, it keeps it.
- One `--host` for all ports. For IPv4 and IPv6 together, start it twice, with two logs.

## Tests

```bash
pytest
```

The tests start the honeypot on 127.0.0.1 and attack it with normal sockets. They never leave the
computer. On Linux, all of 127.0.0.0/8 is the same computer, so one test can be clients from many
addresses. On macOS, these tests need more addresses on `lo0`.

I also broke the code in small ways, to see if a test notices. In the core, 205 of 222 are noticed, and
in the HTTP trap 349 of 360. The others are things such as a file that is not closed just before the
program ends, or a key of 33 bytes and not 32. No limit is among them.
