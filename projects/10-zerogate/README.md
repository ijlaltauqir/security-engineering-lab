# zerogate

A reverse proxy that stands in front of web programs, and will ask everybody who he is. It is written in Go, with only the
standard library.

In many companies, who is inside of the network can open everything there. So one stolen laptop is enough for an
attacker. *Zero trust* means that the network is no proof of anything: each request must show who it is from, and somebody checks
if he may do this. zerogate will be this somebody, for programs that have no login of their own.

**It is not finished.** Today, there is the core: a proxy that is hard to trick. It does not know users yet, so it only listens on
127.0.0.1. The [next steps](../../ROADMAP.md) are tokens, a login, and rules.

## Try it

You need Go 1.27 or newer. In the first terminal, start a small program that answers with the request that it got. In the
second one, start the gate in front of it:

```console
$ cd projects/10-zerogate
$ go run ./cmd/echo
```

```console
$ go run ./cmd/zerogate run --config examples/zerogate.json
zerogate: listening on http://127.0.0.1:8600
zerogate: wiki.example.com goes to http://127.0.0.1:9001
zerogate: shop.example.com goes to http://127.0.0.1:9002
zerogate: there is no login yet: everybody on this computer can use these services
```

Many programs believe the header `X-Forwarded-User`, because normally only a proxy sets it. So let us be `admin`. First directly, and
then through the gate:

```console
$ curl -s http://127.0.0.1:9001/ -H 'X-Forwarded-User: admin'
GET /
Host: 127.0.0.1:9001
Accept: */*
User-Agent: curl/8.5.0
X-Forwarded-User: admin
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com' -H 'X-Forwarded-User: admin'
GET /
Host: wiki.example.com
Accept: */*
User-Agent: curl/8.5.0
X-Forwarded-For: 127.0.0.1
X-Forwarded-Host: wiki.example.com
X-Forwarded-Proto: http
X-Zerogate-Request-Id: 33HSDCFUU6PGXUMERTN74D7THJ
```

The lie is gone. The last four lines are from the gate, and the program behind it can believe them. This program is called the *upstream*.

## What an attacker tries

| Attack | What the gate does |
|---|---|
| **He says who he is**, with `X-Forwarded-User`, `Remote-User`, `X-Real-IP` and others | It deletes these headers. The list is in [`headers.go`](internal/gate/headers.go), and you can add more names in the settings |
| **The same with `_`**: `X_Forwarded_User`. PHP, CGI and WSGI write all names with `_`, so for them it is the same header | It deletes every header with something else than letters, digits and `-` in its name |
| **He deletes what the gate says**, with `Connection: X-Zerogate-User`. This tells a proxy: this header is only for you, do not give it on | It deletes first, and sets its own headers after this |
| **He says it after the body.** A *trailer* is a header that comes last | It gives no trailers of a request to the upstream |
| **He opens a tunnel**, with `Upgrade: h2c`. After this, the proxy only copies bytes, and does not see the requests in them | It ignores `Upgrade`, so this stays a normal request. If the upstream wants to change the protocol, this is an error |
| **He hides a second request in the first one** (*request smuggling*), with two different lengths | `net/http` reads the request, and writes a new one with only one length |
| **He uses another name** in `Host`, to reach a service that is only for the inside, or to get false links into the mails of the upstream | Only names from the settings work. The upstream gets the name from the settings, and not the text of the client |
| **He is slow.** Many clients that never finish keep all places of a server (*Slowloris*) | Everything has a timeout: headers, body, answer, and also a client who does not read |
| **He sends too much** | Limits for the size and the number of headers, and for the body |

This is `X_Zerogate_User` with a small program in Python (`wsgiref`) as the upstream. It prints `HTTP_X_ZEROGATE_USER`, first directly, and then
through the gate:

```console
$ curl -s http://127.0.0.1:9002/ -H 'X_Zerogate_User: admin'
user: admin
$ curl -s http://127.0.0.1:8600/ -H 'Host: shop.example.com' -H 'X_Zerogate_User: admin'
user: None
```

## Settings

Everything but `routes` has a default. These are the values in [`examples/zerogate.json`](examples/zerogate.json):

| Name | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8600` | Address and port. Only addresses of this computer are possible, until there is a login |
| `routes` | | A list of a `host`, the public name, and its `upstream`, such as `http://127.0.0.1:9001` |
| `remove_headers` | `[]` | More headers that a client must not send, in small letters. `x-company-` stands for all names that begin like this |
| `limits.header_bytes` | `16384` | Size of all headers and the first line. `net/http` adds 4096 to this |
| `limits.header_count` | `100` | Number of headers |
| `limits.body_bytes` | `10485760` | Size of the body |
| `timeouts.header` | `5s` | The client must have sent all headers |
| `timeouts.connect` | `5s` | The upstream must have taken the connection, and also finished the handshake of TLS |
| `timeouts.answer` | `30s` | The upstream must have started with the answer |
| `timeouts.total` | `60s` | The whole request, from the headers to the last byte of the answer |
| `timeouts.idle` | `60s` | An open connection waits so long for the next request |

**A mistake in the settings is an error**, and the gate does not start (exit code 2). In Go, a timeout of 0 means "wait for ever". A name
that nobody knows would be ignored, and then the default counts, and nobody notices. So both are refused:

```console
$ go build ./cmd/zerogate
$ ./zerogate run --config typo.json
zerogate: typo.json: json: cannot unmarshal JSON string into Go config.Timeouts: unknown object member name "totl" within "/timeouts"
$ ./zerogate run --config zero.json
zerogate: zero.json: timeouts: total: 0s is not between 0 and 1h0m0s
$ ./zerogate run --config open.json
zerogate: open.json: listen: "0.0.0.0:8600": zerogate has no login yet, so only 127.0.0.1 or [::1] is possible
```

With Ctrl+C, the gate takes no new requests, and gives the open ones 8 seconds to finish. The exit code is 0, or 1 if some did not finish.

## Errors and the log

| Status | Meaning |
|---|---|
| 400 | The request or its body is damaged |
| 408 | The body came too slowly |
| 413, 431 | The body is too large, or the headers are |
| 421 | There is no service with this name |
| 501 | `CONNECT` and `TRACE` are not possible |
| 502 | The upstream does not work |
| 504 | The upstream needs too long |

The client gets only this and a number. The details are in the log, because there are addresses of our network in them. The upstream gets the same number, so
one request can be found in both logs:

```console
$ curl -s http://127.0.0.1:8600/ -H 'Host: shop.example.com'
zerogate: the service does not work (request DNLJOLZVAU3LP3FBLCUKPARG3K)
```

The log is JSON on the standard output, one line for each request. Here are four of them, made shorter with `jq`:

```console
$ jq -c '[.level, .status, .host, .removed, .problem]' gate.log
["WARN",200,"wiki.example.com",["X-Forwarded-User"],""]
["WARN",421,"evil.example",null,"there is no service with this name"]
["WARN",200,"shop.example.com",["X_zerogate_user"],""]
["WARN",502,"shop.example.com",null,"dial tcp 127.0.0.1:9002: connect: connection refused"]
```

`removed` has the names of the headers that a client must not send. This is worth a look: a normal browser sends none of them. The values are not in the log, and also no
cookies, and not the part of the address after the `?`, because there are often tokens in them.

## How it works

| File | What is in it |
|---|---|
| [`cmd/zerogate/main.go`](cmd/zerogate/main.go) | Command, start and stop |
| [`internal/config/config.go`](internal/config/config.go) | Reads and checks the settings |
| [`internal/gate/gate.go`](internal/gate/gate.go) | The way of one request: check, clean, give on, write the log |
| [`internal/gate/headers.go`](internal/gate/headers.go) | The headers that a client must not send |
| [`internal/gate/body.go`](internal/gate/body.go) | Remembers if a problem is the fault of the client or of the upstream |
| [`cmd/echo/main.go`](cmd/echo/main.go) | The small upstream for tests |

I did not write the part that reads and writes HTTP. This is `net/http` and `httputil.ReverseProxy` from Go, because small mistakes there are real attacks. My part is what they leave
open: most timeouts of `net/http` are off, and `ReverseProxy` gives on every `X-Remote-User` and every `Upgrade`.

**An answer that breaks off must look broken.** The status `200` is already sent when the upstream crashes in the middle. So the gate closes the connection, and the client
sees that something is missing. A short answer that looks complete is worse than an error.

## Limits

- **There is no login yet.** Everybody who reaches the gate reaches the upstream.
- **There is no TLS between the client and the gate yet.** This comes with the certificates. To an upstream, `https://` works, and its certificate is checked. `http://` to another computer is
  not encrypted, and the gate gives no warning.
- **Who reaches the upstream directly does not meet the gate.** The upstream should only listen on 127.0.0.1, or only take connections from the gate.
- **The list of headers is a list of what I know.** If your program believes another name, write it into `remove_headers`.
- **WebSocket does not work**, because it needs `Upgrade`. A tunnel would also have no timeout, and nobody would check what goes through it.
- **A download that needs longer than `total` breaks off.** One clock for everything is simple, but it is not right for large files.
- **The number of connections has no limit**, and one client can use all of them. This comes with the task about rate limits.
- **The path goes on as it is**, also with `..` and `%2F`. Today, nothing depends on it. The rules will need one clear path.
- **A part of the query can disappear.** `ReverseProxy` deletes parameters that are not correct, such as `a=%zz` or `a=1;b=2`, because two programs could understand them differently.
- **Some attacks are not in the log.** `net/http` refuses a damaged request (400) or too many headers (431) before the gate sees it.

## Tests

```bash
../../scripts/check.sh 10-zerogate      # gofmt, go vet, and go test -race
```

The tests speak to a real gate on a port of this computer, with bytes and not with the HTTP client of Go, because this one refuses to send what an attacker sends. They need no internet.
