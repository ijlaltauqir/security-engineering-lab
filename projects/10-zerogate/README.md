# zerogate

A reverse proxy that stands in front of web programs, and asks everybody who he is. It is written in Go, with only the
standard library.

In many companies, who is inside of the network can open everything there. So one stolen laptop is enough for an
attacker. *Zero trust* means that the network is no proof of anything: each request must show who it is from, and somebody checks
if he may do this. zerogate is this somebody, for programs that have no login of their own.

**It is not finished.** Today, it is a proxy that is hard to trick, and it checks the token of each request. So it knows *who* somebody is. What is
missing are a login in the browser, and rules about who may do what. These are the [next steps](../../ROADMAP.md).

## Try it

You need Go 1.27 or newer, and a few terminals. In the first one, start a small program that answers with the request that it got. In the
second one, start a small *identity provider*. In a company, this is the place where people log in. This one is fake: it believes
everybody. In the third one, start the gate:

```console
$ cd projects/10-zerogate
$ go run ./cmd/echo
```

```console
$ go run ./cmd/fakeidp
```

```console
$ go run ./cmd/zerogate run --config examples/zerogate.json
zerogate: listening on http://127.0.0.1:8600
zerogate: wiki.example.com goes to http://127.0.0.1:9001
zerogate: shop.example.com goes to http://127.0.0.1:9002
zerogate: only with a token from http://127.0.0.1:9100 for zerogate
```

Without a token, nobody comes in. So we get one for Alice, and then she tries to be `admin`:

```console
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com'
zerogate: this needs a token (request X4MLGBT3FMZKF6SLGPS56KTFFQ)
$ token=$(curl -s http://127.0.0.1:9100/token -d user=alice)
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com' -H "Authorization: Bearer $token" \
    -H 'X-Forwarded-User: admin' -H 'X-Zerogate-User: admin'
GET /
Host: wiki.example.com
Accept: */*
User-Agent: curl/8.5.0
X-Forwarded-For: 127.0.0.1
X-Forwarded-Host: wiki.example.com
X-Forwarded-Proto: http
X-Zerogate-Request-Id: KXCCHPVUWJ42B6E4SOWQ6XSFDE
X-Zerogate-User: alice
```

The lies are gone. The last five lines are from the gate, and the program behind it can believe them. This program is called the *upstream*.

## How a token is checked

A token (JWT) has three parts, with a point between them: a header, the claims, and a signature. The first two are only base64, so everybody can read and write
them. Only the signature makes them true. The provider signs with its private key. The gate has only the public keys, from a page of the provider that is called *JWKS*. So the gate can
check tokens, but it can never make one.

| Attack | What the gate does |
|---|---|
| **No signature.** The header says `"alg": "none"`, and some libraries found this correct | Only the algorithms in the settings are good, and `none` cannot be one of them |
| **Key confusion.** The header says `HS256`. This is an algorithm with a password, and a bad library takes the public key as the password. But everybody knows the public key | Each key has one algorithm, and this comes from the key and not from the token. `HS256` does not exist here |
| **He brings his own key**, in `jwk`, or an address in `jku` | The gate does not read them. It only takes the keys from the address in the settings |
| **He uses a token for another program.** It is real, and it is from the right provider | `aud` must have our name in it, and `iss` must be our provider |
| **He uses an old token** | `exp` must be there, and not be over. The clocks may differ by 30 seconds |
| **He uses another paper with a good signature**, such as a `logout+jwt` | Only the types for a login are good |
| **His name is `admin` with a space at the end.** HTTP deletes the space, so the upstream sees `admin` | A name that changes in a header is refused. Also letters that only look like an `a` |
| **He writes `sub` twice**, so two programs see two names | This is an error, as in the settings |
| **He invents names of keys**, so that the gate asks the provider again and again | The gate asks only once in 10 seconds |

This is the first one. `part` makes base64 as it is in a token:

```console
$ part() { echo -n "$1" | basenc --base64url -w0 | tr -d =; }
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com' \
    -H "Authorization: Bearer $(part '{"alg":"none","kid":"key-1"}').$(part '{"sub":"admin"}')."
zerogate: the token is not valid (request 26KB2CW5NKEMRZ2BKAYGRWRMNN)
```

**The upstream does not get the token.** If it did, a hacked wiki could take the token of Alice, come back to the gate, and be Alice in the shop.

**Keys change**, and this is called *key rotation*. If a token names a key that the gate does not know, it asks the provider at once. So a new key works without a restart. But it also asks every 5 minutes, and
this is for the other direction: if a key was stolen, the provider takes it from its page, and no token will tell us this. If the provider does not answer, the old keys stay good for one hour, and then
nobody comes in (503). Without this end, who has the stolen key would only need to keep us away from the provider.

## What an attacker tries with the request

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
$ curl -s http://127.0.0.1:8600/ -H 'Host: shop.example.com' -H 'X_Zerogate_User: admin' \
    -H "Authorization: Bearer $token"
user: alice
```

## Settings

Everything has a default, but not `routes` and the first three of `tokens`. These are the values in [`examples/zerogate.json`](examples/zerogate.json):

| Name | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8600` | Address and port. Only addresses of this computer are possible, until there is TLS. Without it, everybody on the way could read the tokens |
| `tokens.issuer` | | The name of the provider, exactly as it is in its tokens (`iss`) |
| `tokens.audience` | | Our name at the provider (`aud`) |
| `tokens.keys_url` | | The page with the public keys. `http://` is only possible on this computer, because who changes the keys on the way can be everybody |
| `tokens.algorithms` | `["RS256", "ES256", "EdDSA"]` | More are not possible, but you can take some away |
| `tokens.refresh` | `5m` | So often, the gate looks if the keys have changed |
| `tokens.stale_after` | `1h` | If the provider does not answer for so long, nobody comes in |
| `without_login` | `false` | With `true`, and without `tokens`, everybody can come in |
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
zerogate: open.json: listen: "0.0.0.0:8600": zerogate has no TLS yet, so only 127.0.0.1 or [::1] is possible
$ ./zerogate run --config hmac.json
zerogate: hmac.json: tokens: algorithms[1]: "HS256" is not one of RS256, ES256, EdDSA
```

It is the same if somebody deletes `tokens`. A gate without a login must be a decision, and not an accident, so there is another word for it:

```console
$ ./zerogate run --config forgotten.json
zerogate: forgotten.json: tokens: issuer: it is missing. Without it, nobody can be checked
```

With Ctrl+C, the gate takes no new requests, and gives the open ones 8 seconds to finish. The exit code is 0, or 1 if some did not finish.

## Errors and the log

| Status | Meaning |
|---|---|
| 400 | The request or its body is damaged |
| 401 | There is no token, or it is not valid |
| 408 | The body came too slowly |
| 413, 431 | The body is too large, or the headers are |
| 421 | There is no service with this name |
| 501 | `CONNECT` and `TRACE` are not possible |
| 502 | The upstream does not work |
| 503 | The gate has no keys, so it can check nobody |
| 504 | The upstream needs too long |

The client gets only this and a number. The details are in the log, because there are addresses of our network in them, and because who tries false tokens should not learn what is still wrong. The upstream gets the same number, so
one request can be found in both logs:

```console
$ curl -s http://127.0.0.1:8600/ -H 'Host: shop.example.com' -H "Authorization: Bearer $token"
zerogate: the service does not work (request XK2KCU5YI7NB5IXY3XKNGHP6QL)
```

The log is JSON on the standard output, one line for each request. Here are some of them, made shorter with `jq`:

```console
$ jq -c 'select(.msg == "request") | [.level, .status, .host, .user, .problem]' gate.log
["WARN",401,"wiki.example.com","","there is no token"]
["WARN",200,"wiki.example.com","alice",""]
["WARN",401,"wiki.example.com","","the algorithm \"none\" is not allowed"]
["WARN",401,"wiki.example.com","","the token is for [\"shop\"]"]
["WARN",401,"wiki.example.com","","the token is over since 60 seconds"]
["WARN",421,"evil.example","","there is no service with this name"]
["INFO",200,"shop.example.com","bob",""]
["WARN",502,"shop.example.com","alice","dial tcp 127.0.0.1:9002: connect: connection refused"]
```

`user` is only there if the token was good. The second line is a warning although it worked, because Alice has sent a header that a client must not send. The names of such headers are in
`removed`. This is worth a look: a normal browser sends none of them. The values are not in the log, and also no tokens, no cookies, and not the part of the address after the `?`.

Each time that the gate gets the keys, there is also a line. Here, the provider has made a new key, and a token with it came before the 5 minutes were over:

```console
$ jq -c 'select(.msg == "keys") | [.level, .known, .problem]' gate.log
["INFO",["key-1"],null]
["INFO",["key-1","key-2"],null]
```

## How it works

| File | What is in it |
|---|---|
| [`cmd/zerogate/main.go`](cmd/zerogate/main.go) | Command, start and stop |
| [`internal/config/config.go`](internal/config/config.go) | Reads and checks the settings |
| [`internal/gate/gate.go`](internal/gate/gate.go) | The way of one request: check, clean, give on, write the log |
| [`internal/gate/identity.go`](internal/gate/identity.go) | Takes the token from the request, and answers who has no good one |
| [`internal/gate/headers.go`](internal/gate/headers.go) | The headers that a client must not send |
| [`internal/gate/body.go`](internal/gate/body.go) | Remembers if a problem is the fault of the client or of the upstream |
| [`internal/token/token.go`](internal/token/token.go) | Checks a token: header, signature, claims |
| [`internal/token/keys.go`](internal/token/keys.go) | Reads the public keys, and checks a signature with one of them |
| [`internal/token/source.go`](internal/token/source.go) | Gets the keys from the provider, and notices new and old ones |
| [`cmd/echo/main.go`](cmd/echo/main.go) | The small upstream for tests |
| [`cmd/fakeidp/main.go`](cmd/fakeidp/main.go), [`internal/fakeidp`](internal/fakeidp/fakeidp.go) | The fake provider for tests |

I did not write the part that reads and writes HTTP. This is `net/http` and `httputil.ReverseProxy` from Go, because small mistakes there are real attacks. My part is what they leave
open: most timeouts of `net/http` are off, and `ReverseProxy` gives on every `X-Remote-User` and every `Upgrade`.

The same with the tokens: RSA, ECDSA and Ed25519 are from the library of Go. Around them, there are about 500 lines of my own, and no package for JWT. Most of the famous mistakes are not in the mathematics, but in the
question who decides about algorithm and key. I wanted to have this in code that I can explain.

**An answer that breaks off must look broken.** The status `200` is already sent when the upstream crashes in the middle. So the gate closes the connection, and the client
sees that something is missing. A short answer that looks complete is worse than an error.

## Limits

- **There is no login in the browser yet.** Somebody else must get the token, and send it in each request. This works for programs, and not for people.
- **There are no rules yet.** Each user with a good token can open every service, and one token is good for all of them.
- **A stolen token works until it is over.** The gate cannot take it back, so the provider should make tokens for some minutes only.
- **A stolen key works for up to 5 minutes more** after the provider has deleted it, or for one hour if the gate cannot reach the provider.
- **A new key can need 10 seconds**, if the gate has just asked. An attacker who invents names of keys can cause this all the time. Good providers show a new key some time before they use it.
- **The upstream gets only `sub`.** At many providers this is a long number, and not a mail address. But it never changes, and a mail address can later belong to somebody else.
- **Not every provider fits.** Each key needs a name (`kid`). `RS512`, `PS256`, `ES384` and the new name `Ed25519` for `EdDSA` do not work, and there can be only one provider.
- **An upstream with its own login in `Authorization`** does not work together with tokens, because both need the same header.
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
The tests for the tokens make false ones on purpose. They also check the examples in the standards (RFC 7515 and RFC 8037), because a test with only my own signatures would have my own misunderstandings. Some of them
need one hour, but on a clock that jumps (`testing/synctest`).
