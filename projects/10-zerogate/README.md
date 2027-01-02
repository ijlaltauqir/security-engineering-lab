# zerogate

A reverse proxy that stands in front of web programs, and asks everybody who he is. It is written in Go, with only the
standard library.

In many companies, who is inside of the network can open everything there. So one stolen laptop is enough for an
attacker. *Zero trust* means that the network is no proof of anything: each request must show who it is from, and somebody checks
if he may do this. zerogate is this somebody, for programs that have no login of their own.

It is a proxy that is hard to trick. A program must send a token with each request, and a person logs in with the browser. So the gate knows *who* somebody
is, and it has rules about who may do what. What no rule allows is forbidden. It speaks TLS, and both the computers of the clients and the programs behind it can show a certificate (*mTLS*). One client cannot take
everything for himself, and one broken service does not stop the others. It writes down who did what, and nobody can change this later without being noticed. It also runs in a [container](#in-a-container) that has nothing in it but the gate.

[THREATS.md](THREATS.md) is the list of all attacks that I have thought about: what stops each of them, which test shows this, and what is left.

## Try it

You need Go 1.27 or newer, and a few terminals. In the first one, start a small program that answers with the request that it got. In the
second one, start a small *identity provider*. In a company, this is the place where people log in. This one is fake: it has no passwords, and believes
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
zerogate: wiki.localhost goes to http://127.0.0.1:9001
zerogate: shop.localhost goes to http://127.0.0.1:9002
zerogate: only with a token from http://127.0.0.1:9100 for zerogate
zerogate: or with a browser and a login at http://127.0.0.1:9100/authorize, good for 1h0m0s
zerogate: what none of the 6 rules allows is forbidden
zerogate: a user can send 3000 requests in a minute, and all strangers at one address 300
```

Now open <http://wiki.localhost:8600/page> in a browser. You land at the provider. Say that you are `alice` from the group `staff`, and you are back at the page that you wanted to see. The last line of it is `X-Zerogate-User: alice`.
At <http://wiki.localhost:8600/admin>, you may not come in. To log out, open <http://wiki.localhost:8600/.zerogate/logout>.

A program has no browser, so it needs a token. Without one, it does not come in. So we get one for Alice, and then she tries to be `admin`:

```console
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com'
zerogate: this needs a token (request C7PN3M47ROSA6GRX67VNQBPAMJ)
$ token=$(curl -s http://127.0.0.1:9100/token -d user=alice -d groups=staff)
$ curl -s http://127.0.0.1:8600/ -H 'Host: wiki.example.com' -H "Authorization: Bearer $token" \
    -H 'X-Forwarded-User: admin' -H 'X-Zerogate-User: admin'
GET /
Host: wiki.example.com
Accept: */*
User-Agent: curl/8.5.0
X-Forwarded-For: 127.0.0.1
X-Forwarded-Host: wiki.example.com
X-Forwarded-Proto: http
X-Zerogate-Request-Id: G6YZT3IGUMEJ4DY425HI2DC3DC
X-Zerogate-User: alice
```

The lies are gone. The last five lines are from the gate, and the program behind it can believe them. This program is called the *upstream*.

## Who may do what

The rules are in the settings, at `policy`. These are three of the six in [`examples/zerogate.json`](examples/zerogate.json):

```json
{"name": "nobody else sees admin pages", "effect": "deny",
 "users": ["*"], "hosts": ["*"], "paths": ["/admin"]},
{"name": "contractors only read", "effect": "deny",
 "groups": ["contractors"], "hosts": ["*"], "methods": ["POST", "PUT", "PATCH", "DELETE"]},
{"name": "staff uses the shop at work", "effect": "allow",
 "groups": ["staff"], "hosts": ["shop.example.com", "shop.localhost"],
 "days": ["mon", "tue", "wed", "thu", "fri"], "hours": "08:00-18:00"}
```

For each request, also in the same session, the gate goes through the list from top to bottom. **The first rule that fits decides.** If none fits, the answer is no (*default deny*). A rule fits if all of its conditions are true, and in a list,
one entry is enough. So the order is important, as in a firewall. The example begins with the admins, then `/admin` is closed for everybody else, and only then comes what the staff may do.

| Name | Meaning |
|---|---|
| `name`, `effect` | The name for the log, and `allow` or `deny` |
| `users` or `groups` | One of them must be there. `["*"]` in `users` is everybody who has logged in |
| `hosts` | This must be there too. `["*"]` stands for all services |
| `paths` | `/admin` stands for `/admin` and everything below it, such as `/admin/users`, but not for `/administrator` |
| `methods` | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. With `GET` alone, `HEAD` is not allowed |
| `days`, `hours` | In the time zone from `policy.time_zone`. At `18:00`, it is over. For a night, take two rules |
| `networks` | Such as `192.0.2.0/24`. This is the address of the connection, and never one from a header |
| `devices` | The names in the certificates of the clients, such as `laptop-7`, see [below](#certificates-on-both-sides). `["*"]` is every device with a good certificate. Only possible with `allow` |

Here is Carol, who is from the staff, but also a contractor, and then an admin. The admins may only come from one address, and `--interface` takes another one:

```console
$ get() { token=$(curl -s http://127.0.0.1:9100/token -d user=$1 -d "groups=$2"); }
$ ask() { curl -s --path-as-is -H 'Host: wiki.example.com' -H "Authorization: Bearer $token" "$@"; }
$ get carol 'staff contractors'
$ ask http://127.0.0.1:8600/save | head -1
GET /save
$ ask http://127.0.0.1:8600/save -d x=1
zerogate: you may not do this (request SIJAJKFH2SZJJ7OYCT6KV7CVG6)
$ get root admins
$ ask http://127.0.0.1:8600/admin | head -1
GET /admin
$ ask http://127.0.0.1:8600/admin --interface 127.0.0.2
zerogate: you may not do this (request YI4QZISHUCZ7UWHDFN4GGADIRI)
```

The client does not learn which rule it was. The log says it:

```console
$ jq -c 'select(.msg == "request") | [.status, .user, .method, .path, .rule, .problem]' gate.log
[200,"carol","GET","/save","staff uses the wiki",""]
[403,"carol","POST","/save","contractors only read","the rule \"contractors only read\" forbids this"]
[200,"root","GET","/admin","admins from the admin computer",""]
[403,"root","GET","/admin","nobody else sees admin pages","the rule \"nobody else sees admin pages\" forbids this"]
```

### Two programs, one path

The gate reads a path, and then the upstream reads it again. If they understand it differently, the rules were asked about the wrong page. Alice may see everything in `/help`, so she asks for `/help/..;/admin`.
For Tomcat, this is the page `/admin`, because it deletes `;` and what comes after it. So the gate refuses each path that could have two meanings (400), and does not try to repair it:

| In the path | The problem |
|---|---|
| `/../`, `/./`, also as `%2e%2e` | Many programs go one folder up |
| `//` | Some programs make one `/` of it |
| `%2F` and `\` or `%5C` | For some programs, this is the same as `/` |
| `;` | Java programs delete the part behind it |
| `%2561` | After one time it is `%61`, and after two times it is `a` |
| A zero, a line break, bytes that are no UTF-8 | In C, a zero is the end of the text |
| No `/` at the beginning | With `GET http:admin/users`, the path was empty for the gate, and the upstream got `GET admin/users` |

I tried this with real programs: Express 5, Tomcat 10.1 and nginx 1.24. There was one rule that forbids `/admin`, and Alice sent 7231 strange paths. In the second column, I had switched these checks off in a copy:

| Upstream | Paths that opened an admin page without the checks | With them |
|---|---|---|
| Express | 2 (`/ADMIN`, `/ADMIN/`) | 0 |
| Tomcat | 231 | 0 |
| nginx | 488 | 24, all of them like `/admin.x`, see the [limits](#limits) |

The two of Express have another reason. For this program, large and small letters are the same. The gate cannot know this. So `allow` is strict and `deny` is not: a permission for `/docs` is not good for `/DOCS`, but if `/admin` is forbidden,
`/ADMIN` is forbidden too.

It is the same with the groups. If a token says nothing about them, we do not know if Alice is a contractor. So she gets nothing that needs a group, and what is forbidden for a group is also forbidden for her. Microsoft, for example, leaves the list out
if somebody is in more than 200 groups. An unknown method like `post` or `FOO` is refused as well, because some programs take it for `POST` or `GET`.

### Test the rules

A mistake in a rule is a hole that nobody sees. So there is a command that asks the rules about requests from a file, and compares the answers with what you want. It starts no gate, and it does not need the password for the provider, so it also works in
CI. What is in `usual` counts for each test that does not say something else:

```json
{
  "usual": {"groups": [], "host": "wiki.example.com", "method": "GET", "path": "/",
            "from": "127.0.0.1", "at": "2027-01-04T10:00:00+05:00"},
  "tests": [
    {"want": "allow", "user": "alice", "groups": ["staff"]},
    {"want": "deny", "user": "alice", "groups": ["staff"], "path": "/help/..;/admin"}
  ]
}
```

```console
$ go build ./cmd/zerogate
$ ./zerogate test-policy --config examples/zerogate.json --tests examples/policy-tests.json 2>&1 | sed -n '1,4p; $p'
ok     allow  alice GET wiki.example.com/: the rule "staff uses the wiki" allows this
ok     allow  alice POST wiki.example.com/save: the rule "staff uses the wiki" allows this
ok     allow  alice GET wiki.example.com/administrator: the rule "staff uses the wiki" allows this
ok     deny   alice GET wiki.example.com/admin: the rule "nobody else sees admin pages" forbids this
zerogate: the rules do what the tests want
```

In `order.json`, somebody has moved the rule for the staff to the top, because it is used most. Now the two rules with `deny` come too late:

```console
$ ./zerogate test-policy --config order.json --tests examples/policy-tests.json | grep WRONG
zerogate: problems: 5
WRONG  allow  alice GET wiki.example.com/admin: the rule "staff uses the wiki" allows this
WRONG  allow  alice GET wiki.example.com/Admin/users: the rule "staff uses the wiki" allows this
WRONG  allow  alice GET wiki.example.com/%61dmin/: the rule "staff uses the wiki" allows this
WRONG  allow  carol POST wiki.example.com/save: the rule "staff uses the wiki" allows this
WRONG  the rule "contractors only read" decides in no test
```

Each rule must decide in at least one test. So the command also finds a rule that can never do something, because another one always comes first, or because there is a wrong name in it. The exit code is 0 if everything is right, 1 if
something is wrong, and 2 if it could not test.

## Certificates on both sides

With normal TLS, only the server shows a certificate. With *mTLS*, the client shows one too. The gate is in the middle, so it has two such connections:

```
            shows gate.pem                    shows gate-to-upstream.pem
  client  <---------------->  zerogate  <------------------------------->  upstream
            shows laptop-7.pem                shows wiki.pem
            (optional)
```

| Connection | What it is good for |
|---|---|
| Client to gate | A password or a cookie can be stolen and used on another computer. But the private key of a laptop never goes over the network. So a rule can say: admins only come in with *their laptop* |
| Gate to upstream | The gate knows that it is the right program. And the upstream knows that it is the gate. Without this, who reaches the upstream directly can write `X-Zerogate-User: admin` himself |

A certificate says something about the computer, and not about the person. So everybody still needs a token or a login.

To try this, we need some certificates. `fakeca` makes them, and throws the keys of its CAs away. This time, the upstream only takes connections from the gate:

```console
$ go run ./cmd/fakeca
fakeca: the certificates are in demo-certs
$ go run ./cmd/echo --listen 127.0.0.1:9443 --cert demo-certs/wiki.pem --key demo-certs/wiki.key \
    --client-ca demo-certs/internal-ca.pem
```

```console
$ go run ./cmd/fakeidp
```

```console
$ go run ./cmd/zerogate run --config examples/zerogate-tls.json
zerogate: listening on https://127.0.0.1:8443
zerogate: wiki.example.com goes to https://127.0.0.1:9443
zerogate: wiki.localhost goes to https://127.0.0.1:9443
zerogate: a device can show a certificate from demo-certs/device-ca.pem, and some rules want one
zerogate: only with a token from http://127.0.0.1:9100 for zerogate
zerogate: or with a browser and a login at http://127.0.0.1:9100/authorize, good for 1h0m0s
zerogate: what none of the 4 rules allows is forbidden
zerogate: a user can send 3000 requests in a minute, and all strangers at one address 300
```

In this example, the staff can read `/help` from everywhere, but needs a computer of the company for the rest. `/admin` is only for an admin with `laptop-7`. The last certificate also says `laptop-7`, but somebody else has signed it:

```console
$ get() { token=$(curl -s http://127.0.0.1:9100/token -d user=$1 -d "groups=$2"); }
$ ask() { curl -sS --cacert demo-certs/public-ca.pem --connect-to ::127.0.0.1: -H "Authorization: Bearer $token" "$@"; }
$ laptop() { echo "--cert demo-certs/$1.pem --key demo-certs/$1.key"; }
$ get alice staff
$ ask https://wiki.example.com:8443/help | head -1
GET /help
$ ask https://wiki.example.com:8443/
zerogate: you may not do this (request Q6UEPSGSXPV6WQZV5N6LSTIIKO)
$ ask https://wiki.example.com:8443/ $(laptop laptop-8) | head -1
GET /
$ get root admins
$ ask https://wiki.example.com:8443/admin $(laptop laptop-7) | head -1
GET /admin
$ ask https://wiki.example.com:8443/admin $(laptop laptop-8)
zerogate: you may not do this (request YRCBZGB6IAKMZDVEC3IPQFWNJS)
$ ask https://wiki.example.com:8443/admin $(laptop false-laptop-7)
curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A000418:SSL routines::tlsv1 alert unknown ca, errno 0
```

And these go around the gate, directly to the upstream. The first one has no certificate, and the second one has a good one, but only for the gate:

```console
$ curl -sS --cacert demo-certs/internal-ca.pem https://127.0.0.1:9443/
curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0
$ curl -sS --cacert demo-certs/internal-ca.pem $(laptop laptop-7) https://127.0.0.1:9443/
curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A000418:SSL routines::tlsv1 alert unknown ca, errno 0
```

This only works because there are **three CAs**, and each one answers another question: is this the right gate, is this a computer of our company, and is this a program of ours? If one CA did everything, the certificate of a laptop would also be
good at the upstream.

| Trap | What the gate does |
|---|---|
| **No CA means all CAs.** If a program in Go forgets to say which CA is good for the clients, it takes all CAs of the computer. Everybody can get a certificate from one of these | It only asks for a certificate if there is a `client_ca`, and refuses each certificate if there is none |
| **`client_ca` is there, but nothing uses it.** This looks safe, and everybody still comes in without a certificate | This is an error at the start. It needs `require_client_certificate`, or a rule with `devices` |
| **A rule forbids the stolen `laptop-7`.** The thief does not show the certificate, and the rule does not fit | `devices` is only possible with `allow` |
| **A connection is open for hours.** The certificate was good at the beginning, but now it is over, or the company does not believe its CA any more | The certificate is checked for each request, and not only at the beginning. This needs less than 0.1 ms |
| **One damaged certificate in the file with the CAs.** The function of Go for this takes the good ones, and says nothing about the other | This is an error |
| **A client says one name to TLS, and another one in `Host`.** In some proxies, this is a way around a service that wants a certificate | The rules for certificates are the same for all services, and the decision only looks at `Host` |

### New certificates without a restart

A certificate is often only good for some weeks. The gate reads the files every 10 seconds, and takes what is new. Open connections of clients stay open. To the upstreams, it makes new ones, because the old ones began with the old certificate.

Here, somebody copies a new certificate, and its key a moment later. In between, they do not fit to each other, so the gate keeps the old ones:

```console
$ serial() { openssl s_client -connect 127.0.0.1:8443 < /dev/null 2> /dev/null | openssl x509 -noout -serial; }
$ serial
serial=07ACA9C742DB7C1DF5E8AD1722E146366A5A5B53
$ go run ./cmd/fakeca --folder demo-certs/new
fakeca: the certificates are in demo-certs/new
$ cp demo-certs/new/gate.pem demo-certs/; sleep 11; serial
serial=07ACA9C742DB7C1DF5E8AD1722E146366A5A5B53
$ cp demo-certs/new/gate.key demo-certs/; sleep 11; serial
serial=77047AC392F44A002F2D0183C71B3D5EBC92DB89
$ jq -c 'select(.msg == "certificates") | [.level, .certificate, .until, .problem]' gate.log
["INFO","demo-certs/gate.pem","2027-01-31T13:58:39Z",null]
["INFO","demo-certs/gate-to-upstream.pem","2027-01-31T13:58:39Z",null]
["WARN",null,null,"demo-certs/gate.pem and demo-certs/gate.key: tls: private key does not match public key. The old ones stay"]
["INFO","demo-certs/gate.pem","2027-01-31T13:58:42Z",null]
```

If the certificate of the gate is over and nobody has made a new one, this is also in the log.

## Nobody can take everything

Alice may use the wiki. But what if her program has a mistake, and asks a thousand times in a second? Or somebody has stolen her token, and copies all pages with it? So the gate counts:

| What | For a user | For a stranger | Stops |
|---|---|---|---|
| Requests in a minute | 3000 | 300 | A flood. Copying everything or trying out many things is still possible, but slower |
| ...at once, after a quiet time | 500 | 100 | The same. But a page with many pictures must work |
| Waiting for an answer at the same time | 50 | 50 | A few requests that never end. They also take everything, and no number per minute finds them |
| Open connections of one address | 500 | 500 | Clients that connect and say nothing. They never become a request |

Here, Alice asks 2000 times, always 200 requests together. In between, Bob asks once, and does not notice anything. `get` and `ask` are from [above](#who-may-do-what):

```console
$ get alice staff
$ ask -Z --parallel-max 200 -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8600/[1-2000]' > codes.txt &
$ sleep 2; get bob staff; ask http://127.0.0.1:8600/ -w '%{time_total} s\n' | sed -n '1p;$p'
GET /
0.000663 s
$ wait; sort codes.txt | uniq -c
    800 200
   1200 429
$ jq -c 'select(.status == 429) | [.user, .problem]' gate.log
["alice","this client has too many open at the same time"]
```

**For whom does a request count?** This question is more important than the numbers:

- **A user is his name**, from a good token or session. So Alice gets no more with a second computer or a new token. A limit for each address would be worth nothing against somebody with a thousand computers, and it would stop a whole office behind one address.
- **For a stranger, there is only his address.** Everything that he says could be a lie: a token that is not good, `X-Forwarded-For`, or another `Host`. With IPv6, the first half of the address counts (`/64`), because everybody has 2<sup>64</sup> addresses in it.
- **Strangers have their own limit.** If one of them sends too much, nobody from this address can log in for a moment. But Bob has a good token already, so he does not notice it:

  ```console
  $ curl -si -H 'Host: wiki.example.com' 'http://127.0.0.1:8600/[1-101]' | grep -E '^HTTP|^Retry' | uniq -c
      100 HTTP/1.1 401 Unauthorized
        1 HTTP/1.1 429 Too Many Requests
        1 Retry-After: 1
  $ ask http://127.0.0.1:8600/ | head -1
  GET /
  ```
- **Everything counts**, also what is forbidden. Otherwise, a user could try all addresses as fast as he likes. And for each false code of a login, the gate asks the provider. Without a limit, an attacker could flood the provider through the gate.

It is a *token bucket*: a bucket with 500 tokens, each request takes one, and 50 new ones come in each second. I wrote it in another way, which does the same (*GCRA*): each request costs 20 ms of time, and nobody can owe more than 10 s. So there is only one number for
each client, and after 10 s without a request, the gate can forget him, because he owes nothing. This is important, because an attacker with many addresses could fill the memory.

**The answer 429 comes one second late**, on purpose. With HTTP/1.1, a connection cannot ask again before it has the answer. I measured why this is important, for 15 seconds on a computer with 2 CPUs. Mallory sends as much as he can with 200 connections, and Bob sends a normal request every 25 ms:

| | Mallory gets | Refused in a second | Bob waits (half of his requests / the slowest 1%) |
|---|---|---|---|
| Nobody floods | | | 0.7 ms / 1 ms |
| No limits | 89,149 | 0 | 30 ms / 73 ms |
| Limits, and a fast "no" | 1,250 | 14,400 | 32 ms / 72 ms |
| Limits, and a slow "no" | 1,207 | 200 | 0.7 ms / 5.5 ms |

With a fast "no", the wiki is safe, but Bob does not notice any difference: the gate now works all the time to say no.

Also the log has a limit. In the flood above, there is one line about Alice, and not 1200. Otherwise, a flood would fill the disk.

### A service that does not answer

If the wiki hangs, each request to it waits for 30 seconds. All of them together can take all connections of the gate, and then the shop is gone too, although it is fine. So there is a *circuit breaker* for each service:

```
              3 different users got no answer
     closed ------------------------------------>  open: 503 at once, for 10 s
   (all can ask) <------------------------------  then 3 users can try, each one time
                   one of them got an answer
```

Most breakers count *requests* without an answer, and this is a gift for an attacker. Somewhere, there is a page that is always too slow. Mallory opens it five times, and the wiki is closed for everybody. So this breaker counts *different users*. I stop the wiki with
`kill -STOP`, so it still takes connections, but never answers. To be faster, `answer` is 2 seconds here:

```console
$ visit() { get $1 staff; ask -o /dev/null -w "$1: %{http_code} after %{time_total} s\n" http://127.0.0.1:8600/; }
$ pkill -STOP echo
$ for user in mallory mallory mallory alice bob carol; do visit $user; done
mallory: 504 after 2.001239 s
mallory: 504 after 2.002103 s
mallory: 504 after 2.001121 s
alice: 504 after 2.001148 s
bob: 504 after 2.001145 s
carol: 503 after 0.000423 s
$ pkill -CONT echo; visit carol; sleep 10; visit carol
carol: 503 after 0.000435 s
carol: 200 after 0.001222 s
```

Mallory has tried three times, and this counts only once. And when the breaker is open, he has only one chance in each pause, like everybody else. If he could take all of them with his slow page, he could keep it open.

Any answer is good for the breaker, also a `500`. It shows that the program works, and one broken page is no reason to close all others. If there is only one user, the breaker never opens. But then he can only hurt himself: he has his 50 requests, and not more.

## Who did what

After an attack, everybody asks the same: what did he see, and when did it begin? The answer is in the log. An attacker knows this too, so he changes the log. With `audit` in the settings, the gate also writes each line into a file where such a change is visible
later (*tamper-evident*). First, this file needs a key, and there are some more settings:

```console
$ ./zerogate new-log --key audit.key --state audit.state
zerogate: audit.state is for the gate
zerogate: audit.key is for you. Bring it to another computer, because who has it can write a false log
$ jq '.audit = {log: "audit.log", state: "audit.state"} | .metrics = {listen: "127.0.0.1:8601"}' \
    examples/zerogate.json > mine.json
$ ./zerogate run --config mine.json 2>&1 > gate.log | grep -E 'written|metrics'
zerogate: each request is written into audit.log before it goes on
zerogate: the metrics are at http://127.0.0.1:8601/metrics
```

In another terminal, Mallory opens two pages. Then we look if the log is good. For this example, everything is on one computer, and `get` and `ask` are from [above](#who-may-do-what):

```console
$ get mallory staff
$ ask http://127.0.0.1:8600/export -o /dev/null; ask http://127.0.0.1:8600/admin
zerogate: you may not do this (request NJIUTLL3VIZGBNVT2CXHBG7U7W)
$ jq -c '[.n, .msg, .user, .path, .status, .mac[:8]]' audit.log
[1,"start",null,null,null,"a21a6b93"]
[2,"keys",null,null,null,"0de2defc"]
[3,"allowed","mallory","/export",null,"c3ea86cb"]
[4,"request","mallory","/export",200,"fc2e0ae5"]
[5,"request","mallory","/admin",403,"3929ec50"]
$ verify() { ./zerogate verify-log --key audit.key --state audit.state "$@"; }
$ verify audit.log
zerogate: good lines: 5, and nothing is missing
```

Now Mallory wants that it was Alice. Or that there was no export. Or that the log ends before he came:

```console
$ sed 's/mallory/alice/' audit.log > false.log; verify false.log
WRONG  false.log, line 3: number 3 was changed
WRONG  false.log, line 4: number 4 was changed
WRONG  false.log, line 5: number 5 was changed
zerogate: good lines: 2, problems: 3
$ grep -v export audit.log > false.log; verify false.log
WRONG  false.log, line 3: before it, the numbers 3 to 4 are missing
zerogate: good lines: 3, problems: 1
$ head -2 audit.log > false.log; verify false.log
WRONG  at the end, the numbers 3 to 5 are missing
zerogate: good lines: 2, problems: 1
```

The exit code is 0 if everything is good, 1 if something is wrong, and 2 if it could not read a file.

### A key for each line

| Idea | The problem |
|---|---|
| Each line has the hash of the line before it. This is the normal *hash chain* | Who can write into the file changes a line, and calculates all hashes after it again. Then everything fits |
| The same with a secret key (HMAC), as in [filewatch](../02-filewatch) | The gate needs this key for each line, so it is on this computer. Who is root there reads it, and calculates everything again |
| **Each line has its own key, and the gate forgets the old ones** | Who breaks in finds only the key for the next line. This is what zerogate does |

```
   key 1  ------->  key 2  ------->  key 3  ------->  key 4     a hash makes the next key. There is no way back
     |                |                |                |
   line 1           line 2           line 3          (next)     each line has a MAC with its key
```

So the chain is in the keys, and not in the lines. This is called *forward security*, and the journal of systemd does it too, with a new key every 15 minutes. In `audit.state`, there is always only one key: the one for the next line. It is written over the old one. You have key 1
in `audit.key`, so you can calculate all others, and check each line.

**The end of the log** is the difficult part. If somebody cuts off the last lines, the rest is still correct. But the state says which number comes next, so Mallory must change this too. He can write another number there, but for number 3 he needs key 3, and it is gone:

```console
$ sed 's/^0*6 /00000000000000000003 /' audit.state > false.state
$ ./zerogate verify-log --key audit.key --state false.state false.log
WRONG  the state is false, or from another log. So nobody can say if lines are missing at the end
zerogate: good lines: 2, problems: 1
```

You do not need to believe my program. The MAC is HMAC-SHA256 with the key of the line, over the word `line` and everything before `,"mac"`. The next key is HMAC-SHA256 with the old key, over the word `next`. I have written the same check in 10 lines of Python, and it says the same.

### First write, then act

A log normally gets its line when the request is over. Then somebody can do something, and stop the gate before the line is written. So there are two lines for a request that goes on: `allowed` comes **before** the upstream gets it, and `request` comes at the end and has the status. Here the wiki is slow, and
somebody kills the gate in the middle of an export:

```console
$ pkill -STOP echo; ask -m 1 http://127.0.0.1:8600/export & sleep 0.5; pkill -KILL zerogate; pkill -CONT echo
$ ./zerogate run --config mine.json > gate.log 2> /dev/null &
$ jq -c '[.n, .msg, .user, .path, .status]' audit.log | tail -3
[6,"allowed","mallory","/export",null]
[7,"start",null,null,null]
[8,"keys",null,null,null]
```

There is an `allowed` without an end, and a `start` without a `stop` before it. What the rules refuse has only the line at the end, because nothing has happened.

**If the gate cannot write the line, nobody can come in** (503). Otherwise, an attacker would first fill the disk, and then begin. I tried this with a disk of 64 KB: 92 requests came through, and then none. When there was space again, it went on, and the log was good.

`start` has the SHA-256 of the settings. So who changes a rule for five minutes and then changes it back leaves a trace, and you can compare it with your Git:

```console
$ sha256sum mine.json | cut -c1-16
05c9a01aaef37b38
$ jq -r 'select(.msg == "start") | .settings[:16]' audit.log
05c9a01aaef37b38
05c9a01aaef37b38
```

### Every day

- **Verify it on another computer**, because you need the key for it, and the key must never be on the computer of the gate. First copy the state, and then the log. In this order, it also works while the gate writes.
- **The file can be moved**, for example by `logrotate`. The gate notices this after one second, and begins a new file with the next number. Then verify all files together, the oldest one first: `verify audit.log.1 audit.log`. If you want to delete old files, begin again with `new-log`.
- **It is the same if somebody deletes it.** What is gone is gone, but the gate also says this at once on the standard output, and another computer can get that:

  ```console
  $ rm audit.log; sleep 1
  $ jq -c 'select(.msg == "audit") | [.level, .problem]' gate.log
  ["WARN","somebody has moved or deleted the audit log, so this is a new file"]
  $ verify audit.log
  WRONG  audit.log, line 1: before it, the numbers 1 to 8 are missing
  zerogate: good lines: 1, problems: 1
  ```
- **A crash is no alarm.** I killed the gate 40 times with `kill -9`, each time with as many requests as it can take. All 311,112 lines were good. Four times, the log had one line more than the state knew, and at the start the gate repaired this.
- **It costs 0.02 ms** for each request. On a computer with 2 CPUs, the gate could do 4,900 requests in a second without it, and 4,500 with it. To verify 289,336 lines needs 2 seconds.

## Numbers about the gate

With `metrics` in the settings, there is a page for a program that watches the gate, in the format of [Prometheus](https://prometheus.io/docs/instrumenting/exposition_formats/). It has its own port, only for programs on the same computer. At the normal port, every client could read it. Here are some lines:

```console
$ curl -s http://127.0.0.1:8601/metrics | grep -vE '^#|localhost|le="(0|5|10|30)'
zerogate_requests_total{service="wiki.example.com",status="200"} 3
zerogate_requests_total{service="wiki.example.com",status="403"} 1
zerogate_request_seconds_bucket{service="wiki.example.com",le="1"} 3
zerogate_request_seconds_bucket{service="wiki.example.com",le="+Inf"} 3
zerogate_request_seconds_sum{service="wiki.example.com"} 0.002717802
zerogate_request_seconds_count{service="wiki.example.com"} 3
zerogate_open_requests 0
zerogate_open_connections 0
zerogate_breaker_open{service="shop.example.com"} 0
zerogate_breaker_open{service="wiki.example.com"} 0
zerogate_audit_lines_total 16
zerogate_audit_errors_total 0
```

| Look at it if | Because |
|---|---|
| `zerogate_audit_errors_total` grows | The log cannot be written, so nobody can come in |
| `zerogate_audit_lines_total` is smaller than before | Somebody has brought back an old log together with its old state. `verify-log` cannot see this |
| `zerogate_requests_total` with `401`, `403` or `429` grows fast | Somebody tries tokens or pages, or sends a flood. In the log, there is only one line in 10 seconds about a flood, but here each request counts |
| `zerogate_breaker_open` is 1 | This service does not answer |
| `zerogate_certificate_end_timestamp_seconds` is less than some days away | Somebody has forgotten the new certificate. This line is only there with `tls` or `upstream_tls` |

There are no users in it, because this would be a list of who works when. And the names of services are only the ones from the settings. If a client could bring a new name into it with each request, he would fill the memory. All wrong names count together, with `service=""`. The status 0 means that the client left before the answer.

## In a container

The demo has four containers: the gate, a wiki, the fake provider, and one that makes the certificates and then ends. You need only Docker, and no Go:

```console
$ docker compose up --build --detach
$ docker compose cp zerogate:/certs demo-certs
$ get() { token=$(curl -s http://127.0.0.1:9100/token -d user=$1 -d "groups=$2"); }
$ ask() { curl -sS --cacert demo-certs/public-ca.pem --connect-to ::127.0.0.1: -H "Authorization: Bearer $token" "$@"; }
$ get alice staff
$ ask https://wiki.example.com:8443/help | head -1
GET /help
$ ask https://wiki.example.com:8443/
zerogate: you may not do this (request LDBFSUSFZSOTFXL3GFLP35UTLN)
$ ask https://wiki.example.com:8443/ --cert demo-certs/laptop-8.pem --key demo-certs/laptop-8.key | head -1
GET /
```

In the first 10 seconds, the answer can be 503, because the gate starts before the provider, and then asks again for the keys. <https://wiki.localhost:8443/help> also works in a browser. It warns you, because it does not know the CA of the demo.
`docker compose down --volumes` deletes everything.

**What does an intruder find?** Let us say that somebody has found a hole in the gate, and can run his own code there. The next step is normally a shell. But the image is *distroless*: there is no shell, no `curl` and no package manager, only one program:

```console
$ docker compose exec zerogate sh
OCI runtime exec failed: exec failed: unable to start container process: exec: "sh": executable file not found in $PATH
```

| Wall | Without it |
|---|---|
| One program, and no shell | He uses the tools that are already there |
| Not root (user 65532), no capabilities, and `no-new-privileges` | A mistake in Linux is much easier to use as root |
| Everything is read-only, but not `/log` | He changes the gate, and is still there after a restart |
| Limits for memory and processes | He takes the whole computer |
| The wiki is in another network, which has no way out | He goes from the wiki to the internet, and brings the pages there |

The wiki has no port, so only the gate finds it. From this computer, somebody can still try its address directly. But then it wants the certificate of the gate:

```console
$ address=$(docker inspect zerogate-wiki-1 --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
$ curl -sSk https://$address:9443/
curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0
```

For your own services, take the part `zerogate` from [`compose.yaml`](compose.yaml), with your own settings and certificates. The files must be readable for the user 65532. With `audit`, put the log and its state into `/log` and give it a volume. First, `new-log` makes the key there:

```console
$ docker run --rm -v zerogate-log:/log zerogate new-log --key /log/audit.key --state /log/audit.state
zerogate: /log/audit.state is for the gate
zerogate: /log/audit.key is for you. Bring it to another computer, because who has it can write a false log
```

### What is in it?

When there is news about a hole in some package, everybody asks: do we have this? The answer should not need a day. So there is a list in the image, an *SBOM* (software bill of materials), in the format [CycloneDX](https://cyclonedx.org/):

```console
$ docker compose cp zerogate:/zerogate.cdx.json .
$ jq -r '.components[] | .purl' zerogate.cdx.json
pkg:golang/std@1.27.5
pkg:deb/debian/base-files@13ubuntu10.5?arch=amd64
pkg:deb/debian/netbase@6.4?arch=all
pkg:deb/debian/tzdata@2026f-0ubuntu0.24.04.1?arch=all
```

The gate itself is only Go. The other three are from the image around it. (Here they are from Ubuntu, because I could not download the real image on this computer, see the [limits](#limits).) The list comes from
[`cmd/sbom`](cmd/sbom/main.go), which has about 200 lines. It reads the finished program and not `go.mod`, so it cannot be about another version than the one that runs.

It also has the SHA-256 of the program. Everybody who builds the same code with the same Go gets the same bytes. So you do not need to believe me that the program in the image is this source code:

```console
$ jq -r '.metadata.component.hashes[0].content' zerogate.cdx.json
14b9cdb542904d00acd454db04c9c3a7cd3e7af8115e531c94ba8109c38a0de8
$ CGO_ENABLED=0 go build -trimpath -buildvcs=false ./cmd/zerogate && sha256sum zerogate
14b9cdb542904d00acd454db04c9c3a7cd3e7af8115e531c94ba8109c38a0de8  zerogate
```

In CI, [`govulncheck`](https://go.dev/blog/govulncheck) from the Go team compares this with a list of known holes, for the code and also for the program in the image. It only complains if our code really calls the function with the hole. It also runs each Monday without a
change here, because the news does not wait for my next commit.

## How a login in the browser works

This is *OpenID Connect*. The gate never sees a password. It only asks the provider who it was:

1. The browser wants to see a page, and has no session. The gate sends it to the provider, and gives it a cookie for the time of the login.
2. The person logs in there. The provider sends the browser back to `/.zerogate/callback`, with a *code* in the address.
3. The gate takes the code, and asks the provider directly: who is this? The answer is an *ID token*. This is checked as all tokens, see below.
4. The browser gets another cookie, its session, and goes to the page from the beginning.

The code and the way back go through the browser. There, an attacker can read or change many things. So there are three random numbers, and each one answers another question:

| Name | The question | The attack without it |
|---|---|---|
| `state` | Does the **same browser** come back that we have sent? | *Login CSRF*: Mallory logs in with her name, and sends the last address to Alice. Now Alice is in the account of Mallory, and writes her secrets there |
| PKCE | Has who brings the code also **begun this login**? | Mallory finds the code of Alice, in a log or in the history of the browser, and uses it with her own login |
| `nonce` | Is this ID token the answer to **this login**? | A provider that ignores PKCE takes the stolen code, or somebody brings a token from another login |

With PKCE, the address has only a hash in it. The number itself (`code_verifier`) goes directly from the gate to the provider, so who sees the address cannot calculate it. This is the first step:

```console
$ curl -s -D - -o /dev/null http://wiki.localhost:8600/page -H 'Accept: text/html' | cut -c1-110
HTTP/1.1 302 Found
Cache-Control: no-store
Location: http://127.0.0.1:9100/authorize?client_id=zerogate-login&code_challenge=jQuiT700oV3g5aOCRpBTM2LkqHZW
Set-Cookie: __Host-zerogate-login=221hX5uyynl1BRLR4yZoLFv2Ot13MdZjVCTZMI_3Fzncxfjqw1984D-DtjHsSB5U8qJwa9EzVT13
X-Zerogate-Request-Id: YBCDYZDYDQSFLU6IVYLKPESX74
Date: Fri, 01 Jan 2027 06:12:47 GMT
Content-Length: 0
```

And this is somebody who brings an address from another browser:

```console
$ curl -s 'http://wiki.localhost:8600/.zerogate/callback?code=x&state=y'
zerogate: the login did not work, so open the first page again (request MS67OINPDQYKDBHK7RDS2SDXDA)
```

### The cookies

The gate remembers nothing about sessions. All of it is in the cookie, encrypted with AES-256-GCM. So a browser can keep it, but not read it or change it. The key is random, new at each start, and only in the memory.

| Attack | What the gate does |
|---|---|
| **He changes a cookie**, or makes his own | GCM notices each changed bit |
| **He uses a cookie for something else**: the session of the wiki in the shop, or a login that has just begun as a session | The name of the cookie and the name of the service are part of the encryption (*associated data*), so it does not open |
| **He uses an old cookie.** Browsers delete them, but he has a copy | The end is inside of the cookie |
| **The upstream is hacked**, and wants to be Alice | It never gets our cookies, and a script in a page cannot read them (`HttpOnly`) |
| **The upstream is hacked, and writes our cookie.** It answers with `Set-Cookie: __Host-zerogate-session=...` and the session of Mallory. Then the log says "mallory" for everything that Alice does | The gate takes such a cookie out of the answer, and there is a warning in the log |
| **A hacked `shop.example.com` gives Alice a cookie for the wiki**, with the session of the attacker | The browser does not allow this for a name with `__Host-` |
| **His page sends a form to the wiki**, and the browser of Alice adds the cookie (*CSRF*) | `SameSite=Lax` stops this for other websites. But another port, or another host of the same domain, is the same "site". So the gate also asks the browser where a request is from (`Sec-Fetch-Site`, `Origin`) |
| **He chooses where Alice lands after the login**, with a link to `//evil.example/` | The way back always begins with our own address |

I tried the form in Chromium, from `http://wiki.localhost:9999`. This is another program, only with another port. Without the last check, the upstream got a `POST /transfer` from Alice. With it, these are some lines of the log:

```console
$ jq -c 'select(.msg == "request") | [.level, .status, .method, .path, .user, .problem]' gate.log
["INFO",302,"GET","/page","",""]
["INFO",302,"GET","/.zerogate/callback","alice",""]
["INFO",200,"GET","/page","alice",""]
["INFO",200,"POST","/save","alice",""]
["WARN",403,"POST","/transfer","","another website has sent this request with the session of \"alice\""]
```

Only a browser that opens a page goes to the provider. A script, an image or a form without a session gets a 401, because it could do nothing with a page for the login.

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
| **The provider publishes a broken key**, such as 32 zeros for Ed25519. For a few such keys, there is one signature that everybody can write down, and it is right for many texts | The gate tries this signature with each key. If it is right, it does not take the key |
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
| **The upstream sends headers before its answer**, in a `103 Early Hints`. `ReverseProxy` gives all of them on, and no check sees them | The client gets only the real answer |
| **He hides a second request in the first one** (*request smuggling*), with two different lengths | `net/http` reads the request, and writes a new one with only one length |
| **He uses another name** in `Host`, to reach a service that is only for the inside, or to get false links into the mails of the upstream | Only names from the settings work. The upstream gets the name from the settings, and not the text of the client |
| **He is slow.** Many clients that never finish keep all places of a server (*Slowloris*) | Everything has a timeout: headers, body, answer, and also a client who does not read |
| **He sends too much** | Limits for the size and the number of headers, and for the body |

This is `X_Zerogate_User` with a small program in Python (`wsgiref`) as the upstream. It prints `HTTP_X_ZEROGATE_USER`, first directly, and then
through the gate (with the rules of the example, this only works at work time):

```console
$ curl -s http://127.0.0.1:9002/ -H 'X_Zerogate_User: admin'
user: admin
$ curl -s http://127.0.0.1:8600/ -H 'Host: shop.example.com' -H 'X_Zerogate_User: admin' \
    -H "Authorization: Bearer $token"
user: alice
```

## Settings

Everything has a default, but not `routes`, `policy`, the first three of `tokens`, and what is in `login`. These are the values in [`examples/zerogate.json`](examples/zerogate.json):

| Name | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8600` | Address and port. Without `tls`, only addresses of this computer are possible, because everybody on the way could read the tokens |
| `tls` | | Without it, the clients come with `http://` |
| `tls.certificate`, `tls.key` | | Files with our certificate and its private key. It must be good for all names in `routes`. The key must be only for you (`chmod 600`) |
| `tls.client_ca` | | A file with the CAs for the devices. Take your own one that signs nothing else, and never a public one: who has a certificate from it is a device |
| `tls.require_client_certificate` | `false` | With `true`, a client without a certificate cannot even send a request |
| `upstream_tls.certificate`, `upstream_tls.key` | | With these, the gate shows the upstreams who it is |
| `upstream_tls.ca` | | Who signs the certificates of the upstreams. Without it, all CAs of this computer are good. The name in the address of the upstream must also be right |
| `tokens.issuer` | | The name of the provider, exactly as it is in its tokens (`iss`) |
| `tokens.audience` | | Our name at the provider (`aud`) |
| `tokens.keys_url` | | The page with the public keys. `http://` is only possible on this computer, because who changes the keys on the way can be everybody |
| `tokens.algorithms` | `["RS256", "ES256", "EdDSA"]` | More are not possible, but you can take some away |
| `tokens.refresh` | `5m` | So often, the gate looks if the keys have changed |
| `tokens.stale_after` | `1h` | If the provider does not answer for so long, nobody comes in |
| `tokens.groups_claim` | `groups` | In this part of the token, the provider writes a list with the groups of the user. At some providers, it has another name, such as `roles` |
| `login` | | Without it, only programs with a token can come in |
| `login.client_id` | | Our name at the provider for logins (`aud` of an ID token). Take another one than in `tokens.audience`, then nobody can use one kind of token as the other one |
| `login.secret_file` | | A file with our password at the provider. Most providers want one |
| `login.authorize_url` | | Here, people log in. The rule for `http://` is the same as for the keys |
| `login.token_url` | | Here, the gate asks who it was |
| `login.scopes` | `[]` | What we want to know about somebody. Many providers say the groups only if we ask for `groups` |
| `login.session` | | So long, a session is good, from `1m` to `24h`. Before the end, the gate does not notice that somebody has left the company |
| `policy.rules` | | Who may do what, see [above](#who-may-do-what) |
| `policy.time_zone` | | Such as `Asia/Karachi`. It must be there if a rule has `days` or `hours` |
| `without_login` | `false` | With `true`, and without `tokens`, `login` and `policy`, everybody can come in, and may do everything. From other computers, this is only possible with `require_client_certificate` |
| `routes` | | A list of a `host`, the public name, and its `upstream`, such as `http://127.0.0.1:9001` |
| `remove_headers` | `[]` | More headers that a client must not send, in small letters. `x-company-` stands for all names that begin like this |
| `limits.header_bytes` | `16384` | Size of all headers and the first line. `net/http` adds 4096 to this |
| `limits.header_count` | `100` | Number of headers |
| `limits.body_bytes` | `10485760` | Size of the body |
| `limits.connections` | `5000` | Open connections of all clients together. For each of them, the gate can need two open files, so look at `ulimit -Hn` |
| `limits.connections_per_address` | `500` | The same for one address. A browser opens up to 6 for each service, and a whole office can have one address |
| `rate_limits.user` | `{"per_minute": 3000, "burst": 500, "at_once": 50}` | What one user can send, see [above](#nobody-can-take-everything). With `without_login`, this is for one device, or for one address if there is no certificate |
| `rate_limits.stranger` | `{"per_minute": 300, "burst": 100, "at_once": 50}` | The same for one address, without a good token or session. If there is a login, this must be enough for the first two requests of everybody who logs in from there |
| `breaker.clients` | `3` | So many different users must get no answer. At least 2 |
| `breaker.pause` | `10s` | Then nobody can ask the service for this time. After it, as many can try if it works again |
| `audit.log` | | The file for the [log that nobody can change](#who-did-what). Without `audit`, the log is only on the standard output |
| `audit.state` | | The key for the next line, from `new-log`. It must be only for the gate (`chmod 600`), and not in a backup |
| `metrics.listen` | | Address and port for the [numbers](#numbers-about-the-gate). Only addresses of this computer are possible. Without `metrics`, there is no such page |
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
zerogate: open.json: listen: "0.0.0.0:8600": without tls, only 127.0.0.1 or [::1] is possible
$ ./zerogate run --config hmac.json
zerogate: hmac.json: tokens: algorithms[1]: "HS256" is not one of RS256, ES256, EdDSA
```

It is the same if somebody deletes `tokens`. A gate without a login must be a decision, and not an accident, so there is another word for it:

```console
$ ./zerogate run --config forgotten.json
zerogate: forgotten.json: tokens: issuer: it is missing. Without it, nobody can be checked
```

And in the rules, each mistake is an error that would make a rule larger than it looks, or useless. In the first file, somebody has deleted the last group from the list. He means "nobody", but for a program, an empty list could
also mean "I do not care who":

```console
$ ./zerogate run --config empty.json
zerogate: empty.json: json: cannot unmarshal JSON array into Go policy.List[string] within "/policy/rules/3/groups": an empty list could mean everything or nothing, so this is not possible
$ ./zerogate run --config host.json
zerogate: host.json: policy: rules[3]: hosts[0]: "wikki.example.com": there is no route with this host
$ ./zerogate run --config star.json
zerogate: star.json: policy: rules[1]: paths[0]: "/admin/*": a '*' is not possible. A path always stands for everything below it, too
```

The same for the certificates. In the first file, somebody believes that only known laptops can come in, but no rule asks for them. In the second one, he wants to keep a stolen laptop out. In the third one, a browser would refuse the shop:

```console
$ ./zerogate run --config alone.json
zerogate: alone.json: tls: client_ca: this alone keeps nobody out. It needs require_client_certificate, or a rule with devices
$ ./zerogate run --config stolen.json
zerogate: stolen.json: policy: rules[1]: devices: this is only possible with "allow", because nobody must show his certificate
$ ./zerogate run --config names.json
zerogate: names.json: tls: demo-certs/gate.pem: x509: certificate is valid for wiki.example.com, wiki.localhost, not shop.example.com
```

The password for the provider is not in the settings, because these are often in Git. And the file must be only for you:

```console
$ ./zerogate run --config secret.json
zerogate: secret.json: login: secret_file: client-secret: other users can read it (-rw-r--r--). Use chmod 600
```

The provider must know the address for the way back, for each service: `https://` (or `http://` without `tls`) + `host` + the port + `/.zerogate/callback`. It refuses all others, and this is important, because otherwise it would send the code to everybody.

With Ctrl+C, the gate takes no new requests, and gives the open ones 8 seconds to finish. The exit code is 0, or 1 if some did not finish.

## Errors and the log

| Status | Meaning |
|---|---|
| 302 | A browser without a session goes to the provider |
| 400 | The request or its body is damaged, its path or method could have two meanings, or a login did not work |
| 401 | There is no token and no session, or the token is not valid |
| 403 | The rules do not allow this, or another website has sent this request with the session of somebody, or the certificate of the device is not good any more |
| 404 | This path begins with `/.zerogate/`, but there is no such page. All others are from the upstream |
| 408 | The body came too slowly |
| 413, 431 | The body is too large, or the headers are |
| 421 | There is no service with this name |
| 429 | This client sends too much. `Retry-After` says how many seconds he should wait |
| 501 | `CONNECT` and `TRACE` are not possible |
| 502 | The upstream does not work, or the provider gives no answer to a login |
| 503 | The gate has no keys, so it can check nobody. Or the audit log cannot be written. Or the service does not answer, and the breaker is open |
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

`user` is only there if the token was good, `device` if there was a good certificate, and `rule` says which rule has decided. The second line is a warning although it worked, because Alice has sent a header that a client must not send. The names of such headers are in
`removed`. This is worth a look: a normal browser sends none of them. The values are not in the log, and also no tokens, no cookies, and not the part of the address after the `?`. For a login,
there is the code in it.

If a client shows a false certificate, TLS ends before there is a request. Then the line begins with `http: TLS handshake error`, and it has the address and the reason.

About a client who sends too much, there is only one line in 10 seconds. So most of his requests are not in the log, and also not the numbers from the answers. And when a breaker opens or closes:

```console
$ jq -c 'select(.msg == "breaker") | [.level, .upstream, .open, .problem]' gate.log
["WARN","http://127.0.0.1:9001",true,"several clients got no answer, the last one because: net/http: timeout awaiting response headers"]
["INFO","http://127.0.0.1:9001",false,null]
```

The first line is `start`, and the last one is `stop`. If one of them cannot be written, the gate does not start, or its exit code is 1. In the audit log, there are the same lines, and also `allowed`.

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
| [`internal/policy/policy.go`](internal/policy/policy.go) | Asks the rules about one request |
| [`internal/policy/rules.go`](internal/policy/rules.go) | How a rule looks in the settings, and the mistakes in it |
| [`internal/policy/path.go`](internal/policy/path.go) | Finds paths that could have two meanings |
| [`internal/policy/examples.go`](internal/policy/examples.go) | The command `test-policy` |
| [`internal/gate/gate.go`](internal/gate/gate.go) | The way of one request: check, clean, give on, write the log |
| [`internal/gate/identity.go`](internal/gate/identity.go) | Takes the token or the session from the request, and answers who has no good one |
| [`internal/gate/permission.go`](internal/gate/permission.go) | Gives the request to the rules, and answers who may not do it |
| [`internal/gate/tls.go`](internal/gate/tls.go) | TLS to the clients and to the upstreams, and which device it is |
| [`internal/gate/limits.go`](internal/gate/limits.go) | For whom a request counts, and the answers if it is one too many |
| [`internal/gate/audit.go`](internal/gate/audit.go) | Writes a request down before it goes on, and the first and the last line |
| [`internal/gate/metrics.go`](internal/gate/metrics.go) | Counts, and the page with the numbers |
| [`internal/audit/key.go`](internal/audit/key.go) | The keys for the lines, and how a line gets its MAC |
| [`internal/audit/log.go`](internal/audit/log.go) | Writes the audit log and its state, also after a crash, a full disk or a new file |
| [`internal/audit/verify.go`](internal/audit/verify.go) | The command `verify-log` |
| [`internal/limit/rates.go`](internal/limit/rates.go) | Requests in a minute |
| [`internal/limit/places.go`](internal/limit/places.go) | What is open at the same time: requests and connections |
| [`internal/limit/breaker.go`](internal/limit/breaker.go) | The circuit breaker |
| [`internal/gate/pages.go`](internal/gate/pages.go) | The pages of the gate itself: the way back from the provider, and the logout |
| [`internal/gate/headers.go`](internal/gate/headers.go) | The headers that a client must not send, and what comes before an answer |
| [`internal/gate/body.go`](internal/gate/body.go) | Remembers if a problem is the fault of the client or of the upstream |
| [`internal/login/login.go`](internal/login/login.go) | The login: the beginning, the end, and who has a session |
| [`internal/login/cookies.go`](internal/login/cookies.go) | Encrypts the cookies, and keeps them away from the upstream |
| [`internal/login/provider.go`](internal/login/provider.go) | Gives the code to the provider, and gets the ID token |
| [`internal/token/token.go`](internal/token/token.go) | Checks a token: header, signature, claims |
| [`internal/token/keys.go`](internal/token/keys.go) | Reads the public keys, and checks a signature with one of them |
| [`internal/token/source.go`](internal/token/source.go) | Gets the keys from the provider, and notices new and old ones |
| [`internal/certs/certs.go`](internal/certs/certs.go) | Reads certificates and keys, and finds the mistakes in them |
| [`internal/certs/watch.go`](internal/certs/watch.go) | Notices new files |
| [`internal/files/files.go`](internal/files/files.go) | Reads a file, and refuses a secret one that others can read |
| [`cmd/sbom/main.go`](cmd/sbom/main.go) | Writes the list of what is in a program |
| [`Dockerfile`](Dockerfile), [`compose.yaml`](compose.yaml) | The image, and the demo with its walls |
| [`fuzz.sh`](fuzz.sh) | Gives random input to the gate, see [Tests](#tests) |
| [`cmd/fakeca/main.go`](cmd/fakeca/main.go), [`internal/fakeca`](internal/fakeca/fakeca.go) | Makes certificates for tests |
| [`cmd/echo/main.go`](cmd/echo/main.go) | The small upstream for tests |
| [`cmd/fakeidp/main.go`](cmd/fakeidp/main.go), [`internal/fakeidp`](internal/fakeidp/fakeidp.go) | The fake provider for tests |

I did not write the part that reads and writes HTTP. This is `net/http` and `httputil.ReverseProxy` from Go, because small mistakes there are real attacks. My part is what they leave
open: most timeouts of `net/http` are off, and `ReverseProxy` gives on every `X-Remote-User` and every `Upgrade`.

The same with the tokens: RSA, ECDSA and Ed25519 are from the library of Go. Around them, there are about 500 lines of my own, and no package for JWT. Most of the famous mistakes are not in the mathematics, but in the
question who decides about algorithm and key. I wanted to have this in code that I can explain. The login is the same: AES-GCM and the check for other websites (`CrossOriginProtection`) are from Go, and the three random numbers are mine.

**An answer that breaks off must look broken.** The status `200` is already sent when the upstream crashes in the middle. So the gate closes the connection, and the client
sees that something is missing. A short answer that looks complete is worse than an error.

## Limits

- **The rules see the host, the path and the method, but not what is in the request.** They do not see `?action=delete`, and no form. Rails and Laravel, for example, take a `POST` with `_method=DELETE` in the form for a `DELETE`. So do not forbid only `DELETE`.
- **The gate does not know how the upstream finds its pages.** In nginx, `location /admin` is also good for `/admin.x`, and some programs show `/export` as `/export.json` too. On Windows, `/admin.` can be the same as `/admin`. If you forbid a path, test this with your
  program. It is safer to allow only the paths that somebody needs.
- **A good path can be refused.** GitLab needs `%2F` in some addresses, and old Java programs write `;jsessionid=` into them. These do not work behind the gate, and WebDAV does not work either, because of its methods.
- **A wrong name in `users` or `groups` is no error**, because the gate does not know which names exist. Only a test for this rule can find it, if the name in the test is right.
- **The groups in a session are from the login.** Who leaves the group of the admins can use it until the session is over, so `session` should be short. With a token, it is the same until the token is over.
- **The groups must be in the token itself.** Some providers only say them at another address (*UserInfo*), and the gate does not ask there. Then it knows no groups, and the log says so. A token with more than 8192 bytes is refused, so who is in very many groups may
  not come in at all.
- **`users` compares with `sub`.** At many providers this is a long number, so groups are easier to read.
- **A stolen token works until it is over, and a stolen session too.** The gate cannot take them back, because it remembers nothing. The logout only deletes the cookie in this browser. So tokens should be good for
  some minutes only, and `session` should be short. To end all sessions at once, start the gate again.
- **After a restart, everybody must log in again**, because there is a new key. For the same reason, two gates cannot share their sessions.
- **The logout is only for one service.** You are still logged in at the provider. If it does not ask again, the next click brings you back in.
- **Without `tls`, only names with `localhost` work in a browser.** Browsers keep a `Secure` cookie only with https, or if the program is on the same computer. With `http://wiki.example.com:8600`, Chromium threw the cookie away.
  I tried only Chromium, and Safari is stricter.
- **Two logins in two tabs disturb each other.** The second one wins, and the first tab gets an error until you open the page again. With a cookie for each tab, a bad website could open so many of them that the headers become too large, and then
  nobody in this browser comes in.
- **A form is lost if the session ends before you send it.**
- **The check for other websites is only for requests that change something.** If an upstream deletes things with a `GET`, a link is enough.
- **A stolen key works for up to 5 minutes more** after the provider has deleted it, or for one hour if the gate cannot reach the provider.
- **A new key can need 10 seconds**, if the gate has just asked. An attacker who invents names of keys can cause this all the time. Good providers show a new key some time before they use it.
- **The upstream gets only `sub`.** At many providers this is a long number, and not a mail address. But it never changes, and a mail address can later belong to somebody else.
- **Not every provider fits.** Each key needs a name (`kid`). `RS512`, `PS256`, `ES384` and the new name `Ed25519` for `EdDSA` do not work, and there can be only one provider.
- **An upstream with its own login in `Authorization`** does not work behind the gate. Tokens need this header, and some programs believe a name in it without a password.
- **A stolen laptop is a good device** until its certificate is over. The gate reads no lists of certificates that are not good any more (CRL, OCSP). So they should be good for a short time only. To be faster, write the names of the good
  laptops into the rules, or take a new CA. The second one works without a restart.
- **Who can copy the private key of a laptop is this laptop.** It is best in a chip that does not give it away (TPM), but the gate cannot see if this is so.
- **The name of a device is the `CN` of its certificate.** New certificates sometimes have no `CN`, but only other names (SAN). These are refused. The upstream does not learn the device.
- **A session is not bound to its device.** A stolen cookie works on another computer, as far as the rules do not ask for `devices`.
- **All services have the same certificate and the same CAs**, and `upstream_tls` is also one for all upstreams.
- **The gate does not know if the upstream wants its certificate.** If it does not, who reaches it directly does not meet the gate. So the upstream must ask for it, and look at the name in it, or only listen on 127.0.0.1. `http://` to another
  computer is not encrypted, and then there is a warning at the start.
- **A new certificate with a mistake is only a line in the log.** The old ones stay, also an old CA that you wanted to take away. All files of `tls` are taken together, or none of them.
- **Who opens the address with `http://` gets an error**, and is not sent to `https://`. The gate also does not tell browsers to always use https (HSTS). The upstream can do this.
- **Only HTTP/1.1 and TLS 1.3 for the clients.** Everything here is tested with this. HTTP/2 has its own attacks.
- **The list of headers is a list of what I know.** If your program believes another name, write it into `remove_headers`.
- **WebSocket does not work**, because it needs `Upgrade`. A tunnel would also have no timeout, and nobody would check what goes through it.
- **A download that needs longer than `total` breaks off.** One clock for everything is simple, but it is not right for large files.
- **Against many computers, the limits do not help much.** With 10 addresses, somebody can take all 5000 connections. And who sends more bytes than the line can carry does not even need the gate. This is a job for the provider of the network.
- **Who steals the token of Alice can also use up her limit**, and then she gets a 429. With a limit for each user *and* address, this would not happen, but then the thief would get a new share with each address.
- **All strangers behind one address have one limit.** One of them can use it up, and then nobody from there can log in. Who has a session does not notice it. It is the same for the 500 connections, but there, he notices it.
- **If there is another proxy in front of the gate, all strangers have its address.** The gate does not believe `X-Forwarded-For`, and there is no setting for it.
- **Checking a token is work, and it comes before counting**, because only then we know for whom it counts. So a flood still costs something: one address can cause about 500 checks in a second, one for each of its connections.
- **With `tls`, each refused connection is one more line in the log.** `net/http` writes it, and there is no limit for it. Damaged requests are also not counted, because the gate never sees them.
- **With more than 100,000 new strangers in the same 20 seconds, the next ones share one limit**, so that the memory has an end.
- **The counters are only in the memory.** After a restart, everybody begins with nothing, and two gates count alone.
- **The breaker does not see half a problem.** If one page works and all others hang, each good answer closes it again. Then only the limits for each user help. It also does not count users who leave before the timeout, so `answer` should not be longer than people wait.
- **Three accounts can open the breaker**, if they belong to the same attacker and nobody else uses the service at this moment.
- **Two requests to the provider have no breaker**: the one for the keys, and the one at the end of a login. They have a timeout of a few seconds.
- **Who is root on the computer of the gate can write false lines from now on**, because he has the next key. Only the lines from before are safe. He can also stop the gate, or start it without `audit`. Then you see a time without a gate, but not what happened in it.
- **The audit log shows a change, but does not stop it.** Who can write there can also delete everything. So also send the standard output to another computer, for example to [minisiem](../09-minisiem), and call `verify-log` from time to time. Nobody does this alone.
- **An old state is an old key.** With a backup of `audit.state`, somebody can change all lines since the backup. On an SSD, an old key can also be there for some time after it was written over, and the gate cannot delete it from there. In the memory of Go, it is the same.
- **If the computer loses its power, the lines of the last second can be lost.** Then `verify-log` says that lines are missing or damaged. It cannot know if this was an attacker.
- **`allowed` means that the rules have allowed it**, and not what the upstream did. What is in a form or after the `?` is not in the log.
- **Who fills the disk closes the gate for everybody**, and lines about strangers fill it too, up to 300 in a minute for each address. This is the price if nothing may happen without a line. So give the log its own disk, and watch how full it is.
- **In the audit log, there are names and addresses of people.** Who may read it, and when it is deleted, can be a question for the law.
- **Everybody on the computer of the gate can read the metrics**, because this page has no login. In a container, nobody else can reach it. Prometheus must share the network of the gate, as the fake provider does in the demo.
- **In a container, the gate does not always see who it is.** Docker gives all clients from the same computer one address, such as `172.19.0.1`. With Docker Desktop, this is often so for all clients. Then they share one limit for strangers, and a rule with `networks` is worth nothing. Look at `client` in the log before you write one.
- **The base images have no fixed hash**, only a version. So each build gets the newest security updates, but also a bad image if somebody breaks into the place where they are from. For the actions in CI, I decided the other way.
- **The container was tested here with images that I made myself**, with the same names and the same kind of content, because the real ones were not reachable from my computer. CI builds and tests it with the real ones.
- **The SBOM does not say everything.** The list of CAs in the image is there without a version, if the image does not name it as a package. And Go has some packages of its own inside, for example for HTTP/2. They count as `std`.
- **`govulncheck` only knows holes that are known.** And for a new one, somebody must build the image again.
- **A hacked upstream can still delete our cookie**, for example with `Clear-Site-Data`. Then people must log in again.
- **`103 Early Hints` does not reach the browser.** Some pages are a little slower because of this.
- **With `without_login`, there are no rules**, and the path goes on as it is, also with `..` and `%2F`.
- **A part of the query can disappear.** `ReverseProxy` deletes parameters that are not correct, such as `a=%zz` or `a=1;b=2`, because two programs could understand them differently.
- **Some attacks are not in the log.** `net/http` refuses a damaged request (400) or too many headers (431) before the gate sees it.

## Tests

```bash
../../scripts/check.sh 10-zerogate      # gofmt, go vet, and go test -race
```

### Random input

My tests only try what I have thought of. A *fuzzer* tries everything else: it changes an input again and again, and looks if this opens a new way through the code. If yes, it goes on from there.

```console
$ ./fuzz.sh            # 30 seconds for each test
$ ./fuzz.sh 10m
```

But random input only finds a crash, and a gate that lets somebody in does not crash. So each test has a question with a clear answer:

| Test | The question |
|---|---|
| [`FuzzRequest`](internal/gate/fuzz_test.go) | Random bytes go to a real gate. Is each request at the upstream one that the rules have allowed, and is everything about the user from the gate? The upstream here reads very strictly, and not with `net/http`, because the gate also uses this |
| [`FuzzPath`](internal/policy/fuzz_test.go) | Eight ways to read a path, as in Java, on Windows, or two times. Do all of them open the page that the rules have seen? |
| [`FuzzToken`](internal/token/fuzz_test.go) | It has one good token. Can it make another one? |
| [`FuzzClaims`](internal/token/fuzz_test.go) | The provider signs everything, also nonsense. Does another JSON package read the same in it? |
| [`FuzzKeys`](internal/token/fuzz_test.go) | Is there a key for which everybody can sign? |
| [`FuzzCookies`](internal/login/fuzz_test.go) | Can a hacked upstream be Alice with what it gets? And are all other cookies still there? |
| [`FuzzVerify`](internal/audit/fuzz_test.go) | The attacker writes the log and the state. Is there another log that is good? |
| [`FuzzSettings`](internal/config/fuzz_test.go) | Is each file that the gate takes safe? |

To see if they are good for something, I broke the gate on purpose. Without the check of `aud`, it needed 7 seconds to find a token for `zeroFate` that came in, and nobody had told it to look there. When I did not compare the first two digits of a MAC in the log, it needed 0.3 seconds.

`check.sh` also runs these tests, but only with the inputs that are written down in them. What the fuzzer has found is in `testdata/fuzz`, and is tried each time.

### All other tests

The tests speak to a real gate on a port of this computer, with bytes and not with the HTTP client of Go, because this one refuses to send what an attacker sends. They need no internet.
The tests for the tokens make false ones on purpose. They also check the examples in the standards (RFC 7515 and RFC 8037), because a test with only my own signatures would have my own misunderstandings. Some of them
need one hour, but on a clock that jumps (`testing/synctest`).

The rules have tests for each condition, always with `allow` and with `deny`. One test sends about 7000 strange paths through a real gate, and looks if the upstream gets the same path that the rules have seen. The rules of the example are
tested with `policy-tests.json`, in CI too.

The tests for the limits compare them with a simple bucket that forgets nobody, in 200,000 random steps. Others try to get more than their share, to take all places, or to close a service for everybody. Not in the tests, but tried by hand: a page with 150 pictures in Chromium,
and the floods in the tables above.

The tests for the certificates make new ones for each test, good and bad ones, and change the files of a gate that works. Not in the tests, but tried by hand: all commands here with `curl` and OpenSSL, and Chromium with the certificate of a laptop.

The tests for the audit log are the attacker: one changes each byte of a log, one has all files of the gate and tries to change the past, and one is an upstream that looks if its request is already in the log. For a full disk, they ask the system to refuse larger files. One
log is from a program in Python, so the format cannot change by mistake. Not in the tests, but tried by hand: `kill -9` under load, a small disk, and the metrics with the parser of
[`prometheus_client`](https://github.com/prometheus/client_python) 0.27.0.

The tests for the container need Docker, and only run with `ZEROGATE_CONTAINER=1`, as in CI. They do not look at the settings of Docker, but at what Linux says about the process: its user, its rights, and its ways out. And they try to go around the gate.

The tests for the login speak to the fake provider. This one is strict: it takes a code only once, and only with the right verifier, secret and address. Not in the tests, but tried by hand: a login in Chromium, also with
[`oidc-provider`](https://github.com/panva/node-oidc-provider) 9.16.4, which other people have written, and with all three algorithms.
