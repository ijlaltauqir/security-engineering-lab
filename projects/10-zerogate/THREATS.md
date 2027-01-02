# What can go wrong: the threat model of zerogate

A list of attacks is only useful if nothing is forgotten. So I did not write down what came to my mind. I took each part of the picture below, and asked six
questions about it. They are called *STRIDE*, after their first letters. Each row names a test, so you can look if the protection is really there. What has no
protection is at the [end](#what-is-left).

## The picture

```
      internet            |        computer of the gate          |     network of the services
                          |                                      |
  browser, program  ------|---->  zerogate  ---------------------|---->  upstream (the wiki)
     (A)            TLS   |       settings, keys, log      mTLS  |          (D)
                          |         (C)     |                    |
                          |                 | https              |
                          |                 v                    |
                          |         identity provider (B)        |
```

At each line with `|`, somebody else decides what comes over it. So everything that crosses it is checked.

| Who | What he has | What we believe |
|---|---|---|
| **A stranger** | He can send bytes to the gate | Nothing |
| **Mallory** | She is a real user, and wants to see more than she may, or wants that it was somebody else | Her name, and nothing else |
| **A thief** | He has copied a cookie, a token, or a whole laptop | See [the end](#what-is-left) |
| **A hacked upstream** (D) | It gets requests of real users, and sends answers to them | Its pages, but nothing about users or other services |
| **An intruder in the gate** (C) | He can run his own code in the gate | That the log was good before he came |
| **The provider** (B) and **the admin** | They say who somebody is, and what he may do | Everything. Who is one of them has won |

What is worth something: the pages behind the gate, the tokens and cookies, the private keys, and a log that is true.

## The six questions

### S: can somebody be somebody else? (spoofing)

| Attack | What stops it | Test |
|---|---|---|
| A client writes `X-Zerogate-User: admin` | The gate deletes all such headers, and writes its own | `TestAClientCannotSayWhoHeIs`, `FuzzRequest` |
| He makes his own token, or changes one | Only a signature of the provider counts, and the key decides the algorithm | `TestAlgorithmNone`, `TestThePublicKeyIsNoPassword`, `FuzzToken` |
| He uses a token for another program | `aud` must be our name | `TestClaims`, `FuzzClaims` |
| The provider publishes a key by mistake for which everybody can sign, such as 32 zeros | The gate tries it, and does not take such a key | `TestKeysForWhichEverybodyCanSign`, `FuzzKeys` |
| He sends Alice the end of his own login | `state`, PKCE and `nonce` | `TestNobodyGetsTheLoginOfSomebodyElse`, `TestAStolenCodeIsWorthNothing` |
| A hacked upstream gives Alice the session of Mallory | No answer can write a cookie of the gate | `TestAnUpstreamCannotChangeWhoSomebodyIs` |
| A false gate, or a false upstream | Both show a certificate | `TestTheClientsComeWithTLS`, `TestTheUpstreamAndTheGateCheckEachOther` |
| The keys of the provider are changed on the way | Only `https://`, and the gate goes to no other address | `TestIsSafe`, `FuzzSettings`, `TestNoRedirects` |

### T: can somebody change something? (tampering)

| Attack | What stops it | Test |
|---|---|---|
| A path means one page for the rules, and another one for the upstream | Such a path is refused | `TestNobodyComesAroundThePath`, `FuzzPath` |
| A second request is hidden in the first one (*smuggling*) | `net/http` writes each request new, with one length | `TestNoRequestIsHidden`, `FuzzRequest` |
| He changes his cookie | It is encrypted with AES-GCM, and this notices each bit | `TestEveryChangeBreaksTheCookie` |
| He changes the log | Each line has its own key, and the gate has forgotten the old ones | `TestNobodyCanChangeTheLog`, `FuzzVerify` |
| Somebody changes a rule for five minutes | The SHA-256 of the settings is in the log at each start | `TestDigest`, `TestTheFirstAndTheLastLine` |
| A package of other people has something bad in it | There are no packages. The SBOM shows this, and is made from the finished program | `TestTheGateIsOnlyGo` |
| The program in the container is not this source code | Who builds it again gets the same bytes, and their hash is in the SBOM | `TestEverybodyBuildsTheSameProgram`, `TestTheImage` |

### R: can somebody say that it was not him? (repudiation)

| Attack | What stops it | Test |
|---|---|---|
| He stops the gate before the line is in the log | The line comes before the request goes on | `TestARequestIsWrittenDownBeforeItGoesOn` |
| He fills the disk first, and then begins | Without a line, nobody comes in | `TestWithoutALogNobodyComesIn` |
| He cuts off the end of the log | The state knows the next number, and has a key for it | `TestWhoHasTheStateCannotChangeThePast` |
| He writes line breaks into his name or the path, to invent a line | All values are JSON | `TestTheLogHasNoSecretsAndNoFalseLines` |

### I: can somebody see something that is secret? (information disclosure)

| Attack | What stops it | Test |
|---|---|---|
| The upstream uses the token of a user at another service | It gets no token and no cookie of the gate | `TestTheUpstreamLearnsWhoItIs`, `FuzzCookies` |
| Somebody on the way reads the tokens | Without TLS, the gate only listens on this computer | `TestTLS`, `FuzzSettings` |
| The errors say something about the network, or how near a false token was | The client only gets a number. The reason is in the log | `TestTheClientLearnsNothingAboutTheUpstream` |
| There are passwords in the log or in an error | No values of headers, and no query | `TestTheLogHasNoSecretsAndNoFalseLines`, `TestAPasswordIsNotInTheMessage` |
| Other users of the computer read the keys | A secret file that others can read is an error | `TestReadSecret` |
| A stranger reads the numbers about the gate | They are only on this computer, and have no users in them | `TestAuditAndMetrics`, `TestTheMetricsHaveTheirOwnServer` |

### D: can somebody stop it for the others? (denial of service)

| Attack | What stops it | Test |
|---|---|---|
| He is very slow, and keeps his connection | Everything has a timeout | `TestSlowHeaders`, `TestAClientThatDoesNotRead` |
| He sends too much | Limits for each user and each address, and the "no" comes slowly | `TestEachUserHasHisOwnLimit`, `TestTooManyRequestsBecomeSlow` |
| He comes with many addresses, so that the memory is full | There is a limit for all together | `TestAnAttackerWithManyAddresses` |
| He opens a slow page, so that the breaker closes the service | It counts different users | `TestOneClientCannotOpenIt`, `TestOneUserCannotCloseAServiceForEverybody` |
| The gate floods the provider for him | It asks for keys only once in 10 seconds | `TestInventedKeysDoNotFloodTheProvider` |
| He writes a very high number into the log, so that `verify-log` needs years | There is a limit for a gap | `TestFalseNumbersDoNotStopTheCheck` |

### E: can somebody do more than he may? (elevation of privilege)

| Attack | What stops it | Test |
|---|---|---|
| There is no rule for a page | Then the answer is no | `TestWhatNoRuleAllowsIsForbidden` |
| The token says nothing about groups | Then he gets nothing that needs a group, and what is forbidden for a group is forbidden for him | `TestUnknownGroups` |
| Another website sends a form with the session of Alice (*CSRF*) | The gate asks the browser where the request is from | `TestAnotherWebsiteCannotUseTheSession` |
| A tunnel: after `Upgrade`, nobody checks the requests | There are no tunnels | `TestThereAreNoTunnels`, `TestAnUpstreamCannotOpenATunnel` |
| An intruder in the gate wants to have the whole computer | In the container, he is not root, can change no file but the log, and finds no shell | `TestTheDemoWithContainers`, `TestTheImage` |
| An intruder in the network goes around the gate | The upstream wants the certificate of the gate | `TestTheUpstreamAndTheGateCheckEachOther`, `TestTheDemoWithContainers` |

## What I found with this list

Two rows were empty when I wrote this file, and both were real holes:

- **S, hacked upstream.** I had thought about what it can *read*, but not about what it can *write*. I tried it: an upstream answered with `Set-Cookie:
  __Host-zerogate-session=...`, and the browser of Alice was Mallory from then on. Everything that she did was in the log as Mallory. The same also worked in
  a `103 Early Hints`, which comes before the answer, and there nobody looked at the headers at all.
- **S, provider.** The gate refused an RSA key with the exponent 1, because everybody can sign for it. But there are also such keys for Ed25519, and one of them
  is simply 32 zeros. A program that has forgotten to load its key could publish this.

## What is left

These are not mistakes. I know about them, and somebody must decide if this is good enough.

| | What can still happen | What helps |
|---|---|---|
| S | **A stolen cookie or token works** until it is over | Short times, and `devices` in the rules |
| S | **A stolen laptop is a good device** | Certificates that are good for some days only |
| S | **Who owns the provider can be everybody** | Nothing in the gate. This is the price for one login for everything |
| T | **A hole in Go is a hole in the gate.** All of the HTTP and TLS is from there | `govulncheck` in CI, also each week without a change. And then build it again |
| T | **The images that I build from have no fixed hash.** So a new one comes in without a question, a good one or a bad one | With a hash, somebody must bring in each security update by hand |
| R | **Who is root on the computer of the gate can write false lines from now on** | Send the log to another computer too |
| R | **The log says what was allowed**, and not what was in the request | The log of the upstream. Both have the same number |
| I | **The gate can read everything.** TLS ends here | So nothing else should run on this computer |
| D | **Who has very many computers can still fill the line** | The provider of the network |
| E | **The rules do not see what is in a form**, or how the upstream finds its pages | Allow only the paths that somebody needs |
| E | **A hole in Linux is a way out of the container** | Updates, or a virtual machine |

More details are in the [limits](README.md#limits). If you change something in the picture, such as a second provider or WebSocket, begin with the six questions again.
