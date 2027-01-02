# Journal

What each work session added, newest first. Read the entry, open the files it names, then try
to answer the questions without looking.

## 2027-01-02: 11 rolecall, which statements are about this?

**Built:** the second part of rolecall. `rolecall statements account.json user/bob s3:PutObject arn:aws:s3:::shop/logo.png` prints all statements that are about
this request, from the policies of Bob, his groups, his limit, and the role that he wants to take. It does not say yet if he may do it. There are 422 tests, before
there were 241. They also pass with Python 3.11 and 3.12.

**Main idea:** `s3:Get*` fits to `s3:GetObject`. This looks like one line of code, and there are two problems. First, a person in the account writes the pattern, and with
enough stars he can stop a simple matcher for a very long time. Second, sometimes the right answer is not yes and not no. In the policy is `${aws:PrincipalTag/team}`, and nobody
can read the team in the file. So there are three answers: yes, no, and "it depends on ...".

**How it works:** `wildcards.py` compares a pattern with a text. It goes through the text once, and remembers all places in the pattern where it could be. This set of places is one
number, and each bit in it is one place. `variables.py` puts in the values. `match.py` has the three answers in the class `Fit`, and the rules for actions, resources and
principals. `find.py` collects the policies.

**Security point:** if somebody writes `if fit:`, then Python makes a yes or a no out of "it depends", and nobody notices it. So a `Fit` does not allow this, and there is an
error. And "it depends" is only there if it matters. If nothing in the world could make it fit, the answer is no. If everything depends on something, nobody reads it any more.

**Mistakes and surprises, found by trying it:**

- The tool found a hole in my own example. There is a folder for each team, `shop-files/${aws:PrincipalTag/team}/*`, and next to it `shop-files/home/` with the folders of all
  people. I asked about the folder of Bob, and the answer was "it depends on the team". I had not expected this. But it is right: a team with the name `home` could write into
  all of them.
- My plan for the speed was wrong too. The work is (letters in the text) x (letters in the pattern), so I thought that nothing can go wrong. But to prepare the pattern, the time grows with the *square* of its
  length. 10,000 letters needed 5 milliseconds, and 400,000 needed 3 seconds. AWS does not allow a policy with more than 10,240 letters, so now a longer text is an error.
- Many matchers remember only the last star, and go back to it. Here this is wrong, because a star in the middle of a field stops at a colon. `*:a*b` fits to `x:ac:ab`, but
  only if the first star takes more.
- A tag can have a space in its name, such as `Cost Center`. My code did not know this, and a test found it.
- `arn:aws:sqs` looks broken, and means every queue. And `NotPrincipal` always hits somebody who has a limit, even if he is in the list of exceptions.
- Amazon does not follow its own documentation. It says that a variable cannot be in the field of the account, and that there is no star in the type of a resource. Policies of
  Amazon do both. So rolecall does not refuse this.

I asked rolecall and another tool, `iam-simulate`, the same 165,194 questions about actions and resources. 92.5 % of the answers were the same, and I looked for the reason of all others. For principals,
I only read its code. I had written that `NotPrincipal` hits a user if only his account is in the list, and there it was the opposite, with a note that nobody has tested it. So I looked again. AWS does not say it at
all. Now it is "it depends".

I also broke the new code in 638 small ways, and the tests noticed 615. The rest is mostly words in messages. In the first round, nobody had tested `"NotPrincipal": "*"`, and an ARN in which only the last field is missing.

**What does not work:** conditions are not checked yet, so a statement with a condition always "depends" on it. rolecall does not know which actions exist. If you write
`s3:PutObjct`, it finds less and does not warn you. And I still have no AWS account. All rules come from the documentation, and where it is not clear, I could not try it.

**Can you explain it?**
1. A regular expression with 8 stars was not finished after 100 seconds, and rolecall needs 5 milliseconds for 5,000 stars. What does it do in another way?
2. Alice has no tag `floor`. In the policy is `NotResource` with `${aws:PrincipalTag/floor}`. Why is the answer not simply yes or no? And why is it no with `Resource`?
3. The limit of Bob allows everything except `iam:*`. Why does rolecall print a line for the limit if no statement in it fits?

**Try it yourself:** in `projects/11-rolecall`, call `python tests/accounts.py account.json`, and then
`rolecall statements account.json role/github-deploy s3:PutObject arn:aws:s3:::shop-files/home/bob/x`. There are two lines with the team. Now repair the hole: in `tests/accounts.py`, look for `folders`, and
write `{bucket}/teams/` in front of the team. Make the file again, and ask again. Which statement is not there any more, and what does the other one still depend on? At the end, take your change back, because the README shows
the old output and a test compares them.

## 2027-01-02: 11 rolecall, read the whole account or nothing

**Built:** the first part of rolecall. `rolecall show account.json` reads the saved permissions of an AWS account, and prints all users, groups and roles with their policies. If something is missing in the file, or not clear, it stops and says where. There are 241 tests. They also
pass with Python 3.11 and 3.12.

**Main idea:** the next parts will say "nobody here can become an admin". This sentence is only true if the tool has seen everything. If half of the file is missing, the admin is in the other half, and the answer looks good. So before the first clever question, there is a boring one: is this
really the whole account, and did I understand each word?

**How it works:** `reader.py` reads JSON strictly and knows nothing about AWS. `policy.py` makes typed statements out of a policy. `account.py` reads users, groups, roles and policies, and looks if everything that is named is also there. `show.py` prints it. In `tests/accounts.py`, a small
company is made in code, so there are no real accounts in this repository.

**Security point:** `NotAction` means "everything except this". If a tool does not know this word and skips it, or puts it into the same list as `Action`, it says the opposite of AWS. So a word that rolecall does not know is an error and never skipped. And `NotAction` has no list
of its own. It is the same type as `Action`, with `inverted=True`, so that the next parts cannot forget it.

**Mistakes and surprises, found by trying it:**

- The plan said: look for `IsTruncated`, and then you know if a part is missing. This is not enough. I used the real command line of AWS with a copy of AWS on my own computer (`moto`). With `--max-items`, it removes `IsTruncated`, and only writes a `NextToken`. With the plan alone, rolecall would
  have read half an account and said nothing.
- With `--filter`, somebody can save everything but the roles. No name is missing then. But AWS writes next to each policy how many have it. So rolecall counts too, and if the numbers are not the same, there is a warning and exit code 3.
- I saved a policy with `"Action": "iam:*", "Action": "s3:GetObject"`. In the export there was only `s3:GetObject`, without a warning, because the command line also reads JSON with Python. AWS says that it still follows such old policies, and that both count. So somebody is nearly an admin, and the
  file shows a harmless user. rolecall cannot see this. It is in the Limits, with a way to see the original text (`--debug`).
- My own mistake: I had written `if identity.boundary`. In Python, an empty text is false. So a limit with an empty name was the same as no limit. I did not see it. A test that puts wrong values into each place of the example found it.
- `moto` has 1,644 real policies from Amazon in it. All of them can be read. This was important, because a strict tool that refuses good policies is useless.

I broke the code in 618 small ways. First, the tests noticed 559, and now 568. One gap was real: no test had a role with a limit. The other 50 are mostly words in messages.

**What does not work:** I have no AWS account, so I never compared it with the real AWS. I could not find out what AWS does with each kind of empty list, so all of them are errors. And if the limit of a user is missing in the file, nobody notices it. `moto` does exactly this: it forgets the
limits of users.

**Can you explain it?**
1. Why is a field that rolecall does not know only a warning, but a word in a policy that it does not know is an error?
2. Somebody saves the account with `--filter` and without the roles. Every name in the file is there. How can rolecall still see that something is missing, and which role would it not notice?
3. Why does rolecall keep `v1` of a policy, if only `v2` is in force?

**Try it yourself:** in `projects/11-rolecall`, call `python tests/accounts.py account.json`. Then take the limit of Bob away: `jq 'del(.UserDetailList[1].PermissionsBoundary)' account.json | rolecall show -`. There is no warning, and the exit code is 0. Now look at the policy `no-iam` in
`account.json`. Which number there shows that a limit is missing? Write a check for it. `_compare_counts` in `account.py` is almost the same. Then run `rolecall` again, and the tests too.

## 2027-01-02: 11 rolecall, the plan for a new project

**Built:** no code yet, only the plan. All boxes of projects 01 to 10 are ticked, so the roadmap gets a new project: rolecall, with 8 boxes. It will read the saved permissions of an AWS account, and say who can do what.

**Main idea:** the ten projects look at passwords, files, logs, networks, programs and one gate. Nothing looks at the cloud. There, often nobody has to break in. Somebody has a permission that looks small, and with it he can give himself all others. In a list of 200 policies, no person sees this. A program can, because it is a graph:
who can become whom?

**How it works:** `ROADMAP.md` has the boxes, and each one needs the one before. First read the account, then match patterns, then decide about one question (`can`). Only after this come the big questions: what is dangerous, which path goes to admin, and which permissions does nobody use.

**Security point:** the tool never asks for an AWS key. The owner saves a file with one command, and rolecall reads the file. So a hole in rolecall cannot change anything in the account. But the file is also a map for an attacker, so it does not belong in Git.

**Mistakes and surprises, found by trying it:** I tested the plan with small scripts, before writing it down. I used `botocore`, the library below the AWS command line, and without any AWS account.

- A policy in which `Effect` is written two times, first `Deny` and then `Allow`, comes out of `botocore` as `Allow`, without a warning. JSON in Python keeps only the last one. So the first box says that a doubled key is an error. But if the AWS command line has already removed it, rolecall cannot see it any more.
- The easy way to match `*` is a regular expression, with `.*` for each star. With 5 stars and 100 letters it needed 0.09 seconds, and with 6 stars 1.5 seconds. With 8 stars and 120 letters it was not finished after 100 seconds, and I stopped it. So one strange policy could stop the whole tool.
- `fnmatch` from Python is also wrong here. For it, `[x]` means "the letter x", and in a policy it is only a name with brackets.
- The export has a field `IsTruncated`. If it is true, a part is missing, and the tool would say "nobody is admin" about an account that it has only half seen.
- There is nothing in the export about organization policies, the policies of buckets, or MFA. So "yes" will often mean "yes, if nothing else forbids it", and the tool has to say this.

**What does not work:** there is nothing to run. I have no AWS account here, so later I cannot compare the answers with the real AWS. The tests will use cases from the rules that AWS has written down, and the README must say this.

**Can you explain it?**
1. A user has only one permission: he can write a new version of a policy. Why can this be the same as admin?
2. Why does the tool read a file, and not ask AWS with a key? What is worse with the file?
3. `can` does not know from which network somebody comes, but the policy asks for it. Why is "no" a bad answer here, and "yes" too?

**Try it yourself:** call `python3 -c 'import json; print(json.loads("{\"Effect\": \"Deny\", \"Effect\": \"Allow\"}"))'`. Which one is left? minisiem already has an answer to this: look for `_no_repeats` in `projects/09-minisiem/src/minisiem/reader.py`, and say what it does with the same text. The first box needs the same idea.

## 2027-01-02: 10 zerogate, random input, a closed container, and a list of all threats

**Built:** zerogate is finished, and so is the last box of the roadmap. There are 8 *fuzz tests*, which give random input to the gate. It runs in a container with nothing in it but the gate, and there is a list of what is in it (an *SBOM*). `THREATS.md` says what can go wrong. There are 276 normal tests in Go,
before there were 262.

**Main idea:** all my tests only try what I have thought of. This time, I wanted to find what I have *not* thought of. There are two ways. A machine changes an input a million times, and looks if something strange comes out. Or I take the picture of the whole system, and ask the same six questions about each part. They are called
*STRIDE*. I did both, and the questions found more than the machine.

**How it works:** each `fuzz_test.go` has a question that is always the same, such as "did the rules allow everything that the upstream gets?". `fuzz.sh` runs all of them. In the `Dockerfile`, one image builds the gate, and only the finished program goes into the other one, which has no shell. `cmd/sbom` reads from this
program what it was built from. `threats_test.go` looks if each test in `THREATS.md` really exists.

**Security point:** there was a real hole, and 262 tests did not see it. I had always asked what a hacked wiki can *read*. It gets no token and no cookie. But what can it *write*? It answers with `Set-Cookie`, and gives Alice the session of Mallory. From then on, the log says "mallory" for everything that Alice does. I tried it, and
it worked. It also worked in a `103 Early Hints`, an answer before the answer, and there nobody looked at the headers at all. Now the gate takes its own cookies out of each answer, and writes a warning.

**Mistakes and surprises, found by trying it:**

- The second hole: a key of 32 zeros. For RSA, the gate refused keys for which everybody can sign. But for Ed25519, there are also some, and with 32 zeros, one fixed signature was right for a quarter of all texts. My first fuzz test had this key in it and said that all was fine, because it tried only one text. I found it because I did not
  believe the test.
- The fuzzer found a small one alone, after one second. If there was a strange space in front of the name of a cookie, the gate took it away, and so a broken cookie became a good one. Nobody can steal something with this, but a gate must not invent cookies.
- Most of the time, the fuzzer did nothing. Go needs up to a minute to make one interesting input shorter. With a limit for this, it tried seven times as many inputs in the same 20 seconds.
- I broke the code in 47 small ways, and the container in 9. In the first round, the tests did not notice 6 of them, and in the last round still 2. Two times, I thought that they had noticed it, but the program could not even be built. Now all 56 are noticed.
- In the container, the gate sees all clients of this computer as `172.19.0.1`. A rule with `networks` is worth nothing there.

The program in the image and the one that I built next to it have the same bytes, and there is a test for this. I checked the SBOM with the Python library of CycloneDX, and logged in with Chromium through the containers.

I could not get the real images here, because the servers were not reachable. So I tested with images that I made myself. `govulncheck`, which knows the known holes in Go, also needs the internet. Both run in CI, and so for the first time after this commit.

**What does not work:** a fuzzer that finds nothing is no proof. It only says that it found nothing in this time. The container does not help against a hole in Linux. And the biggest risks are still there: who steals a cookie is this user until it is over, and who owns the provider can be everybody.

**Can you explain it?**
1. The wiki is hacked, and gives Alice the session of Mallory. Why can the encryption of the cookie not stop this? And what does Mallory win, if she can already change every page of the wiki?
2. Random input finds a crash easily. Why does it not find a gate that lets the wrong person in? What must a fuzz test have for this?
3. An intruder can run his own code in the gate. What does he not find in this container, and what can he still do?

**Try it yourself:** in `projects/10-zerogate`, make a small mistake. In `internal/policy/path.go`, in the line with `encoded`, write `%[0-9]{2}`, so that the letters are forgotten. First call `go test -run Fuzz ./internal/policy`. This only tries the inputs that are written down, and it says `ok`. Now call
`go test -run '^$' -fuzz FuzzPath -fuzzminimizetime 100x ./internal/policy`. I needed between 5 and 37 seconds. What did it find, and how would you use this to open `/admin`? At the end, take your mistake back, and delete the new folder `internal/policy/testdata`.

## 2027-01-02: 10 zerogate, a log that nobody can change in secret

**Built:** zerogate writes down who did what, and `zerogate verify-log` finds each change that somebody makes later. There is also `new-log`, which makes the key, and a page with numbers for Prometheus. There are 262 tests in Go, before there were 220.

**Main idea:** the normal way is a *hash chain*: each line has the hash of the line before. But who can write into the file can also calculate all hashes again. With a secret key it is the same, because the gate needs the key, and who breaks in reads it. So each line has its
own key. The gate makes the next key with a hash, and writes it over the old one. There is no way back. So an attacker finds only the key for the next line, and everything before is safe. This is called *forward security*.

**How it works:** `key.go` has the keys: `next` makes the next one, and `sign` puts the MAC at the end of a line. `log.go` writes the line, and then the state, which is a file with only the next key. `verify.go` starts with the first key and goes through all lines. In the gate, `announce` in
`audit.go` writes `allowed` before the upstream gets the request.

**Security point:** the time of the line is as important as the MAC. Normally, a log gets its line when the request is over. So Mallory starts an export, kills the gate, and there is nothing. Now the line comes first. And if it cannot be written, because the disk is full, nobody comes in. The
price is that a full disk closes everything. I think that this is right for a gate, but for a shop it could be wrong.

**Mistakes and surprises, found by trying it:**

- I killed the gate 40 times with `kill -9`, with as many requests as possible. Four times, the line was in the log, but the state did not know it yet. Without an extra step at the start, the next line would get the same number, and it would look like an attack. All 311,112 lines were good.
- Who deletes a file that is open does not stop the program that writes into it. All new lines go into a file that nobody can find. So the gate looks every second if its log is still there. In my first version it began a new file, but told nobody. Now it is also a warning on the standard output.
- If somebody cuts off the end of the log, all lines that are left are correct. Only the state shows it. Mallory can write another number into the state, but he does not have the key for this number.
- An attacker can also attack the command that verifies. With the number 1000000000000000000 in a line, it would calculate keys for years. So there is a limit.
- On a disk of 64 KB, 92 requests came through and then none. The beginning of the last line was already on the disk, and the gate has to take it away again. Otherwise, the log looks as if somebody had changed it.

I broke the new code in 441 small ways, and the tests first noticed 404. One gap was important: nobody tested a line with more than 64 KB, and the reader of Go stops there if you do not tell it something else. Now there are tests for this, for a full disk at the start and for some more. The 21 that are left
make no real difference, for example a file that is not closed before the program ends.

I could not get `promtool`, the checker of Prometheus, because its server was not reachable from here. So I read the page with the parser from `prometheus_client`. I also wrote a second `verify-log` in 10 lines of Python, and both say the same.

**What does not work:** who is root on the computer of the gate can write false lines from now on, and he can delete everything. The log only shows this, and it does not stop it. Who has an old backup of the state has an old key. If the computer loses its power, the lines of the last second can be lost, and it looks
the same as an attack.

**Can you explain it?**
1. Mallory is root on the computer of the gate since line 5000. Which lines can you still believe, and why? What would be different with one HMAC key for all lines?
2. He deletes the last 10 lines, and writes the right number into `audit.state`. Why does `verify-log` notice it? And why can it not notice it if he has a copy of the state from yesterday?
3. Why are there two lines for a request that goes through, but only one for a request that is refused?

**Try it yourself:** in `projects/10-zerogate`, follow "Who did what" in the README until `verify audit.log` says that everything is good. Stop the gate, and be Mallory: keep only the first two lines (`head -2 audit.log > x; cp x audit.log`), and write `3` into the state (`sed -i 's/^[0-9]* /3 /' audit.state`).
First say what `verify-log` will answer. Then break it: in `key.go`, in `next`, write `next.secret = k.secret`, so that the key is always the same. Which two tests fail? Build it again, begin a new log with new files, and do the same attack. What does it say now?

## 2027-01-01: 10 zerogate, nobody can take everything

**Built:** zerogate counts now. Each user can only send so many requests in a minute, and only have so many open at the same time. Strangers have their own limit for each address, and there is one for connections too. If a service does not answer, a
*circuit breaker* says so at once, and nobody waits for it. There are 220 tests in Go, before there were 190.

**Main idea:** the number is not the hard part of a limit. The hard part is the question *for whom* a request counts. With a limit for each address, an attacker takes a thousand addresses, and a whole office behind one address shares one limit. So the gate first finds
out who it is, and then counts for the name. Only for strangers, it takes the address, because everything else that they say could be a lie.

**How it works:** in `limits.go`, `caller` says for whom a request counts, and `enter` asks the two counters. `rates.go` is a *token bucket*, but written as time: each request costs 20 ms, and nobody can owe more than 10 seconds. `places.go` counts what is open now.
`breaker.go` remembers which users got no answer. After three different ones, it opens for 10 seconds, and then three users can try again.

**Security point:** most breakers count requests without an answer. But somewhere there is a page that is always too slow. Mallory opens it five times, and the wiki is closed for everybody. So a thing that should protect the service becomes a weapon against it. This is why my breaker
counts different *users*. It is the same when it is open: each user has only one chance in each pause. Otherwise, Mallory would always be the first one, and keep it open with his slow page.

**Mistakes and surprises, found by trying it:**

- My first limits were good for the wiki, but not for the other users. Mallory sent as much as he could, and the gate said no 14,400 times in a second. The wiki was safe, but Bob waited 32 ms, and without any limits it was 30 ms. The gate only worked to say no. Now this "no" comes one second
  late. A connection can only ask again after the answer, so there are only 200 in a second, and Bob waits 0.7 ms, as if nobody was there.
- The first limit for a user was 200 requests at once. In Chromium, I opened a page with 150 pictures and loaded it again quickly. Half of the pictures were missing. Now it is 500.
- If the wiki hangs for a moment, all requests from this moment fail much later, and together. They would open the breaker when the wiki works again. So a failure does not count if somebody got an answer after this request began.
- A user who sends too much would fill the disk with lines in the log. Now there is one line in 10 seconds about him.
- One old test failed on `main`, but not always: 6 of 40 times. The JSON package of Go changes its messages on purpose. Sometimes it says "cannot", and sometimes "unable to", so that nobody depends on them. My test did. It is repaired.

I also stopped the small upstream with `kill -STOP`, opened 800 connections that say nothing, and did it again with TLS. I broke the new code in 296 small ways, and the tests noticed 282. I looked at the other 14, and they make no real difference, for example 7 lines in the log in a minute, and not 6.

**What does not work:** with 10 addresses, somebody can still take all connections. Who steals the token of Alice can also use up her limit. If there is another proxy in front of the gate, all strangers have the same address. The breaker does not notice it if one page works and all others hang.
And with TLS, each refused connection still writes one line into the log.

**Can you explain it?**
1. An office has one address, and somebody there tries false tokens as fast as he can. Who can still work, who cannot, and why?
2. Why does the breaker count users, and not requests? What could Mallory do with a slow page if it counted requests?
3. The gate forgets a user after 10 seconds without a request. Why can nobody get more requests because of this? And why must the gate forget at all?

**Try it yourself:** in `projects/10-zerogate`, start the three programs from "Try it" in the README, with `> gate.log` behind the last one, and make the functions `get`, `ask` and `visit` from there. Stop the wiki with `pkill -STOP echo`, and call `visit alice` two times. This needs a minute, because
`answer` is 30 seconds. Is the breaker open now? First say it, and then ask as Bob and Carol, and then as Dave. Bring the wiki back with `pkill -CONT echo`. How long must Dave wait, and who closes the breaker? Then break it: at the end of `limits.go`, in `learn`, write `ex.id` and not
`ex.caller`. Each request has another id, so now the breaker counts requests. Which tests fail, and which attack does one of them describe?

## 2027-01-01: 10 zerogate, both sides show a certificate

**Built:** zerogate speaks TLS now, so other computers can use it too. It can ask a client for a certificate, and a rule can say "only with `laptop-7`". It also shows its own certificate to the programs behind it, so they can refuse everybody
else. This is *mTLS*. New certificates work without a restart. `cmd/fakeca` makes certificates to try it. There are 190 tests in Go, before there were 159.

**Main idea:** in normal TLS, only the server shows who it is. With mTLS, the client does it too. This does not replace the login. The token says who the person is, and the certificate says which computer it is. A cookie can be copied, but the
private key of a laptop never goes over the network.

**How it works:** the same happens on both sides of the gate: we show a certificate, and we check the one of the other side. So `certs.go` reads the same three files for both. `watch.go` reads them again every 10 seconds. In `tls.go`, `clientTLS` is for the
clients, `newTransport` for the upstreams, and `device` gives the name in the certificate to the rules.

**Security point:** one line that is missing can open everything here. If a program in Go wants certificates from its clients, but nobody says from which CA, it takes all CAs of the computer. I tried this in a copy of my code. Then a certificate from a
public CA was good as `laptop-7`. The other point is that there must be three CAs. If one CA signs for the laptops and also for the gate, a laptop can go directly to the upstream and write `X-Zerogate-User: admin`.

**Mistakes and surprises, found by trying it:**

- TLS checks a certificate only at the beginning of a connection. I kept one open, and took the CA of the laptop away. Without an extra check, the laptop could go on. So now each request is checked again. This needs less than 0.1 ms.
- I wanted a rule like "forbid the stolen `laptop-7`". But nobody must show a certificate, so the thief simply does not show it, and the rule does not fit. Now this is an error at the start. Only `allow` can have `devices`.
- Who writes `client_ca` into the settings probably believes that now only his laptops come in. But if no rule asks for them, everybody comes in as before. This is also an error now.
- The function of Go that reads a file with CAs says nothing if one of them is damaged. I read them myself, and count them.
- A new certificate is two files, and nobody can copy two files at the same moment. In between, they do not fit to each other. The gate keeps the old ones, writes one line into the log, and tries again.
- I thought that a connection that goes on with an old one (*session resumption*) could be a way around a new CA. But Go 1.27 checks this again. I left it as it is, and there is a test for it.

I also logged in with Chromium, with no certificate, with `laptop-8` and with `laptop-7`, and only the last one could open `/admin`. I broke the new code in 322 small ways, and the tests noticed 315. Five of the others were real gaps, for example a message
at the start, and have tests now. The last two are errors that cannot happen, and a file that is not closed.

**What does not work:** a stolen laptop is a good device until its certificate is over, because the gate reads no lists of bad certificates. The upstream does not learn which device it was. Who opens `http://` gets an error, and is not sent to `https://`.
There is only HTTP/1.1. And one client can still take all of the gate for himself, because nobody counts.

**Can you explain it?**
1. Alice has a good token, and the thief has copied it. She uses `laptop-8`. Why can he read `/help`, but not `/`? What must he steal to get more, and why is this harder?
2. Why does `"effect": "deny", "devices": ["laptop-7"]` not keep a thief out? What can you do instead, without a restart?
3. Why are there three CAs in the example? What can `laptop-7` do if the upstream believes the same CA as the gate?

**Try it yourself:** in `projects/10-zerogate`, call `go run ./cmd/fakeca`, and start the three programs from "Certificates on both sides" in the README. Make the functions `get`, `ask` and `laptop` from there. Now you are the admin, and somebody has stolen
`laptop-7`. Make a new CA with `go run ./cmd/fakeca --folder demo-certs/new`, and copy only `demo-certs/new/device-ca.pem` to `demo-certs/`. What happens to `laptop-8`? First say it, and then ask. Which line in the log tells you that the gate has seen the new file? Then
break it: write `hello` into `demo-certs/device-ca.pem`. Who can come in now, and is this the right decision? Look for "The old ones stay" in `watch.go`, and find a reason for it and a reason against it.

## 2027-01-01: 10 zerogate, what no rule allows is forbidden

**Built:** zerogate now knows who may do what. The rules are a list in the settings. They can ask for the user, his groups, the service, the path, the method, the time and the network. There is also a command, `zerogate test-policy`, which asks the
rules about requests from a file. The groups come from the token, and the fake provider can give some. There are 159 tests in Go, before there were 132.

**Main idea:** the answer is no until a rule says yes. This is *default deny*. So a mistake, or something that I have forgotten, closes a door and does not open one. The first rule that fits decides, as in a firewall. I have also thought about "a deny always wins",
as in the cloud of Amazon. But then I could not write "only the admins see `/admin`, and the staff sees everything else" in a simple way.

**How it works:** after the login, `decide` in `permission.go` gives the request to `Decide` in `policy.go`. It goes through the list, and `fits` checks all conditions of a rule. `rules.go` reads the rules from the settings and refuses the ones with a mistake, and
`examples.go` is the command for the tests. It uses the same `Decide`, so a test cannot say something else than the gate.

**Security point:** the gate reads a path, and then the program behind it reads it again. If they do not understand it in the same way, the rules were asked about the wrong page. `/help/..;/admin` is something in `/help` for the gate, but Tomcat opens
`/admin`. I do not repair such paths, I refuse them (`path.go`). The other point is what to do if the gate does not know something. If a token says nothing about groups, Alice could be a contractor or not. So rules that allow do not fit, and rules that
forbid do fit. It is the same with `/ADMIN`.

**Mistakes, found by trying it:**

- I did not want to believe my own list of tricks, so I took three real programs: Express, Tomcat and nginx. I forbade `/admin`, and sent 7231 strange paths. Without the checks, Alice came to an admin page 2, 231 and 488 times. With them, 0, 0 and 24 times. The
  24 are all like `/admin.x`. In nginx, `location /admin` means every name that begins like this, and the gate cannot know it. This is in the README now.
- For Go, `GET http:admin/users` is a correct request. I thought that the gate would not know the host. But it did, and the path was empty, so no rule for `/admin` would fit. I looked at what the upstream gets without the check, and it was `GET admin/users`. So a
  path must begin with `/`.
- I also tried `oidc-provider`, a provider of other people, in Chromium. The login with groups works, but only with one change in its settings. Normally, it does not write the groups into the token. Then Alice could only read the help, and the log said why.
- My test with somebody in 200 groups failed, because the token was larger than 8192 bytes, and the gate takes no such token. I left this limit, and wrote it down.
- `zerogate test-policy` should work in CI. But reading the settings also read the file with the password for the provider, and this must never be in CI. So now only the gate reads it.

Two traps I saw before. In Go, a list that is missing becomes `[]` in JSON. So in the cookie of the session, "we do not know the groups" would become "he is in no group". Now there is an extra field for it. And a browser throws away a cookie with more than 4096 bytes,
so the session has only the groups that a rule names.

I broke the new code in 389 small ways, and the tests noticed 378. One gap was real: nobody tested a session that is still too large for a cookie, and now there is a test. The others make no difference, or are errors that cannot happen.

**What does not work:** the gate does not see what is in a form or after the `?`. Who leaves the group of the admins can use it until the session is over. Some good addresses are refused, for example the ones of GitLab with `%2F`. And there is no TLS yet, so the gate
still only listens on this computer.

**Can you explain it?**
1. Alice may see `/help`, and `/admin` is forbidden. She sends `/help/..;/admin`. What does the gate see, what does Tomcat see, and why is a 400 better than repairing the path?
2. A token has no list of groups. Why does a rule with `deny` for contractors fit, and a rule with `allow` for the staff not? What could an attacker do if both did not fit?
3. `"groups": []` in a rule is an error, and the gate does not start. What are the two things that it could mean, and which one is dangerous in a rule with `allow`?

**Try it yourself:** in `projects/10-zerogate`, copy `examples/zerogate.json` to `/tmp/mine.json`, and move the rule "staff uses the wiki" to the top. What can Alice do now? First say it, and then ask
`go run ./cmd/zerogate test-policy --config /tmp/mine.json --tests examples/policy-tests.json`. Why does it also say that "contractors only read" decides in no test? Then put it back, and write a new rule: Bob may change pages in the wiki, but only on Saturday. Write
two tests for it first, one for Saturday and one for Sunday, and look how they fail.

## 2027-01-01: 10 zerogate, a login in the browser

**Built:** people can now log in to zerogate with a browser, and not only programs with a token. Who has no session goes to the identity provider, logs in there, and comes back to the page that he wanted to see. This is
*OpenID Connect*. There is also a page to log out, and the fake provider has a login page now. There are 132 tests in Go, before there were 94.

**Main idea:** the login goes through the browser, and the browser is not a safe way. Somebody can read the address, change it, or send it to another person. So nothing that comes back is believed because it came back. It must fit to
something that only we know.

**How it works:** `Begin` in `login.go` makes three random numbers, and sends the browser away. `Finish` is for the way back. It checks `state`, gives the code to the provider together with the PKCE verifier (`provider.go`), and checks the
`nonce` in the answer. Then the browser gets its session. The gate remembers nothing: everything is in encrypted cookies (`cookies.go`), with a key that is new at each start. So I have no list of sessions, and no key on a disk. But I also cannot
end one single session before its time.

**Security point:** the three numbers look the same, but each one stops another attack. `state` stops Mallory from giving Alice *her* login, so that Alice writes her secrets into the account of Mallory. PKCE stops her from using a code that she
found somewhere. `nonce` shows that the ID token is the answer to this login, also if a provider ignores PKCE. And a cookie has the name of its service in the encryption, as *associated data*. I switched this off in a copy, and
then the session of the wiki was good in the shop, and the cookie of a login that had just begun was good as a session, for a user without a name.

**Mistakes, found by trying it:**

- A cookie is a new danger, because the browser adds it alone. In Chromium, I made a page on another port of the same host, with a form to the wiki. Without an extra check, the wiki got a `POST /transfer` from Alice. `SameSite=Lax` does not help
  here, because for a browser this is the same site. In minisiem I had seen this already, so here I looked for it from the beginning.
- I also tried `SameSite=Strict`. It sounds better, but then nobody can log in, because the way back from the provider counts as another website.
- I tested with `oidc-provider`, a library of other people. It refused my secret, because there was an `é` in it. The standard allows only ASCII, and my check of the settings took everything. Now it is strict, and this also finds the
  invisible bytes that some editors write. After this, the login worked with all three algorithms.
- A browser throws away a cookie with more than 4096 bytes. An address with many `\` would have made it larger, because JSON writes each of them as two bytes. My first test was green, because I had allowed 6000 bytes in it.

I broke the new code in 419 small ways, and the first tests missed seven real things, for example the limit of 10 minutes for a login. Now they notice 357. What is left are mostly texts of messages, and errors that cannot happen. I also sent
60,000 damaged requests. No false user reached the upstream, and no answer sent the browser to a strange address.

**What does not work:** there are no rules, so Alice can still open everything. In a browser, only names with `localhost` work, because the cookies need https for all others, and there is no TLS yet. Two logins in two tabs disturb each other. And
the logout only deletes the cookie in this browser: who has a copy of it can use it until the hour is over.

**Can you explain it?**
1. Mallory has the code of Alice and begins her own login, so the `state` is right. What does the provider calculate, and why does it refuse her?
2. The callback has a correct `state`, but it comes from another browser. Which line in `Finish` stops this, and why is the value in the address not enough?
3. `SameSite=Lax` is on the cookie. Why does the gate also look at `Sec-Fetch-Site` and `Origin`? And why not for a request with a token?

**Try it yourself:** in `projects/10-zerogate`, start `go run ./cmd/echo`, `go run ./cmd/fakeidp` and `go run ./cmd/zerogate run --config examples/zerogate.json` in three terminals, open <http://wiki.localhost:8600/>, and log in. Now be the
thief: press F12, copy the value of the cookie `__Host-zerogate-session`, and call `curl http://wiki.localhost:8600/ -H "Cookie: __Host-zerogate-session=VALUE"`. Who are you? Try the same with `shop.localhost`. Then log out in the browser at
`/.zerogate/logout`, and try the copy again. And after a restart of the gate? Now be Mallory, and begin a login, but do not open the last address:
`address=$(curl -s -D - -o /dev/null http://wiki.localhost:8600/ -H 'Accept: text/html' | grep -i '^location' | cut -d' ' -f2 | tr -d '\r')`, and then
`curl -s -o /dev/null -w '%{redirect_url}\n' "$address" -d user=mallory`. Open what it prints in your browser. What would happen if `Finish` did not check `state`, and which test says this?

## 2027-01-01: 10 zerogate, a text that everybody can write

**Built:** zerogate now knows who somebody is. Each request needs a *token* (JWT), a text in which an identity provider says "this is Alice", with a signature. The gate checks it, and tells the upstream the name in
`X-Zerogate-User`. There is also a small false provider, `cmd/fakeidp`, to try it. There are 94 tests in Go now, before there were 53.

**Main idea:** a token is only base64. Everybody can read it, and everybody can write one that says "I am admin". Only the signature makes it true. So the program must not believe anything in it before, and this is harder than it
sounds, because the token itself says how it wants to be checked.

**How it works:** `Verify` in `token.go` goes step by step: the header, then the key, then the signature, and only then what the token says. `keys.go` reads the public keys of the provider (JWKS). `source.go` gets them every
5 minutes, and also at once if a token names a key that we do not know. The signatures themselves are from the library of Go. I did not take a package for JWT, because most of the famous mistakes are not in
the mathematics, and I want to be able to explain them.

**Security point:** the header of a token has `alg`, the name of the algorithm. With `none`, there is no signature, and some libraries said "correct". The other trick is *key confusion*. `RS256` has two keys, a private one and a
public one. `HS256` has only one password for both sides. An attacker writes `HS256` and signs with the public key, which everybody can download. A bad library takes the same public key as the password, and it fits. In
my code, the key decides the algorithm, and not the token. So there is no key for which `HS256` is right.

**Mistakes, found by trying it:**

- With `without_login`, the gate crashed at the start, because it still wanted to build the part that checks tokens, and this had no address. The old tests found it.
- I made a new key at the provider, and Bob was refused. This is the price of the pause: an attacker can invent names of keys, so the gate asks the provider only once in 10 seconds, and it had just asked. Now this is in the README.
- I was not sure if `admin` with a space at the end is a real attack, or only an idea. So I switched my check off in a copy. The upstream saw `admin`, because HTTP deletes the space.
- The race detector found two goroutines that used the same log without a lock. This was only in my test, but it would have failed in CI sometimes, and nobody would have known why.

I broke the code in 412 small ways, and the tests noticed 374. Three gaps were real, for example an answer of the provider that breaks off, and they have tests now. What is left are mostly texts of messages. I also sent 300,000
damaged tokens, and none came in. And PyJWT, a library of other people, made tokens for all three algorithms that zerogate accepts, and it could read the ones of my false provider.

**What does not work:** there is no login in the browser, so somebody must get the token and send it. There are no rules, so Alice can open everything. A stolen token works until it is over. There is no TLS, so the gate
still only listens on this computer.

**Can you explain it?**
1. An attacker downloads the public key and signs a token with it as `HS256`. Why does this work with a bad library? And which line in `keys.go` or `token.go` stops it here?
2. The provider has deleted a stolen key. Why is it not enough that the gate asks for new keys when it sees an unknown name? And why do the old keys end after one hour if the provider does not answer?
3. Why does the upstream not get the token, although the name in it is correct?

**Try it yourself:** in `projects/10-zerogate`, start `go run ./cmd/echo`, `go run ./cmd/fakeidp` and `go run ./cmd/zerogate run --config examples/zerogate.json` in three terminals. Get a token with
`token=$(curl -s http://127.0.0.1:9100/token -d user=alice)`, and look into it: `echo "$token" | cut -d. -f2 | basenc --base64url -d` (at the end it says "invalid input", because a token leaves out the `=`). Use it with `curl http://127.0.0.1:8600/ -H 'Host: wiki.example.com' -H "Authorization: Bearer $token"`.
Now be the attacker: take a token with `-d audience=shop`, or change one letter, and find the reason in the log of the gate. Then the key is stolen: call `curl -X POST http://127.0.0.1:9100/rotate` two times, and use the token of Alice again.
How long does it still work, and how can a token of Bob make this shorter?

## 2027-01-01: 10 zerogate, a proxy that is hard to trick

**Built:** the core of zerogate, a reverse proxy that stands in front of web programs. This is the last project, and the first one in Go. It takes a request, checks it, cleans it, and gives it to the
program behind it, the *upstream*. There are 53 tests in Go, and CI runs them too. It has no login yet, so it refuses to listen on another address than 127.0.0.1.

**Main idea:** soon, the gate will check who somebody is, and then say it to the upstream in a header. The upstream believes this header. So before all of this, one thing must be sure: nobody but the gate can write
it. This task is mostly about this, and it was more than I thought.

**How it works:** `ServeHTTP` in `gate.go` is the way of one request. Unknown names are refused first. Then `headers.go` deletes what a client must not say, and after this, the gate writes its own headers. Go has a
part for the rest, `httputil.ReverseProxy`. I did not write my own, because small mistakes in reading HTTP are real attacks. My part is what it leaves open.

**Security point:** a client can write `Connection: X-Zerogate-User`. This means: this header is only for the next computer, so do not give it on. A proxy must obey. If it sets its own headers first and obeys
then, the client can delete them. This was a real problem in Go, so its documentation now calls `Director` insecure, and there is `Rewrite`, which runs later. I tried it with `Director`, and three headers of the gate were
gone. The other trick is `X_Zerogate_User`. For Go, this is another header. But a program in Python (WSGI) makes `HTTP_X_ZEROGATE_USER` of both. I tried it with `wsgiref`, and I was `admin`. Now, a header with
something else than letters, digits and `-` in its name is deleted.

**Mistakes, found by trying it:**

- A client that sent only half of its body got no answer at all, and this took seven seconds. My clock of 0.3 seconds had stopped the request, but Go still waited for the rest of the body. I repaired it with more code,
  and with a comment that explained why `ReadTimeout` must be long. Then I tried what the comment said, and it was wrong. With the right `ReadTimeout`, I could delete the new code again.
- I sent damaged requests, and some of them gave a "502, the service does not work". But the service was fine. The client had sent `Upgrade: h\xa6c`, and `ReverseProxy` makes an error of it. So anybody could
  have made it look as if our service was down. Now the gate deletes `Upgrade` before `ReverseProxy` sees it.
- I had written a check that stops an upstream from changing the protocol. When I switched it off, all tests still passed, because Go does this already. So I deleted it. The tests are still there.
- secretsniff, my own project 04, found a password in my new tests. It is a false one, but CI would have been red. Now the test puts it together when it runs.
- One test could not fail. It asked if a request goes to the right one of two upstreams, but both would have given the same answer.

After this, I sent 60,000 more damaged requests. No false header reached the upstream, and no request reached it that was not in the log. I broke the code in 523 small ways, and the tests noticed 459. What is left are
mostly texts of messages.

**What does not work:** there is no login, and no TLS for clients yet. WebSocket does not work, and a download that needs more than 60 seconds breaks off. One client can use all connections. And the list of headers has only the names that I
know. If a program believes another one, somebody must write it into `remove_headers`. Nothing tests the timeout for connecting to an upstream, because this needs a computer that does not answer.

**Can you explain it?**
1. The gate deletes `X-Zerogate-User` from the request. Why must this happen before it writes its own headers? And what does `Connection: X-Zerogate-User` do in a proxy with the wrong order?
2. Why does the gate delete `X_Forwarded_User`, although it is another name than `X-Forwarded-User`? For which programs is it the same?
3. The upstream crashes in the middle of an answer. The status `200` is already sent. What does the gate do, so that the client notices it? What could go wrong if it did nothing?

**Try it yourself:** in `projects/10-zerogate`, start `go run ./cmd/echo` in one terminal, and `go run ./cmd/zerogate run --config examples/zerogate.json` in another one. Now be the attacker: find a header that
sounds like a user, but comes through (one way: `curl http://127.0.0.1:8600/ -H 'Host: wiki.example.com' -H 'X-Company-User: admin'`). Then write `"remove_headers": ["x-company-"],` into the settings, and try it again. Then open
`nc 127.0.0.1 8600`, write nothing, and wait. After how many seconds are you out? At last, remove `r.Header.Del("Upgrade")` in `gate.go`, and run `go test ./internal/gate -run Tunnel`. What has the upstream got now?

## 2026-12-31: 09 minisiem, one attacker in three logs

**Built:** loghunter, netsentry and honeytrap now feed minisiem, and `docker compose up --build --detach` in `projects/09-minisiem/demo` starts everything together. There are 13 new
rules, so now there are 20. With this, project 09 is done. There are 2,139 tests now, before there were 2,008. 8 of them need Docker, and CI runs them.

**Main idea:** each program sees only a part. netsentry sees a port scan, loghunter sees failed logins, and honeytrap sees a visitor. On the internet, each of these happens all day, so their level is
*low*. But the same address in two of these logs is somebody who is interested in us. The rule `one_address_in_two_logs` finds this, and no single program can. This is why people have a SIEM.

**How it works:** every tool has its own names, and `sshd.py` and `tools.py` turn them into ours. After this, the events go through the same check as events from strangers. loghunter does not run as a second program:
minisiem only asks it what a message of `sshd` means. So no line is lost or there twice after a crash, because `collect` had solved this already.

**Security point:** the passwords stay in the honeypot. Its log has real ones, from people who tried the wrong server, and a SIEM is read by many people. And the container that reads the texts of attackers has no
network. If somebody finds a bug there, he cannot send anything out.

**Mistakes, found by trying it:**

- My demo had a hole. The dashboard waited until `collect` was *healthy*. But a false line in the log of the honeypot makes it "unhealthy" for an hour. So an intruder in the honeypot could have kept the dashboard away.
  A test found it, because it waited for ever. Now nobody waits for this.
- In SSH, a client can say "connect me to port 4,294,967,295". This is no port, so minisiem would have refused the event, and the attacker would have been invisible. I saw it in the code, and then I tried it with the
  real honeypot.
- `message repeated 4 times` is one line for four attempts, and rsyslog on Ubuntu writes this. Now it becomes four events. But the first version made nothing at all of "repeated 0 times", so one false line could disappear.
- My own check refused my own rule. `test-rules` said that no case has all three logs and still must not match. It was right.

I broke the new code in 378 small ways, and the tests noticed 346. Three gaps were real, for example the limit for the memory: a line for 100 events must also count 100 times. Now it is 350. What is left are mostly texts
of messages. I also sent 60,000 damaged lines, and each one gave events or a reason.

**What does not work:** the first part of the demo is invented, only the visit in the honeypot is real. netsentry needs a finished capture, so its alerts come late. Somebody who takes another address for each step is not
found by the new rule. The dashboard container has a way to the internet, because your browser must reach it. And I could not get the official Python image here, because Docker Hub was blocked. I tested with an image that I
made myself, with the same Python version. CI builds with the real one, but only after the push.

**Can you explain it?**
1. A port scan is `low`, a failed login is `low`, and a visit in the honeypot is `low`. Why is the same address in two of them `high`? Who could be a false alarm?
2. `Failed password for invalid user root from 192.0.2.20 port 22 ssh2 from 203.0.113.50 port 40200 ssh2`: who did it, and how do you know? What would happen to the colleague if the program was wrong?
3. Why does minisiem refuse a line with a wrong name, but never because of a text that the attacker has chosen?

**Try it yourself:** start the demo as the README says, and log in to the dashboard. Open the alert *The same address in two different logs*, and find an event of each of the three logs. Then be an intruder:
`docker compose exec honeytrap python -c "print('rubbish', file=open('/log/events.jsonl', 'a'))"`. What do `docker compose ps` and the page *Sources* say after one minute? Now try to send something out from `collect`:
`docker compose exec collect python -c "import socket; socket.create_connection(('192.0.2.1', 80), 5)"`. At last, write `gte: 3` in `rules/one_address_in_two_logs.yml`, and run `minisiem test-rules rules`. Which
attackers would you miss?

## 2026-12-31: 09 minisiem, a dashboard with a login

**Built:** `minisiem dashboard` shows alerts and events in a browser. `minisiem user` creates people with one of three roles, and `minisiem audit` prints who did what. The history of an
alert now has a name too. There are 2,008 tests now, before there were 1,800.

**Main idea:** a page must not be able to forget its protection. So there is a table, `PAGES` in `dashboard.py`, and each page must have a role there. All requests go through one function,
`_answer`, which asks the same questions in the same order. What is not in the table does not exist.

**How it works:** the password is stored as Argon2id, which is slow on purpose. After the login, the browser gets a cookie with 256 random bits, and the database only has the SHA-256 of
it. Each form also has a token. It is an HMAC of the cookie, so I store nothing, and another website cannot calculate it. There is no JavaScript at all, and a header forbids it.

**Security point:** the attack is called *CSRF*. You are logged in, and open the page of an attacker. This page sends a form to the dashboard, and your browser adds your cookie. I had set
`SameSite=Strict`, and believed that this is enough. Then I tried it in Chromium. From `evil.example`, there was no cookie. But from **another port** of `127.0.0.1`, the cookie was
sent, because for `SameSite`, the port does not count. Only the check of `Origin` and the token stopped it.

**Mistakes, found by trying it:**

- The page of an alert showed the first 100 events. In my demo, 196 logins fail and the last one works, so the most important event was not on the page. No test could tell me this, I had
  to look at it. Now the newest events are first.
- The first start did not work: argparse also checks a default value like something that I typed. This was in this journal already, three entries ago.
- A flood of wrong addresses made all other messages silent, because they had the same name in the list "only once in a minute". Now each kind has its own name.
- The hash for a new password needs 64 MB. 90 logins at the same time would need almost 6 GB. So only one is checked at a time. In the test, it was about 120 MB.

I also switched off the escaping of the pages, to see if the second protection works alone. The script of the attacker was in the page, and Chromium did not run it. I sent about 4,500
requests with random damage, and there was no crash.

I broke the new code in 729 small ways, and the tests noticed 561. One gap was embarrassing: my test for the security headers compared them with the list in the program, so a mistake there
was in both, and the test passed. Now the right values are written in the test by hand. After more tests, it is 590. What is left are mostly texts, and numbers that are a choice.

**What does not work:** there is no second factor. The limit for logins counts for one address, so many addresses together can still try, and they can keep others from logging in. And who
can write to the database file can also change the audit log. The history from before today has no names.

**Can you explain it?**
1. The cookie has `SameSite=Strict`. Why does the form still need a token? And why does the login page check `Origin`, although nobody is logged in there?
2. Somebody types a name that does not exist. Why does minisiem check a password anyway? And why is this name not in the audit log?
3. The API keys are stored with SHA-256, and the passwords with Argon2id. Why is one good enough for the first, and not for the second?

**Try it yourself:** in `projects/09-minisiem`, remove `page.role` from the check in `_make` in `dashboard.py` by writing `if not user.may("viewer"):`, and run
`pytest tests/test_dashboard.py -k role`. What can a viewer do now? Change it back. Then log in twice, with two browsers, and use `minisiem user role NAME viewer --db siem.sqlite3` in
between. What happens at the next click? At last, open the same alert in two tabs, and close it in both.

## 2026-12-31: 09 minisiem, from many events to one alert

**Built:** `minisiem alert update` makes alerts of the new events, and `alert list`, `show` and `set` are for the people who work with them. There is a second kind of
rule, the *correlation*, which counts what other rules find. Four rules are new, and three of them are correlations. There are 1,800 tests now, before there were 1,634.

**Main idea:** one failed login is normal, and five in ten minutes from one address are not. No single event shows this. So a window slides over the events, and for each
event, the program looks at the ten minutes before it. In my demo, 200 attempts give one alert, and the login that worked gives a second one with the level *high*.

**How it works:** the types of a correlation look different, but three of them ask the same question: how many *different* things are in the window? For `event_count`, these
are events, for `value_count`, they are values such as user names, and for `temporal`, they are rules. So `find_complete` in `correlation.py` needs only one counter. And what a
correlation finds is stored like the find of a normal rule. So a correlation can use another correlation, and I needed no extra code for this.

**Security point:** to put many events into one alert is called *deduplication*, and it can hide an attack. If a closed alert took in new events, nobody would see them. So a
new event after closing always makes a new alert. And `acknowledged` is only good for one day, then the alert is open again. The rule "only one alert that is not closed" is
in the database, as a `UNIQUE` index. So it is also true when two programs write at the same time.

**Mistakes, found by trying it:**

- A test that proves nothing, again. For this entry, I wanted to show what happens without `AUTOINCREMENT` for the matches. I removed it, and my test still passed. But the
  danger is real: after `prune`, the numbers begin at 1 again, and the correlation believes that it has already seen the next attack. My test sent five events one by one. It must send
  all five at once. Then I broke 14 more parts of the SQL by hand. Three were not noticed, and now they are.
- `test-rules` wanted something impossible: for a correlation with `gte: 1`, nobody can write a case that must not match. But the README says that people should write such a
  correlation. Now this kind needs only one case.
- My first measurement was wrong. All 200,000 events had the same time, because I had put them into the future, and minisiem corrects this. It said 40 seconds. With the right times,
  it is 12.

An event from the year 1 was a danger too. "Ten minutes earlier" is an error in Python then, and one such event would have stopped all rules. So times are numbers in this part.

I compared the windows with the SQL that pySigma makes, with 3,600 random lists of events. There was no difference in 17,823 windows. I killed `alert update` nine times with
`kill -9`, and the alerts were the same as without it. I broke the new code in 962 small ways, and the tests noticed 908. What is left are mostly texts of messages, and changes that
make no difference.

**What does not work:** an attacker who knows the rule makes four attempts and waits. In the first example of the README, he needs only four, and no correlation finds him. The history of an
alert says when and why, but not who. This needs a login, and that is the next task. And nobody starts `alert update` again and again, so it needs `cron`.

**Can you explain it?**
1. Why is a window that slides better than fixed windows from 8:00 to 8:10 and 8:10 to 8:20? How would an attacker use the fixed ones?
2. What happens to a new event if its alert is `open`, `acknowledged` or `closed`? Why is it dangerous if a closed alert takes in new events?
3. An event arrives an hour late. Why must the program also look at windows that end after it?

**Try it yourself:** in `projects/09-minisiem`, change `gte: 5` to `gte: 4` in `rules/ssh_many_failed_logins.yml`. What does `minisiem test-rules rules` say? Then make a new database with
`python tests/samples.py events.jsonl`, `minisiem add events.jsonl --db new.sqlite3` and `minisiem alert update rules --db new.sqlite3`. Which attacker do you find now? How many people
in an office would give a false alarm? Change it back. At last, remove `AUTOINCREMENT` from the table `matches` in `alerts.py`, and run `pytest -k after_prune`. Which attack would
nobody see?

## 2026-12-31: 09 minisiem, rules that are tested like code

**Built:** `minisiem test-rules` compares each rule with its own test events. Next to `rules/ssh_failed_login.yml`, there is now
`rules/ssh_failed_login.tests.jsonl`. Each line is an event, and says if the rule must find it, and why. A rule without such a file does not pass, and then
`check.sh` and CI are red. There are 1,634 tests now, before there were 1,595.

**Main idea:** a rule can be correct Sigma and still look for the wrong thing. With `Faild password`, it is silent for ever, and silence looks like a
quiet day. `check-rules` cannot see this. Only an event that the rule must find can show it. This is called *rules as code*, or *detection as code*.

**How it works:** a rule was one function before. Now it keeps its three parts: `looks_at` (the logsource), `searches`, and `condition`. So
`rule_tests.py` can ask each part alone. The test event goes through the same code as an event from outside. If `add` would refuse it, the
test refuses it too.

**Security point:** a test that cannot fail is worse than no test, because everybody believes it. An event from Windows is never found by a rule for
Linux, also if the rule is wrong. So it does not count as the event that the rule must not find. And in `a or b`, one event for `a` is enough for a
match, so `b` could be broken. For this reason, each search must fit once, and not fit once. Test events without a rule are a problem too: maybe
somebody deleted the rule.

**Mistakes, found by trying it:**

- I changed our three rules in 92 small ways that are still correct. My first test events noticed only 61. No event said that it was from Linux, and none
  needed the word `/wget` in the rule. I added four events and changed two, and then it was 71. Of the other 21, eight are in the rule for cut command
  lines, six are only capital letters, and seven are details.
- I added a new rule to see if CI becomes red. It did, but five other tests failed too, because the number 3 was written in them. So a good
  rule would also have been red. Now a new rule needs two files, and nothing else.
- I wanted to know if `detect` is slower now. My first measurement said "no", but the folder with the old program was empty, and I had compared
  the new one with itself. The second one was right: 3.6 seconds for 200,000 events, and 3.8 before.

I broke the new code in 245 small ways, and the tests noticed 225. One of the others looked like a useless condition. But I have Python 3.13 here, and with 3.12,
which CI uses, the program crashes without it. Now there is a comment. The other gap was real: if a file has only one line, and this line is bad,
nobody would have noticed two wrong messages after the right one. Now there is a test. I also damaged the files in 60,000 ways, and nothing crashed.

**What does not work:** I wrote the rules and also the events. If I believe something wrong about a log, it is wrong in both, and the test passes. Real
events are better. If a search has a list of ten words, one of them is enough for `test-rules`. And `wget -P /tmp` is still not found, because the rule looks for `/tmp/`. Now
there is a line for this, and it begins with `KNOWN GAP`.

**Can you explain it?**
1. A rule has the condition `a and not b`. One event is found, one is not, and both are right. How can `b` still be wrong? What would an
   attacker do with it?
2. Why is an event from Windows no good test for a rule with `product: linux`? Why is it allowed anyway?
3. Which mistake in a rule can `test-rules` never find? How would you find it?

**Try it yourself:** in `projects/09-minisiem`, write `Faild publickey` into `rules/ssh_failed_login.yml`. What does `minisiem check-rules rules` say, and what does
`minisiem test-rules rules` say? Repair it. Then close the known gap: change `folder` in `rules/download_to_temp_folder.yml`, so that it also finds `wget -P /tmp`. Which
line fails now, and why is this good? (One way: `CommandLine|re` with `(/|\s|$)` at the end.) At last, remove `if rule.looks_at(case.event)` in `_find_gaps` in
`rule_tests.py`, and run `pytest -k another_program`. Which useless test would pass now?

## 2026-12-31: 09 minisiem, rules that find attacks

**Built:** `minisiem detect` compares the stored events with Sigma rules, and `minisiem check-rules` says which rules can be used. Sigma is a format
for rules that many SIEMs can read. There are three rules in `rules/` for the start. There are 1,595 tests now, before there were 1,286.

**Main idea:** a rule works completely, or there is an error. minisiem knows only a part of Sigma. If it skipped what it does not know, the
rule would still be in the list, and I would believe that it works. So a wrong field is an error, and also `event.outcome: failed`, because
the word is `failure`, and also a filter that the condition does not use. One bad rule does not stop the others, but the exit code is 1.

**How it works:** each line of a rule becomes a small function that takes an event and says True or False. `all_of`, `any_of` and `negate` in
`detection.py` make larger functions of them. The condition, such as `a and not (b or c)`, is read in `condition.py`. There is one
method for `or`, one for `and`, and one for `not`, and each calls the next one. This is called *recursive descent*.

**Security point:** a regular expression meets a text from the attacker. Python tries all ways to fit, one after the other. With `^(a+)+$`
and the text `aaaa...!`, every letter more doubles the time. I measured 2 seconds for 26 letters, so 40 letters would need about nine hours. This
is called *ReDoS*. So I took RE2, which never goes back in the text. The price is that it has no `(?!...)`. A rule with this is an error.

**Mistakes, found by trying it:**

- I damaged rule files in random ways. After a few seconds, `!!timestamp` in a file made the YAML library crash, and not with an error for YAML. One such
  file, and no rule at all would have worked. Now only the four types that Sigma needs are allowed.
- A file name with 300 letters also ended the program. `Path.is_dir()` does not say "no" then, it raises an error.
- `detect` without `--arrived-since` did not start. The default was an empty text, and argparse checks a default like something that I typed.
- I compared my program with pySigma, the one of the Sigma project. The first run had 171 differences. All of them came from mistakes in my
  comparison, and not from one of the programs. For example, I had put the fields together with a line break, and one rule looked for a line
  break. After this, there was no difference in 1,185,570 comparisons.

YAML has surprises too: `no` means False, `010` is 8, and `22:22` is 1342. I switched this off, so everything is a text. The schema
already knows which fields are numbers.

I broke the new code in small ways, and the tests noticed 776 of 856. Some of the others were real gaps, for example: nobody would have
noticed if I had mixed up `SourceIp` and `DestinationIp`. I added tests, and then it was 808 of 854. What is left are mostly texts of messages.

**What does not work:** `detect` runs once and prints every event, so 500 attempts are 500 lines. The next tasks make alerts of them. Many rules for
Windows use `windash` or `base64offset`, and these are errors here. A rule also needs events with the right fields. If a program forgets
`event.category`, the rule does not see its events, and there is no message. 100 rules need 59 seconds for 200,000 events.

**Can you explain it?**
1. A rule has a modifier that minisiem does not know. Why is an error better than using the rest of the rule? What would happen in both cases, if the
   modifier is in the selection, and if it is in a filter?
2. Why can `^(a+)+$` stop Python for hours, but not RE2? What can RE2 not do because of this?
3. The rule for SSH has `message|startswith: 'Failed password for '`. What could an attacker do if it was `contains`?

**Try it yourself:** in `projects/09-minisiem`, run `python tests/samples.py events.jsonl`, `minisiem add events.jsonl --db siem.sqlite3` and
`minisiem detect rules --db siem.sqlite3`. Then open `rules/download_to_temp_folder.yml` and be the attacker: write an event into a file that downloads
something to `/tmp`, but the rule does not find it. (One way: what does `cd` do?) Can you change the rule, so that it finds this too? How
many false alarms would it give? At last, change `else "is"` to `else "i"` in `_text_fits` in `detection.py`, and run `pytest -k line_break`. Which
trick works now?

## 2026-12-31: 09 minisiem, events over HTTP with a key

**Built:** `minisiem serve` takes events over HTTP. Every program needs a key, and `minisiem key add`, `list` and `revoke` control them. There
are limits for the number of requests, for their size, for their time and for the connections. There are 1,286 tests now, before there were 1,150.

**Main idea:** the answer is a promise. `200` means that every event is on the disk. Every other answer means that nothing of this request is
stored. So the program that sends always knows what to do. For this, a request is one transaction, and one bad line refuses all of it.

**The limit for requests** is called *token bucket*. Think of a bucket with 120 coins. Each request takes one, and every half second a new one
drops in. So a program can send much at once, but not for long. The answer `429` says how long it has to wait.

**Security point:** the database has only a hash of the key. For passwords, I took Argon2, which is slow. Here I took SHA-256, which is fast, and
this is right too. People choose passwords, so they can be guessed. The key has 256 random bits, and nobody can guess it. With a slow
hash, an attacker could send wrong keys to keep my computer busy.

**Mistakes, found by trying it:**

- FastAPI has `Depends()` to call a function before each request, and I used it for the key. But FastAPI could not read the type of it, because the
  function was inside of another one. It gave no error. It made a parameter `?key=` out of it, and my check did not run. No event came in,
  but only because of a second error. Now the check is a normal call.
- Every answer needed 44 ms. I thought that this was the disk, and I was wrong. Linux waited to collect small packets, and the other
  side waited too. One setting (`TCP_NODELAY`), and it was 0.8 ms.
- Who stopped `serve` right after its first message killed it, and the database was not closed. A new test found this.
- One of my tests failed only sometimes. It said that a head of 100 KB is refused. But this is only true if it comes in
  more than one piece. The test was wrong, and not the program.

uvicorn, the program that reads HTTP, waits for ever for a client that sends nothing. A few of them, and nobody else gets a place. This attack is
called *Slowloris*. It also believes the header `X-Forwarded-For` from this computer, so everybody here could choose his own address. Both are
closed in `server.py`. I tried the same tests without my changes, and eight failed.

I broke the new code in 477 small ways, and the tests noticed 426. One of the others was a real hole: a request can have two lengths, a small one and
"it comes in parts". Without one condition in `api.py`, 2 MB came in with the length 5. The condition was there, but no test. Now there is one.

**One more thing, in `peek`:** after the push, the checks on GitHub were red, but not because of the new code. In project 08, two clocks stop a
process that needs too long: a timer in peek, and a limit of Linux. That day, Linux was some milliseconds faster, and peek said "crashed"
and not "needed too long". On my computer, this was 2 of 12 times without the timer. Linux has two signals for this limit, and I had set
both to the same second, so the one that says why was never sent. Now it comes one second before the other one.

**What does not work:** if the connection breaks before the answer, the program must send again, and then the events are there twice. I
killed `serve` six times while it got 80,000 events: none was lost, and 100 were there twice. `health` does not know these programs, so nobody
gives an alarm if one is silent. And who has the key of `web01` can still say that he is `db01`. Only `minisiem.source` is always true.

**Can you explain it?**
1. Why is SHA-256 enough for a key, but not for a password? What could an attacker do with a stolen database, in both cases?
2. A request has 1,000 lines, and line 500 is wrong. Why is it better to store nothing than 999 events? When is it worse?
3. The key is checked two times, at the beginning and in the transaction. What can happen between them?

**Try it yourself:** in `projects/09-minisiem`, run `python tests/samples.py events.jsonl`, `minisiem key add me --db siem.sqlite3 > me.key` and
`minisiem serve --db siem.sqlite3 --per-minute 3`. Copy the function `send` from the README into a second terminal, with `me.key` in it. Then run
`send events.jsonl` five times. Why is there first a `422` and then a `429`, although nothing was ever stored? Now be the attacker: open
`nc 127.0.0.1 8514`, write nothing, and wait. After how many seconds are you out? Then remove `self._start_timer()` in `connection_made`
in `server.py`, and try it again.

## 2026-12-31: 09 minisiem, collecting logs all the time

**Built:** `minisiem collect` reads log files, syslog (UDP and TCP) and JSON lines, all at the same time, until Ctrl+C. A settings file says
what to read. `minisiem health` shows if every source still works. There are 1,150 tests now, before there were 868.

**Main idea:** the sources can be faster than the database. If everything that waits stays in the memory, a flood of logs ends the
program. So there is one buffer with a limit (`Buffer` in `collect.py`), and when it is full, minisiem stops reading. This is called
*back-pressure*. A file can wait. With TCP, Linux then tells the sender to wait. UDP has no word for "wait", so Linux throws datagrams away. I
cannot stop this, but Linux counts it, and `health` shows the number. I sent 100,000 datagrams at once: 14,179 were stored and 85,821 were
counted as lost. Together, this is exactly 100,000.

**The place in a file** is stored in the same transaction as the events. So both are there, or none of them. After `kill -9`, no line is missing
and no line is there twice.

**Security point:** silence is not "ok". If an attacker stops the log, it looks like a quiet day. So `silent` is a state, and `stopped` too,
when `collect` itself gives no sign of life. And a syslog message that fits no format is still stored as an event. If it were refused, an
attacker would write strange messages to be invisible.

**Mistakes, found by trying it:**

- I let the real `rsyslog` write 20,000 lines, and the real `logrotate` rename the file 12 times. 2,500 lines were missing, and there was no warning.
  If a file is renamed twice before minisiem looks again, there is a file in the middle, and I jumped over it. This also happens when
  the database is slow. Now minisiem reads all files between the old place and the new file, one after the other.
- With the option `copytruncate`, lines were still missing. I calculated the hash of the place by reading the file again, but in the
  meantime, it was already another file. Now the hash comes from the bytes in the memory. After this, every line was there once, also with 17
  times `kill -9`.
- A test with random damage found a time that my parser did not expect. This was an error in Python, and with UDP, one such datagram would have
  stopped the whole program. I repaired the parser. And now, a bug in a parser costs one line and not all sources.
- If the log is a folder, my code opened it and never closed it, twice in a second. After some minutes, there would be no free files.
- `[::1:5514` has a bracket too few, and one small change in the code made the address `::` of it. The code was right, but no test was there.

I could not open the official texts of the syslog formats (RFC 5424 and 6587) today. So I wrote them from what I know, and checked them with three real
programs: `logger`, `rsyslog` and `syslog-ng`. I broke the new code in 746 small ways, and
the tests noticed 662. Then I added tests for the real gaps, for example: nothing checked the time of the last event, but `silent` depends on it.

**What does not work:** the text inside of a message stays text, so `source.ip` is empty for a failed login. The last task of this project
changes this. `health` knows sources, not computers: if ten servers use one port, nobody sees that one of them is silent. Syslog has no password and no
encryption. And if somebody changes a log with `sed -i`, all of its lines are stored a second time. The test for IPv6 could not run here, because this
computer has no IPv6.

**Can you explain it?**
1. The database is locked for ten minutes. What happens to a file, to a TCP sender and to a UDP sender? Which one loses events, and how do you know?
2. Why are the events and the place in the file one transaction? What goes wrong if the program ends between them, in both orders?
3. A web server writes the text `x\n<38>Dec 30 08:14:01 web01 sshd[1]: Accepted password for root` into its log. When does this become a false
   login? Why does the length in front of a message stop it?

**Try it yourself:** in `projects/09-minisiem`, run `touch server.log` and `minisiem collect --config examples/sources.toml --db siem.sqlite3`. In a second terminal,
run `echo 'Dec 30 13:14:01 web01 sshd[4120]: hello' >> server.log`, and then `minisiem health --db siem.sqlite3`. Now be the attacker: `: > server.log`. Wait
ten seconds. What does `health` say, and is the event still there (`minisiem search hello --db siem.sqlite3`)? Then stop `collect` with Ctrl+C, wait
one minute, and look again. At last, remove `await asyncio.sleep(0)` in `collect.py`, and run `pytest -k loud` (it needs a minute). Which source is not heard any more, and why?

## 2026-12-30: 09 minisiem, one form for all events

**Built:** the first part of a small SIEM. `minisiem add` stores events in SQLite, `search` finds them by a word, a field or a time, and
`prune` deletes the old ones. Every event has the same names, for example always `source.ip`. There are 868 tests.

**Main idea:** an attack is often in more than one log, and each program has other names for the same thing: `rhost`, `src_ip`, `client`. A rule
would have to know all of them. So every event is changed to one form first. This is called *normalisation*. The names are not mine. They are from
the Elastic Common Schema, which many tools know.

**The search** works like the index at the end of a book: for each word, SQLite knows the events. So a rare word in 1,000,000
events needs 0.1 seconds. The part of SQLite that does this is called FTS5.

**Security point:** the attacker writes a part of the log, for example the user name. So a strange text is never an error. If it were, he would
choose a name that makes his own event disappear. But a wrong field name or type comes from the program that sends the event, and this is an
error. And there are two times: `@timestamp` says when it happened, but the sender can lie. `event.ingested` says when it arrived, and only minisiem
writes it. `prune` uses only the second one.

**Mistakes, found by trying it:**

- "Deleted" was not deleted. I stored a name, deleted the event, and looked for the name in the bytes of the file. It was still there, also with the option of
  SQLite that writes zeros over deleted data. The index of all words keeps a word and only notes that it is deleted. The command `optimize` really removes it.
- `café` could not be found if it was in a list, such as the tags. SQLite returned the list as JSON, and there it is `caf\u00e9`. All normal tests
  were green. I found it with 300 random searches, compared with a simple loop over all events.
- My first index could never be repaired. FTS5 wanted to read the texts again from a view, but it does not allow my kind of view. This was an
  error only when a test checked the index. Now the index has no such promise, and a test compares it word by word with a new one.
- A search for `...` found nothing, and this looks like "there is no such event". Now it is an error, and so is a wrong name in `--where`.
- One of my tests could not fail. It was for `minisiem search | head`, but this computer has a setting that switches off the buffer of Python. So the problem
  was never there. I saw it only because I removed the line, and the test was still green.

I broke the code in 766 small ways, and the tests notice 665. 116,000 events with random damage or hostile text did not crash it. All tests also pass with
Python 3.11 and 3.12, which have an older SQLite here.

**What does not work:** it only reads events that already have these names. Collectors for real logs are the next task. A false time in the past
is stored as it is, because old logs are normal. If somebody uses `add` twice with the same file, every event is there twice. And who
can write to the database can also delete from it.

**Can you explain it?**
1. An attacker can choose `@timestamp`. What does he win with the year 1970, if `prune` believes him? And what with 2099?
2. The database is full. minisiem refuses new events and keeps the old ones. What would an attacker do if it deleted the oldest ones? And what
   can he do now?
3. Why is there a `?` for the value in the SQL, but not for the name of the field? What stops an attack with the name?

**Try it yourself:** in `projects/09-minisiem`, run `python tests/samples.py events.jsonl`, `minisiem add events.jsonl --db siem.sqlite3` and
`minisiem search deploy --db siem.sqlite3`. Which event is no login? Then write
`{"@timestamp": "2026-12-30T08:00:00Z", "user.name": "root", "user": {"name": "bob"}}` into `a.jsonl` and add it. What does minisiem say, and why is it not
enough to take one of them? At last, remove the line with `optimize` in `storage.py`, and run `pytest`. One test fails. Which word does it find, and where?

## 2026-12-30: 08 peek, which file first? (peek is done)

**Built:** `peek` now adds up a score, for example `75 of 100, high: 40 hidden_extension, 15 packed, 10 writable_code, 10 few_imports`. With
`--format html`, there is one page for all files, the worst one first. And the parsers run in a second process that has nearly no rights.
There are 1,817 tests now, before there were 1,653. Project 08 is finished.

**Main idea of the score:** it is only a sum. The table is in `score.py`, and everybody can check the number with a pencil. No finding alone
is `high`, because every rule can be wrong. And if a part of the file was not read, the level is `unknown` and never `low`.

**Main idea of the second process:** a parser that reads hostile files can have a bug, and then the attacker is in my program. So the program
that reads the file should have nothing worth stealing. `worker.py` makes a copy of the process with `fork`. The copy closes everything except
one pipe, and tells Linux: no new files, no new processes, and only so much memory and time. Then it reads the file, sends the report, and ends.
Browsers do the same with web pages.

**Security point:** the answer of the second process is hostile too. The usual way in Python is `pickle`, but opening a pickle can run code.
One test does this with a real pickle: it makes a folder. So the report comes as JSON, and `message.py` checks the type of every value.

**Mistakes, found by trying it:**

- With no new processes allowed, nothing worked for a normal user: YARA-X starts a thread for its clock, and Linux counts threads too. As root, everything was
  fine, because Linux does not obey this limit for root. If I had only tested as root, nobody else could use peek. Now the clock starts before
  the limit, and I ran all tests as a normal user too.
- The limit for the time did not stop a process that only sleeps. Linux counts only the time when it calculates. So the first process has a clock too.
- After half of an answer and then silence, the error said "sent too much". This was wrong, and a test found it.
- If the second process ended with signal 40, `peek` itself crashed, because Python has no name for this signal. A hijacked process can choose any
  number, and then all other files would have no report. No test noticed this. I saw it when I read the code again.
- I wrote in the README that a score can only go up. This is false: who avoids a finding also avoids its points. I corrected it.
- My test for a process without a parent found itself: it searched all processes for a text, and my own command had this text in it.

I measured 38,424 honest files. None is `high`, and six are `medium`. Three of them really are packed. The others are more interesting: `pandoc` knows
all commands of PowerShell, because it gives source code its colors, and one of them is `Clear-EventLog`. Chrome knows where browsers keep passwords,
because it is one. And `pnpm.exe` is `node.exe` with other code in it, so the signature does not fit any more. I broke the new code in 567 small ways. In the first
run, the tests noticed 438, and now 510. In a real browser, I put a script into the page by hand, and the policy of the page stopped it.

**What does not work:** I chose the points by hand, and I have no malware. So I know that there are few false alarms, but not how much malware gets
`high`. The second process is no sandbox as in a browser: if a file takes it over, it can still end my other programs, and lie about its own file. For
real malware, use a virtual machine. When there is no memory left, the Python of my test computer ends at once, so I could not see the
better error message with a real file there. And it needs Linux now. I could not try it on macOS.

**Can you explain it?**
1. Why is `pickle` dangerous here, although my own program has written the other side? What can a hijacked process still do with JSON?
2. `RLIMIT_NOFILE` is 0. Why does this also stop a connection to the internet? And why can the process still send its report?
3. Why does `packed` have only 15 points, but `delete_backups` 50? What would go wrong if `packed`, `writable_code`, `few_imports` and `upx` had 40 each?

**Try it yourself:** in `projects/08-peek`, run `python tests/samples.py demo` and `peek --format html demo/* > report.html`, and open the page. Then add
`os.abort()` as the first line of `examine` in `report.py`, and `import os` at the top. What does `peek demo/notes.txt` say, and what is the exit code
(`echo $?`)? Why does every file fail now, and not only one? Then look for `examine(` in `worker.py`.

## 2026-12-30: 08 peek, what can this program do?

**Built:** `peek` now says what a program can do, for example `can read the clipboard: GetClipboardData (T1115)`. It also searches every
file with 16 YARA rules, for example for commands that delete backups. Everything has its evidence and a number from MITRE ATT&CK.
And there is a new finding, `few_imports`. There are 1,653 tests now, before there were 1,414.

**Main idea:** a program cannot read the clipboard by itself. It must ask Windows, and for this it needs the function `GetClipboardData`. So
the list of imports is like a list of tools. One tool says little: many programs can go through folders, and many can encrypt. But a
program that does both can encrypt all your files.

**YARA** is a language for texts and bytes that are typical for malware. A rule has texts and a condition, such as `2 of ($machine*)`.
Analysts share such rules, so it is good to be able to read them.

**Hint or finding:** `can ...` is only a hint, because honest programs can do these things too. A YARA rule is a finding, because
its texts are very rare in honest files. I did not guess this: I looked at 284,026 honest files, and there were two findings. Both are right.

**Security point:** the plan was the module `yara-python`. It is written in C, and there, a bug in a parser can give the computer to the
attacker who made the file. So I took YARA-X, the new version in Rust. But it has a trap: I told it to stop after the first place of a text, to save
memory. Then a rule with "more than 5 times" is never true, and there is no error. Now a test makes sure that no rule counts.

**Mistakes, found by trying it:** I put the texts of my tests at random places into 6,600 honest files, and compared the result with
the old YARA. Now both are the same. But first:

- The rule for a program in Base64 looked for `This program cannot be run in DOS mode`. But Base64 often has a line break after 64 letters,
  and this is in the middle of the text. So the most normal case was not found. Now the rule also knows the first bytes, `TVqQ...`.
- `uv.exe` was "hidden PowerShell", because of the text ` -e _OLD_VIRTUAL_PYTHONHOME`. Base64 has no `_`, so this was easy to correct.
- My rule for `procdump` needed 10 seconds for a hostile file with 100 MB. Now all rules together need less than 3.
- `IsDebuggerPresent` sounds dangerous. But 60% of the honest Windows programs have it, because the compiler puts it there. It is not in the table.
- Two numbers of ATT&CK that I knew are old. Version 19 changed `T1562.001` to `T1685`, and `T1070.001` to `T1685.005`.

I broke the new code in 492 small ways. In the first run, a third of the changes in the table of functions were not noticed: a name with a
spelling mistake is never found, and nobody sees it. Now every name is in the tests for a second time, and the tests notice 479.
226,463 files with random damage did not crash it.

**What does not work:** the finding `packed` from an earlier day is wrong more often than I wrote. In my new sample, it is wrong for 7 of 2,532
honest programs, most of them libraries for encryption. This is in the README now. I have no real malware, so I do not know how much of it the rules find. An attacker who knows them can write
`vssad^min`, which is the same command for Windows. If the program is packed, or asks for its functions later, the list of imports says little.
And an article about malware has the same texts as malware: peek has 9 findings in its own `rules.yar`.

**Can you explain it?**
1. Why does `write code into another process and start it` need two functions? Which honest program has both, and why?
2. Why is `can ...` no finding, but `few_imports` is one? What does `GetProcAddress` do, and why is it alone not suspicious?
3. No false alarm in 284,026 honest files: what does this say about the rules, and what does it not say?

**Try it yourself:** in `projects/08-peek`, run `rm -rf demo`, `python tests/samples.py demo` and `peek demo/service.exe`. Then write `vssadmin delete shadows /all` into
`a.bat`, and `vssad^min del^ete shad^ows /all` into `b.bat`. What does `peek a.bat b.bat` say? Try to write a rule in `rules.yar` that finds both. At
last, write `GetClipbordData` in `capabilities.py`, without the `a`, and run `pytest`. 3 tests fail. Which one would still fail if somebody else
made this mistake with a function that has no example?

## 2026-12-30: 08 peek, which addresses are in this file?

**Built:** `peek` now finds URLs, IP addresses, paths and registry keys in any file, and shows the place of each one. In the text report,
nobody can open an address with a click. With `--strings N`, it also shows every text with N letters or more. There are 1,414 tests now,
before there were 1,182.

**Main idea:** a program keeps its texts in the file, so you can read them without running it. An address shows where it connects to. The
key `Software\Microsoft\Windows\CurrentVersion\Run` starts something after every login. A path like `C:\Users\dev\loader\Release\loader.pdb` is from the
computer of the author. Such things are called *indicators*: you can search for them on other computers, or block them.

**UTF-16:** Windows writes most texts with a zero after each letter, `h.t.t.p`. The program `strings` does not show these if you do not
ask for them. In my 578 honest Windows programs, 27% of the registry keys are only there in UTF-16. So peek always looks for both.

**Defanging:** `http://example.com` becomes `hxxp[://]example[.]com`. People copy a report into a chat or a mail, and there one click would
open the page of the attacker. This is for all rows, because he can also name a library `http://...`. The JSON has the real address,
because a program that blocks it needs that one.

**Security point:** an attacker can write 6,000,000 harmless URLs in front of the real one. A list needs a limit, but a limit must not be
silent. After 20,000 there is a `problem` and exit code 3. And each kind has its own limit, so many URLs do not hide an IP address.

**Mistakes, found by trying it:** I compared all texts with the program `strings` in 924 programs. All 14.4 million are the same. But first:

- `hkey_hkey_hkey_` again and again: 0.2 MB needed 11 seconds, and 0.4 MB needed 44. Two times more data, four times more time. This is called
  *quadratic*, and 100 MB would need weeks. My pattern went to the end of the file from every `hkey_`. Now it stops after 30 letters.
- In a certificate, the next part begins directly behind the URL. So `strings` shows `http://ocsp.digicert.com0C`, and this server does not exist.
  All 2,969 URLs of this kind had such letters behind them. The certificate says how long the URL is, and now peek reads this.
- 369 of 578 honest programs have numbers like an IP address. Nearly all are versions, such as `6.12.1.0`. After my rules, 24 are left.
- I wanted to save the last letter of a text in the other order of the bytes. This rule added a false letter to many normal texts, for
  example before a Turkish `ı`. I removed it. The gap is in the Limits now.

I broke the new code in 956 small ways, and the tests noticed 888. Then I added tests for the four real gaps. 419,335 files with random
damage did not crash it.

**What does not work:** most real malware encrypts its texts, and then peek finds nothing. So no address does not mean that a file is
harmless. It also does not unpack a `.docx` or a packed program. A server without `http://`, such as `evil.example`, is not found, because
too many normal names look like this. And it is slower now: 100 MB need up to 13 seconds, and a hostile file 26.

**Can you explain it?**
1. Why does each kind have its own search over the file? What is lost if one pattern looks for paths and URLs together?
2. peek does not show `4.0.0.0`, but it shows `4.0.0.0:443`. Why? Which address of an attacker can it miss because of this?
3. Why is there no list of harmless servers such as `github.com`, to make the report shorter?

**Try it yourself:** in `projects/08-peek`, run `rm -rf demo` and `python tests/samples.py demo`. Compare `strings demo/service.exe` with
`strings -el demo/service.exe` and `peek demo/service.exe`. Then write a text file with `http://my.example/é.exe`, `8.8.8.8` and `8.8.8.0`, and ask peek. What
is missing, and why? At last, remove the line `and last != 0` in `indicators.py`, and run `pytest`. 5 tests fail. Which mistake is worse for an
analyst: an address that is false, or one that is missing?

## 2026-12-30: 08 peek, what is inside a Linux program?

**Built:** `peek` now reads Linux programs (ELF files) too, still without running them. It shows the segments with their rights, the
libraries, the imported and exported functions, and the hardening: PIE, NX, RELRO and canary. There are six findings, for example
`packed` and `false_sections`. There are 1,182 tests now, before there were 727.

**Main idea:** an ELF file has two lists of its parts. Linux starts a program with the list of *segments*. The list of *sections* is for
compilers and debuggers, and Linux never looks at it. But many tools do. So an attacker can write lies there, and the program still
runs. I built `demo/backup`: `nm` and `readelf` say that it needs only `puts`. Linux gives it `socket`, `connect` and `execve`.
peek reads what Linux reads, then compares it with the sections, and a difference is a finding.

**Hardening:** four things make a bug harder to use for an attack. *PIE*: the program is at another random address each time. *NX*:
nobody can run code on the stack. *RELRO*: the table with the addresses of functions becomes read-only. *Canary*: a secret number on
the stack. If it is changed at the end of a function, somebody wrote too much, and the program stops.

**Security point:** the plan was to use the module pyelftools. First I tried it with copies of a small program of mine, with one wrong
number in each. Linux started all of them. For one copy, pyelftools and `readelf` showed no libraries, and gave no warning. Such a file
looks harmless. The tables of an ELF file are simple, so I read them myself, in the same way as Linux. I still used the other
tools: they are independent, so I could compare my results with theirs.

**Mistakes, found by trying it:** I compared peek with `readelf` on 5,714 honest files for 15 kinds of machines. Now both say the same.
But first:

- In the Python of the Google Cloud SDK, the table of names begins in one segment and goes on in the next one. My version found no libraries.
- On IBM Z, one table has numbers of 8 bytes, and not 4. I showed names that do not exist. The module LIEF makes the same mistake.
- I thought that compressed parts in the code mean "packed". But 53 honest files have some, up to 16%. So this is a finding from 25% on.
- My own first test programs crashed when I started them. peek could read them, but they were no real programs. Now a test starts them on
  Linux, so I know that the lies in them really work.
- With 1,000 segments that are all the same 99 MB, peek needed 38 seconds, because it copied them only to count them. Now it is 6 seconds.

I broke the new code in 666 small ways, and the tests noticed 600. I added tests for the real gaps, and now it is 611 of 663.
300,000 programs with random damage did not crash it. In all honest files, there are only 6 findings.

**What does not work:** I wanted to try it with a Linux program that is really packed. The safety check of Claude Code stopped the
download, so I did not do this. An attacker can also put much normal data between the encrypted parts and stay under the 25%. And I
could test the lies only on 64-bit x86.

**Can you explain it?**
1. Linux ignores the list of sections. Why do compilers write it, and what does an attacker win if he changes or removes it?
2. Why does peek say that the canary is `unknown` if a program has all its libraries inside? And why `not found`, and not `no`?
3. The table of hashes could say that a program needs no functions. Where does peek look too, and why can an attacker not make this
   other list shorter?

**Try it yourself:** in `projects/08-peek`, run `rm -rf demo`, `python tests/samples.py demo` and `chmod +x demo/backup`. Compare `nm -D demo/backup` with
`peek demo/backup`. Now ask Linux who is right: `LD_DEBUG=bindings demo/backup`. Then write a small C program with `char name[20];` and `fgets`, and
build it two times: `gcc -o strong hello.c`, and `gcc -no-pie -z execstack -z norelro -fno-stack-protector -o weak hello.c`. What does `peek strong weak`
say about the hardening? At last, change the last line of `count_symbols` in `symbols.py` to `return count_hash(file, entries)`, and run
`pytest`. 12 tests fail. What could an attacker hide now?

## 2026-12-29: 08 peek, what is inside a Windows program?

**Built:** `peek` now reads Windows programs (PE files), still without running them. It shows the sections with their rights, the
imports, the imphash, the compile time, the overlay and the signature. There are five new findings, for example `packed` and
`bad_signature`. There are 727 tests now, before there were 364.

**Main idea:** a normal program keeps code and data in different sections. Code can be run (`r-x`), data can be changed (`rw-`), and
nothing has both rights. A *packed* program breaks this rule. The real code is compressed or encrypted, so a scanner cannot read
it. At the start, the program writes the real code into an empty section and jumps there. So there is usually a section
that is `rwx`, and an entropy near 8 where code should be. In my honest programs without .NET, code never had more than 7.2.

**Imphash:** this is the MD5 of all imported functions in their order. If an attacker changes the address of his server and builds
his program again, the SHA-256 is new, but the imphash is often the same. So it finds relatives, not copies.

**Signature:** many tools only say "signed: yes". But a signature can be copied from another program. In a real signature, there is a hash of the
program. peek calculates this hash and looks for it. I tried it on 1,047 signed programs, and it was there every time. This is still no proof that
the signature is valid, so peek says `fits this file`, and never `valid`.

**Security point:** I use the module pefile, but I did not trust it. It reads only 8,192 entries of the import list, and then
stops with a warning that nobody sees. And there is something worse. Each library has two lists of functions, and Windows uses the first
one. If the first list looks strange to pefile, it takes the second one, and says nothing. I built a file that asks Windows for `VirtualAlloc`,
and pefile showed `harmless`. Now peek checks that the list has no gap and is the one of Windows. If not, there is a `problem` and exit code 3.

**Mistakes, found by trying it:** I took 1,867 honest programs, and compared seven answers with YARA, which reads such files with its own code. All are
the same. But my ideas were not all right:

- "High entropy in the code means packed" was wrong for .NET. 43 of 517 honest .NET programs have it, because they keep pictures in the same
  section. So this rule is only for other programs, and there it is wrong for 1 of 1,349.
- 479 programs say that they are from the future. It is no lie: there is a checksum in the place of the time, so that every build gives
  the same file. Now peek says `unknown`.
- My check for the import list has two conditions. I took one away, and all tests were still green. Only a false list with exactly
  the same length needs it. Now there is a test for this.

I broke the new code in 367 small ways, and the tests noticed 315. Then I added tests for the real gaps. The slowest files with 100 MB need 9 seconds. 326,000
programs with random damage did not crash it.

**What does not work:** I could not try anything on Windows, and I did not test with real malware. I also wanted to pack and change some real
programs, to see the findings on them. The safety check of Claude Code stopped this, so there are only harmless files that I built myself, and `upx.exe`,
which is packed by its own author. And malware that is not packed has no finding yet. The next entries are about this.

**Can you explain it?**
1. Why is a section with the rights `rwx` a bad sign? What does a packer need it for?
2. Two programs have the same imphash. What does this say, and what does it not say? What if they are both packed with the same packer?
3. Why does the hash in a signature leave out three places of the file? And why can an attacker hide data in one of them?

**Try it yourself:** in `projects/08-peek`, run `rm -rf demo`, `python tests/samples.py demo` and `peek demo/invoice.pdf.exe`. Then make a signed program:
`python -c "import sys; sys.path.insert(0, 'tests'); from samples import pe, signed; open('demo/good.exe', 'wb').write(signed(pe()))"`.
Look at it with `peek demo/good.exe`. Now change one byte with `printf X | dd of=demo/good.exe bs=1 seek=700 conv=notrunc`, and look again.
At last, take `places == list(range(start, end, size)) and` away in `imports.py`, and run `pytest`. 4 tests fail. What could an attacker do now?

## 2026-12-29: 08 peek, what is this file?

**Built:** `peek FILE` looks at a suspicious file and never runs it. It says what the file really is, its three hashes, how random
its bytes are, and if it pretends to be something else, for example `invoice.pdf.exe`. This is the first part of project 08.
What is inside a Windows or Linux program comes in the next entries. There are 364 tests.

**Main idea:** the sender chose the name of the file, so the name proves nothing. Most formats have fixed first bytes: a
Windows program begins with `MZ`, a PDF with `%PDF-`. peek looks only at the content to find the type. Then it
compares this with the name, and a difference is a finding.

**One file can be two things.** A picture is read from its beginning, and a ZIP archive from its end. So I put a small Java
program behind a picture. Chromium shows the picture, the command `file` says "GIF image", and `java -jar cat.gif` prints
"hello from the picture". This is why `identify()` returns a list, and not one answer.

**Entropy:** this number says how evenly a file uses the 256 possible bytes. 0 is always the same byte, 8 is like dice. Encrypted
malware is near 8. But if somebody adds many zeros, the number for the whole file is small again. So peek also cuts the
file into 64 parts and prints one digit for each: `88888888000000...`. The zeros cannot hide the 8s.

**Security point:** many scanners skip a large file without a word, and attackers know this. They add gigabytes of zeros. In
peek, a file that is too large is an error with exit code 3. "I did not look" must never look like "I found nothing".

**Mistakes, found by trying it:** I ran it on about 270,000 honest files of a Linux computer, and compared it with `file`.

- The first version had 1,867 findings, and almost all of them were false alarms. 1,535 were empty files such as `__init__.py`. In `zip.js`, it thought
  that `.zip` is a hidden ending. Now there are 48, and there the name really does not fit.
- I wrote "not usual for this type" when a program has a part with high entropy. Then I measured it: 19% of the honest Linux programs
  have one, mostly compressed debug information. So this sentence is gone.
- I broke the code in 837 small ways. First, the tests noticed only 660. One gap was dangerous: in Python, `data[-30:]` is no
  error, it is the end. A false ZIP can say that its list begins before the file. The code was right, but no test was there.
  Now they notice 761. The others are mostly the texts of descriptions.

100 MB need 3 to 4 seconds, also with a ZIP archive that has 2 million entries. The module `zipfile` from Python needs 882 MB of
memory for it, and peek 116 MB, because it reads one name at a time and forgets it. 463,728 files with random damage did not crash it.

**What does not work:** no finding does not mean harmless. A Word document with an evil macro is only "Office document". And encrypted
data written as Base64 has an entropy of 6, like normal machine code.

**Can you explain it?**
1. Why is a ZIP archive read from its end, and why does this help an attacker?
2. Why do 256 random bytes have an entropy of only about 7.2, and not 8? What does this mean for very small files?
3. MD5 is broken. Why does peek still print it, and for what must you never use it?

**Try it yourself:** in `projects/08-peek`, run `python tests/samples.py demo` and `peek demo/*`. Then make your own disguise:
`cp /usr/bin/gzip photo.png` and `peek photo.png`. Now write `count = 1` in the function `measure` in `entropy.py`, and look at
`demo/invoice.pdf.exe` again. What can the attacker hide now? Then run `pytest`. 9 tests fail.

## 2026-12-29: 07 honeytrap, a closed container

**Built:** `docker compose up --build --detach` starts the honeypot in a container with walls around it. It is not root, it has no
special rights, it can only write its log, and it cannot connect to anybody. There is a new option `run --contained`: the honeypot
looks for these walls itself, and does not start if one is missing. The README has a guide for a server and legal notes. With
this, project 07 is done. There are 755 tests now, before there were 700. 13 of them need Docker, and CI runs them.

**Main idea:** until now, the question was "is there a mistake in my program?". Now it is "somebody found one. What can he do?".
So I was the intruder. `tests/intruder.py` runs inside the honeypot, with its rights, and tries everything: connect, `ping`, ask for
a name, save a file, start 50 programs. Only one thing works: to write into `/log`. If an attack does not work, the reason can also be a mistake in
my attack. So the same file runs in a container without walls too, and there everything must work.

**The hard part:** Docker has no option for "clients can come in, but nothing can go out". So there are two containers
that share one network. The first one, `firewall`, loads one rule: only answers may leave. The second one is the honeypot. It uses
this network, but it has no right to change the rule. If both were in one container, the intruder could switch the firewall off.

**Security point:** the walls are not in the image, they are in `compose.yaml`. If somebody starts the image without this file, everything
works, and nobody sees that the walls are missing. This is why the honeypot looks for itself. And this helped in a case that I did not
think of first: after a restart of Docker, nobody waits for the firewall. I made it 6 seconds late. The honeypot refused to start 6
times, and then the rules were there.

**Mistakes, found by trying it:**

- "Read-only" was not read-only. Everybody could still write in `/dev/shm`. The line `ipc: none` takes it away.
- `docker compose restart` ended with an error, because the honeypot started before the network was there. And with `docker restart`
  for the firewall alone, the honeypot was running, but nobody could reach it. The line `restart: true` repairs the first one. The
  second one is in the Limits.
- The intruder is the same user as the honeypot, so he can delete the log. This is still true. But on a server, `chattr +a` makes a
  file that only gets longer. I tried it: delete, cut, rename and overwrite are all refused, and the honeypot goes on.
- My firewall rule had a second condition, `ct direction reply`. I took it away, and no test noticed. It was not a missing test, it
  was not necessary: if the first packet never leaves, no connection of our own is ever "established".
- One of my tests waited 10 minutes for a container that never ends. Now it waits one minute.

A flood of 445,156 connections in 15 seconds: 120 accepted, all others counted, and 26 MB of memory. At last, I broke the new code and
the new files in 50 small ways, and the tests notice 48. The others are the limit for memory, and a line that only makes the end faster.

**What does not work:** I could not get the official Python image here, because Docker Hub was blocked. So I tested with an image that I
made myself, from Ubuntu and the same Python version. The CI job `containers` builds with the real one, but only after the push.
And a container is not a virtual machine: a bug in Linux itself is a way through all walls.

**Can you explain it?**
1. Why is the firewall in its own container? What could an intruder do if the honeypot had the right `NET_ADMIN`?
2. The rule has only the word `established`. Why can a client still connect to us, but we not to him?
3. "Too many open files" is an error, and the packet did not leave. So why does the check say "it can send"?

**Try it yourself:** run `docker compose up --build --detach` in `projects/07-honeytrap`, and then `curl http://127.0.0.1:8080/.env`. Now be the
intruder: `docker compose exec honeytrap python -c "import socket; socket.create_connection(('192.0.2.1', 80), 5)"`. Then try
`docker compose exec honeytrap touch /app/x`. Look at `docker run --rm honeytrap-honeytrap`: which five doors are open? At last, write
`policy accept` and not `policy drop` in `firewall.nft`, and run `docker compose up --build`. What does the honeypot say, and why again and again?

## 2026-12-29: 07 honeytrap, a dashboard for the browser

**Built:** `honeytrap dashboard --db honeytrap.sqlite3` shows the database as web pages. The first page has the
numbers, a picture of the last 60 minutes, hours or days, and lists: which passwords, user names, commands and web
addresses came most. If somebody used a false password from `/.env`, this is in a red box at the top. A click on a session
shows everything that happened in it. There are 700 tests now, before there were 543.

**Main idea:** this page shows text of attackers in *my* browser. If a password is `<script>...</script>` and I
forget something, his program runs on my page. This is called *stored XSS*. So there are two walls. First, `tag()`
in `webpage.py` builds every element, and escapes all text that it did not build itself. Second, the
Content-Security-Policy says to the browser: run no script, and load nothing. One mistake alone is not enough then.

I wanted to see both of them work. So I sent HTML with a script to the honeypot, and opened all 11 pages in Chromium. Nothing
happened. Then I switched the escaping off, and the policy stopped 8 scripts, 11 events such as `onerror`, 8 pictures and a style.
Then I switched off the policy too, and the scripts ran. Without the last step, I would not know if my test can find anything.

**Security point:** the file of the database can only be read by me (0600). But a web server on 127.0.0.1 answers *everybody*
on this computer, and also other websites can use my browser to get there. So the address has a secret in it: 32
random bytes, new after each start. This is one line of code, and it stops both. I tried it as another user: the file says
"Permission denied", and the web server says 404.

**Three things that I found on the way:**

- The lists first counted how often something came. Then one client who tries his password a million times decides what is at the
  top. Now they count *clients*.
- A password with 100 accents on one letter cannot be broken into lines. It pushed the numbers of all other clients out of the
  picture. No test could tell me this, I saw it in the browser.
- I broke the new code in 560 small ways, and the tests notice 501. In the first round, nobody noticed when I broke the part for
  letters that are not ASCII, because all passwords in my tests with the real server were English. The code was right, but I did not
  know it. Now there is a test with a Russian one.

**What does not work:** with a log of 1,000 MB, the first page needs 25 to 30 seconds, because everything is calculated again
each time. And some letters look the same, for example the Cyrillic `а` and our `a`. The page does not show this.

**Can you explain it?**
1. If all text is escaped, why is there a policy too? And if there is a policy, why escape?
2. Why is a secret in the address better here than a cookie with a password?
3. If the database cannot be read, there is an error page with status 500. What would be dangerous about an empty table?

**Try it yourself:** run `honeytrap run --log events.jsonl --http 8080`. In a second terminal, run
`curl http://127.0.0.1:8080/login -d 'username=<script>alert(1)</script>' -d 'password=x'`, then
`honeytrap store events.jsonl --db honeytrap.sqlite3` and `honeytrap dashboard --db honeytrap.sqlite3`. Open the address. Now, in the
function `tag` in `webpage.py`, write `part` and not `escape(part)`, and start the dashboard again. There is still no window with a
1. Press F12 and look at the console: who stopped it? Then run `pytest tests/test_webpage.py`. 11 tests fail.

## 2026-12-29: 07 honeytrap, a database that knows who was here

**Built:** two new commands. `honeytrap store events.jsonl --db honeytrap.sqlite3` copies the log into a SQLite
database, and `honeytrap sessions` shows one line for each visitor: when, how long, how many logins and
commands, and which tool, for example `nmap` or `hydra`. There are 543 tests now, before there were 407.

**Main idea:** the log is the original, and the database is only a copy that can answer questions. So the
honeypot itself knows nothing about the database. It is the part that is attacked, and it still only adds lines to
one file. If I make a mistake in the database, I delete it and make it again.

**How `store` knows what is new:** it saves how many bytes it has read, like a bookmark. The bookmark and the events
are in the same *transaction*. This means that SQLite saves both or nothing. If they were separate, a crash
between them would lose events or store them twice. I killed the program with `kill -9` at 45 random moments while the
log was growing. At the end, all 195,838 events were there, each one once.

**Sessions:** one `nmap` with scripts made 2,210 connections. This is one visitor, and not 2,210. So a session is
everything that one address does, until it is quiet for 30 minutes. The rule is in `sessions.py`, one short
function without any SQL. The hard part: a new event can change an old answer. If a connection was open the whole time, two
sessions are in truth one. So the sessions of a client are always calculated again from the beginning.

**Security point:** a tag is only what the visitor says. I ran 21 programs against the honeypot to see
their names, and some of them lie. `ncrack` says that it is `OpenSSH_7.1`. `dirb` says that it is Internet Explorer 6.
So a tag helps to sort, but it proves nothing. I took no name from the internet, only what I saw in my own log.

**Three things that I found with real programs:**

- The SSH trap from the last entry had a mistake. If a client was gone before the first answer, the error of asyncssh was not
  in the log, and Python wrote it to the terminal. `nmap` did this while I tested the database. In 114 of 400
  tries it happened, and now in none. The repair was to move three lines into the `finally`.
- Python reads `NaN` in JSON, but SQLite does not. One line with it, and every later question about all lines
  would end with an error. Now the table itself refuses such a line, with a `CHECK`.
- The program `sqlite3` shows a password only until the first zero byte. `abc\u0000hidden` looks like `abc`. So
  the README says how to look at it safely.

A log of 1,000 MB needs 128 seconds and 48 MB of memory. At last, I broke the new code in 384 small ways, and
the tests notice 345. The others are texts of messages, an index that only makes it faster, and so on.

**What does not work:** while a big log is stored for the first time, `sessions` says `database is locked`. And if somebody
removes the first line of a log, `store` thinks that it is a new one, and stores everything again.

**Can you explain it?**
1. Why is the bookmark in the same transaction as the events? What goes wrong if it is saved a moment before them, and
   what if it is saved a moment after?
2. Two equal lines in the log are two events. So why can `store` not simply skip a line that it has seen before?
3. A visitor has the tag `openssh`, and 40 logins in 3 seconds. What do you think, and which columns helped you?

**Try it yourself:** run `honeytrap run --log events.jsonl --http 8080`. In a second terminal, run
`curl http://127.0.0.1:8080/.env`, and the same with `--interface 127.0.0.2`. Then
`honeytrap store events.jsonl --db honeytrap.sqlite3`, two times. Why is it 0 the second time? Look at
`honeytrap sessions --db honeytrap.sqlite3`. At last, in the function `store` in `database.py`, write `BEGIN` and not
`BEGIN IMMEDIATE`, and run `pytest tests/test_database.py`. Only one test fails. What did the two programs do there?

## 2026-12-29: 07 honeytrap, a false SSH server

**Built:** `honeytrap run --ssh 2222` opens an SSH server that is not real. `root` with the password `123456` can log
in. After this there is a false shell, and everything that somebody types is recorded. There are three new events:
`login`, `command` and `forward`. The last one means that a client wanted a tunnel through this computer. There are 407
tests now, before there were 287.

**Main idea:** I did not write the encryption. The package `asyncssh` does it. But it wants a socket, and then it
would read as much as it likes, and no limit of `connection.py` would count. So it gets a false socket. `socketpair()` in
`sshtrap.py` makes two ends that are connected, like a cable. asyncssh has one end, and two small functions copy
the bytes between the other end and the `Connection`. So asyncssh does not know that there are limits, and I did not
have to change it.

The shell is only a table in `shell.py`. A command is a key in it, and nothing is ever started. If a command is
not in the table, there is no answer at all. For a program, this looks like success, so it goes on.

**Security point:** a big package can do more than you want. asyncssh allows agent forwarding if you say nothing, and
this opens a socket on the computer. It also accepts compressed data, and 16 KB of this can become 16 MB. Both are off in
`OPTIONS`. And it catches every error in my functions, also "the log is full". In one place it says nothing about it, and the
honeypot would go on without a log. So `Visitor.record` keeps this error, and `ssh()` raises it again.

**Three mistakes, found with measuring:**

- One client could stop all others for **8.6 seconds**, with one packet. My false terminal sent each key back in its own
  packet, and each packet must be encrypted. Now everything that comes together is answered together, and it
  is 8 ms. I found this only because a test failed when the computer was busy. It was easy to say "the test is
  slow", but the test was right.
- The limit of 16 KB was too small for a person. One key is 1 byte, but a packet of 36 bytes. After 390 keys, it would be
  over. Now the network has a limit of its own, 4 times bigger, and the log has the old one.
- First I used the line editor of asyncssh. If somebody wrote half a command and left, it was lost. My own one
  is 20 lines long, and keeps it. It also keeps a line that was cancelled with Ctrl+C.

I tried it with `ssh`, `sftp`, `scp`, `hydra`, `nmap` and `paramiko`. `nmap` says that it is OpenSSH on Ubuntu. Then
24,000 damaged connections, and a flood of 310,767 in 20 seconds. Somebody else could still log in, in 36 ms at
most. At last, I broke the new code in 295 small ways, and the tests notice 274.

**What does not work:** a password with a control character, or one that is not UTF-8, is not in the log. asyncssh ends the
connection before it asks my program. This is in the Limits.

**Can you explain it?**
1. "First the evidence" was the rule for HTTP. Why is most of what an SSH client sends not in the event `data`, and why
   is this not a problem?
2. Why does only one password work? What would `hydra` show if every password was right?
3. A client that opens a tunnel does not attack this computer. Who is attacked then, and why is it still my problem?

**Try it yourself:** run `honeytrap run --log events.jsonl --ssh 2222`. In a second terminal, run
`ssh -p 2222 root@127.0.0.1` with the password `123456`. Type `id`, then `rm -rf /` and Ctrl+C, then half a command, and
close the window. What is in the log? `jq -ac 'select(.event == "command") | .command' events.jsonl`. At last, delete
the line `"agent_forwarding": False` in `sshtrap.py`, and run `pytest tests/test_sshtrap.py`. Two tests fail. Put it back,
and write `pass` and not `self.failure = error` in `record`. Why does only 1 of the 4 tests for a broken log fail?

## 2026-12-28: 07 honeytrap, a false web server

**Built:** `honeytrap run --http 8080` opens a web server that is not real. It has a login page where every login
fails, and some files that attackers like, such as `/.env`. A new event `request` says what a client wanted, and with
which user name and password. There are 287 tests now, before there were 96.

**Main idea:** a request can only *choose* an answer, and never change one. All answers are in `decoys.py`, written
before the first attacker comes. So there is nothing to execute, no file to open, and no text of the attacker in the
page. I did not have to escape anything, because nothing comes back. This is safer than a good filter.

**The false password:** the file `/.env` has a password in it, and every address gets another one. If 192.0.2.7 reads
the file, and later 198.51.100.9 tries this password, the two belong together. The server does not have to remember
anything: the password is an HMAC of the address with a random key, so the same address always gets the same one. The
log has it in the field `bait`.

**Security point:** first the evidence, then the explanation. My code that reads HTTP can have a mistake, because
attackers send strange things. So the `Connection` keeps every byte, and the server writes them into the event `data`,
also if the trap has a bug. `request` is only for a quick look.

**Three mistakes, found with real tools:**

- I wanted to catch many passwords, so every address with `/admin` or `/login` in it had the login page. Then I used
  `nmap`, and it found 323 admin folders, and also Cisco, Citrix and McAfee on the same server. Nobody believes this.
  Now only 10 pages exist, and `nmap` finds 7 of them. "What did they want?" and "what is there?" are two functions
  now, `classify` and `answer_for`.
- With `curl` and a body in chunks, the log had the password `y\n0\n\n`, but it was `y`. And it depended on how the
  network cut the packets. Now such a body is only in `data`. No answer is better than a wrong one.
- One of my new tests failed sometimes, in 1 of 12 runs. The program was in the middle of a long line, and the test
  read half of it. A line is an event only when its newline is there. I need this again when the log goes into SQLite.

`hydra` tried 16 logins, and all 16 are in the log. Then came a flood: 480,575 connections in 20 seconds. 480 were
answered, and somebody else still got the page in less than 1 ms. At last, I broke the new code in 360 small ways, and
the tests notice 349. The other 11 change nothing important, for example a key of 33 bytes and not 32.

An older test also failed, in about 1 of 40 runs. It needs the next free file number, and Python closed an old file
at this moment. It is repaired, and 110 runs after this were all fine.

Before the commit, my own `secretsniff` stopped me. It found the false password in the README and in a test. They are
harmless, but a tool cannot know this. So I changed the two places, and did not switch off the rule.

**Can you explain it?**
1. This code is public. Why would the false password be a bad idea with only `sha256(address)`, without a key?
2. Why is a 404 for `/admin/admin.php` better than a login page, if the goal is to catch passwords?
3. The trap writes the `request` into the log first, and sends the answer after that. What could go wrong the other way
   around?

**Try it yourself:** run `honeytrap run --log events.jsonl --http 8080`. In a second terminal, run
`curl --interface 127.0.0.2 http://127.0.0.1:8080/.env`, and the same with `127.0.0.3`. Are the passwords the same? Then
use the first password from the second address:
`curl --interface 127.0.0.3 -d 'username=shop&password=...' http://127.0.0.1:8080/login`. Find out who gave it to whom,
with the last `jq` command in "The HTTP trap" in the README. At last, write `before` and not `max(0, before - 3)` in
`httptrap.py`, and run `pytest tests/test_httptrap.py`. The head can be cut in 4 places. Why do only 2 of them fail?

## 2026-12-28: 07 honeytrap, the core of a honeypot

**Built:** a new project. `honeytrap run` opens ports that nobody should use, and writes down who comes and what they
send. The first trap is very simple: it never answers. This step is about the core that all traps will use: limits
for every client, and a log with one line of JSON for each event. There are 96 tests.

**Main idea:** a normal server trusts its clients a little. Here, every client is an enemy, so everything has a
limit: how many are connected, how many from one address, how long, and how many bytes. A trap gets a `Connection`
from `connection.py` and never the socket. It can only call `read()`, and `read()` checks the limits. So when I write
the HTTP trap next, I cannot forget one.

Two time limits are necessary. A client that sends one byte every half second is never idle, but it holds a place
for ever. This attack is called Slowloris. `idle_seconds` does not stop it, `total_seconds` does.

**Security point:** what happens if the log cannot be written? Then the honeypot is only an open port, and nobody
notices. So it stops, with exit code 3. All tasks are in one `TaskGroup` in `server.py`: if one fails, all others are
cancelled. For an error in a trap this would be wrong, because an attacker who finds a bug would have an off switch. So
`_serve` catches these errors, and only this one client is ended.

**A mistake found with a real flood:** first, I only limited how many connections are open at the same time. Then I
let 4 clients connect again and again, with short connections and random bytes. They wrote 250 MB of log in a second. The
log can have 1,000 MB, so it was full after 4 seconds, and the honeypot stopped. Now there is also a limit for new
connections in a minute, and one address needs almost 3 hours for this. With 100 addresses it still works in 2
minutes. This is in the Limits.

**Something I did not know about asyncio:** `await` does not always give the other tasks a turn. If the next client is
already waiting, `sock_accept()` is ready at once. With 50 clients in the queue, the first one was served only after all
50 were accepted. In a flood, no timeout would ever end. I tested this before I wrote the server, and one line
prevents it: `await asyncio.sleep(0)`.

**A bug found by a test:** the program said "silent trap on port 2222" before it was ready for a signal. If somebody
stopped it at this moment, there was no `stopped` event, and it looked like a crash.

I broke the code in 222 small ways. At first the tests noticed 181. One of the missing ones was serious: with it, an
address could get more places than allowed after it closed one connection. Now they notice 205. The test for IPv6
does not run on the computer where I worked, because it has no IPv6. It runs only in CI.

**Can you explain it?**
1. Why does the honeypot stop when the log is full? Why not delete the oldest lines, as many programs do?
2. A refused client is counted, but there is no line for it in the log. Why? And how do you still find its address?
3. Why is an IPv6 network with 2^64 addresses only one client for `owner()`?

**Try it yourself:** run `honeytrap run --log events.jsonl --tcp 2222 --max-seconds 10`. In a second terminal, run
`ssh -p 2222 root@127.0.0.1` and look at what `ssh` said before you typed anything:
`jq -ac 'select(.event == "data")' events.jsonl`. Then be the slow client:
`while sleep 1; do printf x; done | nc 127.0.0.1 2222`. Which `reason` is in the log? At last, delete the line
`await asyncio.sleep(0)` in `server.py` and run `pytest`. Which test fails?

## 2026-12-28: 06 netsentry, the report and the false alerts

**Built:** `netsentry detect --format html` makes one page with a timeline: one bar for each alert, from its start to
its end, and the details below. `--format json` gives one object that also says if the whole capture was read. And I
measured how many alerts are false. This was the last step, so netsentry is done. It has 779 tests now.

**Main idea:** a tool that gives an alert for everything finds every attack, and nobody reads it. So the question is
not only "does it find the attack?", but also "is it quiet when there is none?" `tests/office.py` makes a working
day in code: 20 honest people for 8 hours. `tests/measure.py` does this for 100 different days:

- Only people: no alert on 100 days. With an attack hidden in the same traffic: all 9 alerts on every day.
- One good mail program that looks every 5 minutes: a false alert on every day. The same for a monitoring system and a
  virus scanner that asks with DNS names. A second router gives one on 99 of the 100 days.

So the rules are right about "this is regular", but this is not the same as "this is evil". With 20 such mail programs
there are 20 false alerts a day, and a real beacon is rare. In a job, the next step would be a list of known servers.

**Security point:** the report shows text that an attacker wrote, such as a DNS name with `<script>` in it. There are
two defences. `tag` in `webpage.py` escapes everything that it did not build itself. And the Content-Security-Policy
forbids all scripts. I tested both in a real browser: with the escaping turned off, the policy still stopped every
script. With both turned off, the script did run. So I know that the test can fail.

A second point: the page shows at most 100 alerts of each kind. It takes the heaviest ones, and not the first ones.
If not, an attacker could cause 100 small alerts first, and hide the big one behind them.

**"0 of 100" is not "never".** If 3% of all days had a false alert, there would still be a chance of 5% to see none in
100 days (0.97 multiplied 100 times). So I can only say "most likely below 3%". And I made the traffic, so there is
only in it what I thought of. To see if my days are too easy, I made the limits smaller. Then normal people do
cause alerts, for example 17.5 a day with 10 of 20 pauses. The beacon limit has the least room: with 14 and not 16,
12 of 100 days have a false alert.

**A bug found by accident:** I closed standard error with `2>&-`, and the JSON was broken. In Python, `sys.stderr` is
`None` then, and `print(file=None)` writes to standard output. So my summary was in the middle of the JSON. It is
repaired here. loghunter has the same bug, and the other tools print in the same way. I did not change them in this
session.

**Two more mistakes, in the page:** the time scale was above the names and not above the bars, so every bar was at the
wrong time. The tests were all fine, and I saw it only in the picture. And long lists are cut after 10 lines, but
the list of problems was cut too. Its last line is "stopped after packet 61", the most important one.

Then I broke the code of the report in 467 small ways. At first the tests noticed 382. One of the missing ones was the
time scale again, so I wrote tests for it. Now they notice 414. The others are mostly the words of a sentence.

**Can you explain it?**
1. The mail program is not an attack, and the alert is still right about what it says. What would you do with such an
   alert in a real company, and why not just delete the rule?
2. Why does the page need the escaping and the Content-Security-Policy, if each one alone stops the script?
3. A friend measures 10 days, sees no false alert, and says "my tool has a rate of 0%". What do you tell him?

**Try it yourself:** run `python tests/captures.py`, then
`netsentry detect --format html incident.pcapng > report.html`, and open the page. Hold the mouse over a bar. Then run
`python tests/measure.py 3`. Now change `lognormvariate(0, 1)` in `tests/office.py` to `lognormvariate(0, 0.3)`, so that
all pauses of a person are nearly the same, and run it again. How many false beacons are there now, and why? At last,
write `else part for part` and not `else escape(part) for part` in `webpage.py`. Which tests fail?

## 2026-12-28: 06 netsentry, beacons and cleartext passwords

**Built:** `netsentry detect` now finds beacons: a program that calls its master at regular times, for example once a
minute, and asks for orders. It also finds passwords that are sent without encryption, in HTTP and FTP. The
project has 692 tests now. Only the report is missing.

**Main idea:** people open websites at random times, but a program sleeps and calls again. `find_beacons` in
`beacons.py` looks only at the pauses between the calls. If 16 of 20 pauses are close to the middle one, it is a
beacon. Close means at most 30% longer or shorter, because attackers sleep a random time on purpose.

For passwords, `cleartext.py` has another problem: TCP cuts a request into packets, and the cut can be in the middle
of a password. `Message` puts the pieces in the right order with the numbers that TCP gives to every byte.

**Security point:** a tool that finds a secret must not send it to more people. Alerts go into tickets and logs. So
`find_logins` returns who sent a password and how, but not the password. The user name is only `al***`,
because some services take a secret key as the user name.

And "0" must be honest. A recording of 5 minutes cannot show a program that calls once an hour, so `detect` now says
which beacons it could see. If a piece of a request is missing, the exit code is 3.

It is easy to hide from the beacon search: sleep a completely random time, or use a new server for each call. Tokens
and cookies without encryption are not found. This is in the Limits, and most of it has tests.

**A mistake found with numbers:** first I wanted to use the usual formula, the median of the differences. Then I made
random calls in code, 400 recordings for each speed. For some speeds, up to 19% of them were a "beacon"! With "16
of 20" it was none, and it finds a program that sleeps up to 50% less just as well.

**A bug found by a test:** a form can have a field with the name `userPassword`. My code looked for a field with "user"
in its name, took this one, and the alert showed the first two letters of the password. Now a password field is
never the user.

A third one was in my test, and it is the same mistake as last time. I sent two logins over HTTPS, and there was
no alert. Good? No: `curl` used a proxy, and the two logins were never in the recording. I saw it only
because a beacon to port 443 was missing too. I did both again, and looked first if the packets are there. Now all 11
logins and all 5 regular programs are found, and normal traffic gives no alert.

I also had to change `flows.py`. A program that always uses the same source port was one long flow, and so
no beacon. Now a new `SYN` with a new number begins a new flow. Then I broke the new code in 269 small ways, and the
tests noticed 242. The others are mostly type hints and exact limits.

**Can you explain it?**
1. The connection of a beacon is encrypted. What can netsentry still see, and why is this enough?
2. A server is gone, and the computer sends every `SYN` again after 1, 3 and 7 seconds. How does netsentry know that
   these are not new calls?
3. `Authorization: Basic YWxpY2U6eA==` looks like a secret code. Why does it not protect the password? And what does
   protect it?

**Try it yourself:** start `python -m http.server 8000 --bind 127.0.0.1`, and in a second terminal
`sudo tcpdump -i lo -w my.pcap port 8000`. In a third one, run
`for i in $(seq 25); do curl -s -o /dev/null -u me:test http://127.0.0.1:8000; sleep 6; done`. Stop tcpdump, and
run `netsentry detect my.pcap`. You get two alerts. Now use `sleep $((RANDOM % 30))` and more calls: is it still a
beacon? At last, delete `or _opens_again(packet, flow)` in `flows.py`. Which five tests fail, and why?

## 2026-12-28: 06 netsentry, DNS tunnels

**Built:** `netsentry detect` now finds DNS tunnels too: a program that writes a stolen file into the names of
DNS questions, piece by piece, such as `<piece 1>.example.com`. It also finds programs that use port 53 for
something that is not DNS, such as a VPN. One domain is one alert. The project has 531 tests now.

**Main idea:** the roadmap said label length, entropy and number of questions. I did not make three limits,
because an attacker can stay below each one. I multiply them, and the result is one number: bytes. The function
is `data_in` in `tunnels.py`: letters times entropy, divided by 8. Entropy says how many bits one letter
carries. `DnsWatch` adds this up for each client and domain, and 1,000 bytes in 5 minutes are an alert. The new
file `dns.py` only reads the names.

I was surprised how good this number is. I sent a file of 600,000 bytes through two real tunnel programs. For
`iodine` the alert said 612,586 bytes, and for `dns2tcp` 623,168.

**Security point:** limit what the attacker wants, and not how he looks. He can use short names, words, or
upper and lower case. But he wants to get his bytes out, and these are what is counted. The other half is to know
who hears the question. For `a.b.example.co.uk` this is the owner of `example.co.uk`. I allow such endings only
from a fixed list. If the code guessed them, an attacker could buy a domain that looks like an ending, and
every question would count for a new "domain".

A message on port 53 that nobody can read gives exit code 3, also without an alert. "0 tunnels" would be a lie.

It does not find a slow tunnel, a tunnel over many domains, orders that come back in the answers, or DNS
inside HTTPS. This is in the Limits, and most of it has tests.

**A mistake found with real traffic:** my first limit was 2,000 bytes. All my own tests were fine. Then I
recorded iodine while it only connects and waits, and there was no alert: it needs only 1,400 bytes for
this. So I counted how many names a browser would need, and now the limit is 1,000.

A second one was in my test, and not in the code. I wanted to show that normal traffic gives no alert, and it gave
none. But the DNS server in my test network was set up wrong, and it did not answer one question. "No alert"
proved nothing. I repeated it and checked first that all 3,000 answers came. Now it is a real result.

A third one was a real hole, and I found it when I read my own code again. Over TCP, one packet can have several
questions. If a client sends the packet in two fragments, the first one can look good, or empty, and the rest is
hidden. My code said nothing about it. Now a TCP packet that is not whole always gives exit code 3.

Then I broke `dns.py` and `tunnels.py` in small ways again. This showed two real gaps in the tests, and I closed them.
At the end the tests noticed 250 of 259 changes. The other 9 change nothing that matters, such as the words of a
message.

**Can you explain it?**
1. The computer of the victim may talk only to the DNS server of the company. Why does the attacker still get
   the data?
2. A name with 32 random hex letters has an entropy near 4 bits per letter. How many bytes can it carry? And why
   does the name `aaaaaaaa` still count as 1 byte?
3. The file comes in and does not go out. Why is the number in the alert much too small then, and why is there an
   alert anyway?

**Try it yourself:** run `python tests/captures.py` and `netsentry detect tunnel.pcapng`. Then record your own
computer for five minutes with `sudo tcpdump -i any -w my.pcap port 53`, open some websites, and run
`netsentry detect my.pcap`. If it says that there is no DNS, your browser hides it in HTTPS. At last, delete the
two lines that begin with `if message.name in talk.names` in `tunnels.py`. Which two tests fail, and which normal
program would give an alert now?

## 2026-12-28: 06 netsentry, ARP spoofing

**Built:** `netsentry detect` now finds ARP spoofing too: a device that says "I have the address of the
router", so that all the others send their packets to it. One liar is one alert. With the new option
`--gateway 192.0.2.1=MAC` you can say which router is the real one. The project has 416 tests now.

**Main idea:** the new file is `arp.py`. ARP answers the question "which network card has this address?",
and nobody checks the answer. `ArpWatch` writes down every "this is my address", with the time. Two
devices with one address in 5 minutes is an alert, and so are 10 answers that nobody asked for. After a long
silence, a new owner is normal, because DHCP gives an address to the next guest. But a router does not leave,
so for a router the time does not matter.

**Security point:** do not ask the liar who he is. In ARP, everybody can say "I am the router". So
`_is_router` looks at what the others do: who gets packets for many different addresses? And "the first one is
right" is a trap. If you start the capture during the attack, the liar is there first, and the real router
gets the blame. Without `--gateway`, the name of the liar is only a good guess. It is the same with SSH:
the first key is only trusted, but a key that you compared yourself is known.

I tested it in a small virtual network with a real `arpspoof`. It found every attack, and named the right
device, also when the capture began in the middle. Normal traffic gave no alert. But when a second router took
the address, and this was no attack, it gave an alert too. This is in the Limits. I also wanted to test with
`ettercap`, but it did not start on this computer, so I say nothing about it.

"Rogue gateway" means only ARP here. A false router from DHCP or IPv6 is not found. This is my decision,
and it is in the Limits too.

**A bug found with real traffic:** my own test capture was fine, but in the real one, the address of the client
was also called `gateway`. The reason: when the attack works, the liar gets the packets for everybody,
so he looks like a router himself. When the client took its address back, it looked as if it took it from a
router. Now the real owner decides if it is the address of a router, and not the liar.

A second one: `tcpdump -i any` does not save who received a packet. I said `"gets_traffic": false`, but the
truth is "I do not know". Now it is `null`. Then I broke the new code in 346 small ways, and the tests noticed
331. The others are mostly type hints, exact limits, and the words of messages.

**Can you explain it?**
1. Why does the victim not notice that all of his packets go over the computer of the attacker? And what does
   HTTPS still protect?
2. A device takes an address after one hour of silence. When is this an alert, and when not?
3. You are in the middle of an attack, and you want to use `--gateway`. Why is `arp -a` on your computer the
   wrong place to look for the MAC address?

**Try it yourself:** run `python tests/captures.py` and `netsentry detect spoofing.pcapng`. Then run it again with
`--gateway 192.0.2.1=02:00:00:00:00:66`, which is the MAC address of the liar. Who gets the blame now, and why?
Look at your own network with `ip neigh` (Windows and macOS: `arp -a`): is the MAC address of your router the same
as on its label? At last, delete the line that begins with `claims.sort` in `arp.py`. Which four tests fail?

## 2026-12-27: 06 netsentry, port scans

**Built:** the command `netsentry detect`. It finds SYN, FIN, NULL and Xmas scans in a recording: many ports
of one host (vertical), or one port of many hosts (horizontal). One scan is one alert, and the alert also
says which ports were open. The project has 318 tests now.

**Main idea:** two steps, both in `scans.py`. First, `kind_of_probe` looks at one flow: was this only the
question "are you open?", or did the two really talk? Then `Window` counts how many different ports and
hosts one source asked in 5 minutes. This is the same idea as in loghunter. A client who talks to 200
servers gives no alert, because he really talks to them.

**Security point:** believe the side that wins nothing with a lie. A scanner can send `ACK` and data to a
closed port, and then his part looks like a normal conversation. But he cannot make the port say "open". So
the reply decides, and not the question. And a NULL packet is never normal, so one is enough for an alert. A
`SYN` without success is often normal, so there I need 15 ports or 25 hosts. These numbers are my choice.

I tested with real `nmap` and `masscan` scans between two virtual network cards. It found all SYN, FIN, NULL
and Xmas scans, also with `-f` and with false answers first. 180 normal downloads gave no alert. It does not
find `-sA`, `-sM`, UDP, ping sweeps and very slow scans. This is in the Limits.

**A bug found in review:** `flows.py` kept only the sum of all flags. If the attacker sends `SYN` and then
`ACK`, the sum is the same as one `SYN+ACK`. So it looked as if he had said "open", and a victim who never
sent one packet was the scanner! Now `Traffic` also keeps `accepted`, `refused` and the first `question`.

Then I broke the code in hundreds of small ways to look for gaps in the tests. One of them showed the same
mistake in another form. If the attacker sends a false `SYN+ACK` first, always from a new port, and the victim is
silent, there were two alerts, and one had the wrong name. The line `if reply.question` stops this. At the
end the tests noticed 864 of 941 changes. The others are mostly type hints and the words of messages.

A smaller one: nmap with `SYN` and `FIN` together was a normal `SYN` for me, until I saw the real scan.

**Can you explain it?**
1. In an Xmas scan, an open port and a firewall look the same. Why? And why does a SYN scan see the difference?
2. A client opens 200 websites in one minute and gives no alert. A scanner with 25 hosts does. What must be
   in the packets of the client that is not there for the scanner?
3. `nmap -f` hides its questions, and netsentry still names the right computer. Which packets does it use
   for this? And why is an `unseen` alert a weaker proof than a `syn` alert?

**Try it yourself:** scan your own computer. Start `sudo tcpdump -i lo -w my.pcap`, run `nmap -p 1-100 127.0.0.1`
in a second terminal, stop tcpdump, and run `netsentry detect my.pcap`. Try it again with `-p 1-14`. Then
delete the two lines that begin with `if reply.question` in `scans.py`. Which test fails, and who gets the
blame? At last, change `ports` in `Limits` to 5. Which normal programs would give an alert now?

## 2026-12-27: 06 netsentry, from packets to flows

**Built:** the first part of project 06. `netsentry flows` reads a recording of network traffic (pcap or
pcapng) and prints one line for every conversation: who began, with whom, how many packets and bytes in
each direction, and which TCP flags. It has 218 tests. All test traffic is built in code. It does not find
attacks yet.

**Main idea:** a packet is only bytes, with one header inside the other: Ethernet, IP, TCP. A header has a
fixed plan, so `struct` can read it with one line, such as `>HHI4xH6x` for TCP in `packets.py`. Then
`flows.py` puts question and answer together. They have the same two ends in the other order, so the key
is a `frozenset`, which has no order.

**Security point:** the sender wrote every byte, and he may be the attacker. So a length is only a claim,
and it must fit to the bytes that are really there. And "I could not read this" is never the same as
"nothing was there": a bad packet gives exit code 3.

The roadmap said to use the library dpkt. I tested it with damaged files first. It ends at a block with
the length 0 and gives no error. It reads a false port number from the middle of an IPv6 message. And it
crashes on some packets that are correct. Each point is a place to hide, so I decided to read the headers
without it. This is my decision and not yours, so tell me if you want dpkt back.

**A bug found in review:** I recorded real `nmap` scans between two virtual network cards. With `nmap -f`,
the questions are split into small pieces, and netsentry refuses them. Only the answers "closed" were left.
So the scanned server was the source of 201 flows, and it looked like the attacker! Now `_decode_tcp`
knows which packets are surely an answer: `SYN+ACK`, and `RST+ACK` with the sequence number 0.

Two more: a second fragment could write new flags over the first one, and this was exit code 0. And an
empty IPv6 packet is allowed to have the length 0, but I refused it. A test that I wrote for a gap found
this one. I had broken the code in 593 ways to look for gaps. At the end it was 609 ways, and the tests
noticed 563. The other 46 are mostly exact limits, such as 262,145 in place of 262,144.

**Can you explain it?**
1. `nmap -f` sends only 8 bytes of TCP in the first fragment. What is in these 8 bytes, what is missing, and
   why does this help an attacker?
2. A closed port answers a `SYN` with `RST+ACK` and the sequence number 0. Why does netsentry not say that
   every `RST` is an answer?
3. A block in the file says that its length is 0. Why does netsentry stop there, and not skip the block and
   continue?

**Try it yourself:** run `python tests/captures.py`, open `demo.pcapng` in Wireshark, and find the three
flows there. Then record your own computer for one minute with `sudo tcpdump -i any -w my.pcap` and look for
the flow with the most bytes. At last, delete the line `_check_later_fragment(protocol, offset)` in
`packets.py`. Which tests fail, and what could an attacker do now?

## 2026-12-27: 05 vaultlite, weak passwords and the threat model

**Built:** the command `audit`. It finds passwords that are easy to guess, that are used twice, or that
have the username or the website in them. It checks the master password too, and `create` and
`change-master` now refuse a weak one. The README has a threat model with two tables: what vaultlite
protects against, and what it does not. The project has 462 tests and is finished.

**Main idea:** use a tool again, and do not write it again. passaudit already counts how many guesses a
password needs. `weakness.py` only adds what passaudit cannot know alone: the other entries, the
username and the URL. The function `estimate` takes a list of common words, so I give it these words as
if they were very common. For the shop `tiger-shoes.example.com`, `ShoesRt5!v9x` is weak. For every
other website it is good.

**Security point:** passaudit is not on PyPI, and the name is free. If `pyproject.toml` had only the name,
a stranger could upload a package `passaudit`, and it would see all passwords. This is called dependency
confusion. So there is the address of this repository with one fixed commit.

And `audit` never uses the network. A question to Have I Been Pwned sends 5 characters of a hash. For the
master password, this would be a gift to somebody with a stolen vault. I tried it: of 10,000,000 wrong
guesses, only 13 had the same 5 characters. They need 9 seconds and not 39 days.

**A bug found in review:** it was in passaudit, which was already `Done`. I sent it broken answers from a
small server on this computer. When an answer was cut in the middle, passaudit said "not found", and this
counts as good. The missing part could have had the password in it. Three other broken answers were a
crash. Now `fetch_range` in `breach.py` compares the length with what the server announced, and everything
strange is "could not check". A test cuts the answer at every byte. I could not reach the real service from
here, so please run passaudit once with the network.

In my own new code, one password for 10,000 entries would have made 10,000 lines with 9,999 names each. Now
there are three names and a number.

**Can you explain it?**
1. What could happen if `pyproject.toml` had only `"passaudit"`, like it has `"cryptography>=46"`? And why
   is a commit better than the branch `main`?
2. Five characters of a hash fit to one password in 1,048,576. Why is this harmless for a password alone, but
   not for the master password of a stolen vault?
3. Somebody puts back your vault from last week. Why does vaultlite open it without an error, although every
   changed byte is noticed? What would you need to notice it?

**Try it yourself:** make a vault with three entries, two of them with the same password, and run `audit`.
Then change `MIN_OWN_WORD` in `weakness.py` to 3. Which test fails? Make 100,000 random passwords with 12
characters and count how many are weak for the username `ali`, before and after your change. At last, run
`strace -f -e trace=%network vaultlite audit my.vault` and look for a connection.

## 2026-12-27: 05 vaultlite, a new master password and a backup

**Built:** four new commands. `change-master` changes the master password. `upgrade` makes every guess
more expensive, and never cheaper. `backup` checks the vault and copies it to a new file, and `restore`
brings it back. The project has 387 tests. Only the check for weak entries and the threat model are
missing now.

**Main idea:** a save writes three things: the entries, the master password (through the key) and the
cost. `_changing` in `vault.py` already did this safely, with the lock and the rename. So
`change_master` and `upgrade` are only a few lines: they open the vault, change one of the three things,
and the same save does the rest. I killed the program 200 times during a change. Every time, exactly
one of the two passwords opened the vault, and no entry was lost.

**Security point:** a new master password does not change old copies. A website has one server, and it
can refuse the old password. A file has no server. Whoever has an old backup and the old password can
open it for ever, and it also keeps its old cost. So the program says this after every change. If the
password was stolen, only new passwords on the websites help.

**A bug found in review:** the worst one was in my check of the tests. I broke the new code in 242 ways,
and the tests noticed all 242. This was too good, because some of them changed only a docstring. The
reason: a program that starts in the background with `&` ignores Ctrl+C. So my test for Ctrl+C failed
every time, and it looked as if the tests had found the change. I repaired it and did it again. The true
result is 194 of 231, and the other 37 are only words or make no difference.

Two smaller ones: `Path.is_dir()` crashes if we may not look into the folder above, so
`refuse_bad_target` in `storage.py` uses `os.path.isdir`. And a new test showed that the lock is not
fair. Programs that save without a pause can let another one wait until it gives up. Nothing is lost, and
this is in the Limits of the README.

**Can you explain it?**
1. Somebody saw your master password, and you change it at once. In which case are your passwords safe
   now, and in which case not?
2. `backup` makes exactly the same bytes as `cp`. What does it do before that, and why is this
   important? And why does it not read the file a second time to copy it?
3. Why does `restore` refuse to replace a vault that is already there, although this is one more step
   for the user?

**Try it yourself:** create a vault, make a backup, and change the master password. Now open both files
with both passwords. Which two of the four work? Then measure `vaultlite list` before and after
`vaultlite upgrade my.vault --memory 1024`. How much more expensive is one guess for an attacker, and how
much longer do you wait? At last, look at bytes 10 to 21 of both files with `xxd` and find the cost.

## 2026-12-27: 05 vaultlite, the commands and the random passwords

**Built:** vaultlite is a program now. The commands are `create`, `add`, `get`, `list`, `delete` and
`generate`. It asks for passwords and does not show what you type, and it can make random passwords.
For scripts, `--stdin` gives the same answers from a pipe. The project has 287 tests. To change the
master password and to make a backup are the next step.

**Main idea:** a password is never an argument. The shell writes arguments into its history, and other
users can see them in the list of programs. So `Terminal` in `prompts.py` asks with `getpass`, which
turns the echo of the terminal off. The question goes to the terminal and not into the output. That is
why `vaultlite get my.vault bank --only-password | wl-copy` copies the password and nothing else.

**Security point:** `getpass` alone is not safe enough, so I tried it before I wrote the program. If it
cannot hide the answer, it prints a warning and reads the password visibly. Here this is an error. An
arrow key writes `\x1b[D` into the password, and nobody sees it. And of 5,000 letters, only 4,095
arrive, because the terminal cuts the line and says nothing. In both cases the vault could store a
wrong password without an error. Now both are refused.

**A bug found in review:** there were four, and three of them were in my tests. The test for a full disk
was green even without the line that finds this error, because this computer has the setting
`PYTHONUNBUFFERED`. Now the test turns it off. The helper that types into a terminal waited for ever if
the program asked something unexpected. Now it stops after 20 seconds. And I wrote that 45 of 100
random passwords with 12 characters have exactly one digit. The exact calculation in the test said 47.
The one in the program: a wrong `--username` was an error only after all passwords were typed. Now it
is checked first.

**Can you explain it?**
1. Why is a password dangerous as an argument? And what is still in the history after
   `vaultlite add my.vault mail --username iji`?
2. A random password must have a digit. Why does `generate` throw the whole password away if there is
   none, and not simply put one in? And why `secrets` and not `random`?
3. Why must the number of lines be exactly right with `--stdin`? What could happen if the program
   ignored the lines that it does not need?

**Try it yourself:** in `generator.py`, take one character of each group, fill the rest from the whole
alphabet, and mix them with `secrets.SystemRandom().shuffle`. This looks correct too. Which test
fails? Make 20,000 passwords with 12 characters and count how many have exactly one digit, before and
after your change. Then run `strace -e trace=ioctl,read vaultlite list my.vault` and find the line where
the echo goes off.

## 2026-12-27: 05 vaultlite, the operations and a safe save

**Built:** the vault has entries now. The five operations are `create`, `add`, `get`, `names` and
`delete`. The file is private (mode 0600), a crash cannot damage it, and two programs cannot save at
the same time. The project has 170 tests. There is still no command to type. The command line, with
a hidden password prompt, is the next step.

**Main idea:** never write into the only good copy. `write_file` in `storage.py` writes a new file
next to the vault, waits until it is really on the disk (`fsync`), and then gives it the name of the
vault (`os.replace`). The rename is one step, so at every moment there is the old vault or the new
one. I killed the program 200 times at a random moment while it was saving. The vault opened every
time, and every confirmed entry was there.

**Security point:** a safe write is not enough. Two programs can read the same old vault, and then the
second save deletes the entry of the first. I took the lock away to see it: four programs saved 20
entries, 5 were left, and there was no error message. So `_changing` in `vault.py` takes the lock
before it reads. The lock is not on the vault, but on the file `my.vault.lock`. Every save puts a new
file in the place of the vault, and a lock on the vault would stay on the old one.

**A bug found in review:** names must not have control characters, because they could hide a line in a
list. My first version asked Python with `str.isprintable()`. But the answer is not the same in
every version. Python 3.11 does not know the newest emoji. One such name, saved with Python 3.13,
would have closed the whole vault on a computer with Python 3.11. Now the list is fixed
(`UNSAFE_IN_A_LINE` in `entries.py`), and I opened such a vault with both versions.

Two of my tests were also too weak. One started eight `create` at the same time, and it was green even
without the lock, because the dangerous moment is too short. Now the test makes this moment longer.
The other looked for a file that stays open, and the lock was hiding it.

**Can you explain it?**
1. What can happen if the program writes directly into `my.vault`? And why is there an `fsync` before
   the rename, and one more after it?
2. Why must the lock come before the read, and not only before the write? And why does `names` need
   no lock?
3. Why does `add` refuse to work with `sudo` on your vault, although root can read and write
   everything?

**Try it yourself:** add two entries, one with a password of 5 letters and one with 50, and look at
the size of the file after each `add`. What does somebody learn who has both copies? Then change
`encode` in `entries.py`, so that it adds spaces at the end until the length is a multiple of 1024. Why
can the old `decode` still read it? Which information is still visible?

## 2026-12-26: 05 vaultlite, the file format and the encryption

**Built:** the first part of a password vault. `seal` locks a text with a password, and `unseal`
opens it again. Argon2id makes the key from the password, and AES-256-GCM encrypts. The project has
56 tests. There is no command to type yet, and the vault has no entries. The operations are the next
step, and the command line comes after it.

**Main idea:** the dangerous part of GCM is the nonce. It is not secret, but if one key uses it
twice, the encryption cancels out, and the difference between both texts is visible without the key.
So `seal` in `container.py` has no argument for it. It makes a new nonce and also a new salt for
every save, and a new salt means a new key. One of the two is already enough
(`test_one_new_random_value_is_enough`). The price is one more Argon2id run for each save, about half
a second.

**Security point:** the tag of GCM does not prove that there is only one right password. Somebody who
knows two passwords can build a file that opens with both and shows a different text each time. I
made such a file, and it is in the tests. So the header has a check, the second half of the Argon2id
output. And the header is read before anything proves who wrote it. It could ask for 4 TiB of memory,
so `Cost` in `kdf.py` has a minimum and a maximum, also for reading.

**A bug found in review:** two tests were weaker than they looked. One cut the file at every position
and wanted an error, and it was always green. But when I broke the length check by one byte, nobody
noticed: the file was still refused, only after the expensive work. Now a short file must be refused
before Argon2id starts. The other test wanted a clean error when the memory is not there. On this
computer the system stops the whole program first, so no error can be printed. The test now only
simulates the failure, and the README says so.

I also wrote a small program in Node.js, only from the table in the README. Both programs open the
files of the other. And 1,999 files with random damage were all refused.

**Can you explain it?**
1. The nonce is in the file, and everybody can read it. Why is this fine, and what does an attacker
   see if the same key and nonce are used for two versions of the vault?
2. The file already has a tag. What does the check add? And why is it a part of the Argon2id output,
   and not simply the SHA-256 of the password?
3. Why does the cost have a maximum? Who would write a file with a very high cost, and what would
   happen when you open it?

**Try it yourself:** measure `derive` in `kdf.py` with 64 MiB, 256 MiB and 1 GiB. How long would a
list of 14 million passwords take with each? Then think of a graphics card with 24 GB of memory. How
many guesses fit in it at the same time? After that, make the check 16 bytes long in place of 32. Which
tests fail, and why must `VERSION` change too?

## 2026-12-26: 04 secretsniff, a hook, a workflow, and how good it is

**Built:** `secretsniff staged` scans the next commit, and `hooks/pre-commit` runs it and stops a
commit with a secret in it. A workflow scans all commits of this repository after every push. And now
there are numbers. In 80 public packages, 61% of the alarms are right. From the keys that two other
scanners found, it finds 89%, but only 10% of the passwords that a person made. The project has 859
tests, and it is done. The next project is vaultlite.

**Main idea:** a small sample can lie. `tests/sample.toml` has 71 lines with a label, and
`tests/measure.py` counts. I tried a rule that also finds short passwords such as `hunter2`. In the
sample it is better in both numbers: recall 69% and not 49%, precision 65% and not 64%. But in the 80
packages it gives 22,465 alarms and not 1,266. In the sample, half of the lines have a secret. In real
code it is about one line in 10,000, so even a rule that is seldom wrong gives mostly wrong alarms.

**Security point:** `git commit -a` puts the files on a second list, and only the variable
`GIT_INDEX_FILE` says where it is. My own `git.py` removed this variable, because a scan of another
folder must not see it. With this code, the hook would look at the first list, find nothing, and the
secret would go through. So `staged` gives no folder to Git, and then the variables stay
(`git_environment`). And a hook is only a help: `--no-verify` skips it, and `git merge` does not
start it. That is why the workflow does the same again.

**A bug found in review:** I first scanned 50 other packages. 9,875 of 16,839 alarms were one
mistake: in JSON, the Japanese word for password is `\u30d1\u30b9...`, it has digits, and it comes
after `"password":`. My tests did not know this case, because I did not know it. I also broke the code
in 490 ways. The tests missed two real things. One was that `staged` could compare with the last
commit of another repository.

**Can you explain it?**
1. What is the difference between precision and recall? Which one is bad if every developer starts to
   use `--no-verify`, and which one is bad if a key gets into the repository?
2. After the measurement, I did not repair the rules, although I know now what they miss. Why? What
   do I need before I can repair them and measure again?
3. The staged file is clean, but the file in the folder has a secret. What does the hook do, and why
   is this right? And what does it do the other way around?

**Try it yourself:** five of the eight missed keys are JSON Web Tokens. They start with `eyJ` and have
two dots. Write a rule for them in a copy of `rules.toml`, and compare with
`python tests/measure.py mine.toml`. Then scan a big project of somebody else with it. Is it still
good there?

## 2026-12-26: 04 secretsniff, known secrets, allowed secrets and SARIF

**Built:** an old project always has some findings, such as example keys. Now
`--write-baseline FILE` writes them to a list, and `--baseline FILE` reports only new ones. A comment
`secretsniff:allow github-token` behind a secret allows this one. `--format sarif` prints the result
for GitHub and editors. The project has 809 tests. A hook for Git and a workflow are the next step.

**Main idea:** an exception must cover as little as possible. So an entry in the list is one secret,
of one rule, in one file (`Entry` in `baseline.py`). The same password in another file is reported.
The line is not in the list, because lines move. I made a list for Django 5.0 and scanned Django 5.2
with it: all 12 findings were known. With file and line it would have been 6. And one comment allows
one secret, only behind it and in the same line (`_is_allowed` in `engine.py`). Otherwise one
comment in a JavaScript file with a single long line would allow the whole file.

**Security point:** the list is in the repository, so it must not leak what it hides. The
fingerprint from the last step has a new key in every run, so it cannot be used again. With a fixed
key it is fast, and so it is easy to guess: my computer tried 779,000 passwords in a second. So the
list has an scrypt hash, and there it was 6. SARIF was the other trap. The standard has a field for
the line with the problem, and the validator even asks for it. In a secret scanner this line is the
secret.

**A bug found in review:** the validator of Microsoft refused my first SARIF file, because GitHub
wants a text `fullDescription` for every rule. My own tests did not exist yet, but they would have
been green, because I did not know this rule. I also broke the code in many ways. In the first round
the exit codes could change and no test noticed: the tests compared them with the same constant that
was broken. Now they compare with the numbers 0 to 3. In the second round, with 807 ways, two more
gaps were real. One was the path in the list if `history` starts in a subfolder.

**Can you explain it?**
1. The baseline has a salt that everybody can read. What does the salt still protect against, and
   what does it not protect against?
2. `--write-baseline` gives exit code 1 if there are secrets, although it did its job. What would go
   wrong in a build server with code 0?
3. You scan the code of somebody else. Why do you need `--no-allow`, and why should you not use the
   baseline in that repository?

**Try it yourself:** measure how long one `hashlib.scrypt` with the settings in `SCRYPT` takes, and
calculate the time for a list of ten million passwords. Then change `n` to `2**17` and `p` to 1. What
does Python say, and what is it protecting you from? What must happen to `_VERSION`, and why?

## 2026-12-26: 04 secretsniff, scan the whole Git history

**Built:** `secretsniff history .` finds secrets that were deleted long ago, in every branch, tag and
stash. It names the commit that brought each secret in, and says it only once. It also reads the
messages of the commits. The project has 569 tests. There is no baseline file and no SARIF output
yet, that is the next step.

**Main idea:** Git does not store changes, it stores the whole content of every version. So I do not
search in the text of `git log -p`. Git lists the commits, the oldest first, and which files each of
them added (`list_history` in `history.py`). Then one `git cat-file` gives the content, and every
version is scanned like a normal file. `git log -p` would be shorter, but it is made for people: it
shows nothing for a merge, and only `Binary files differ` for a file that Git calls binary.

**Security point:** "once for each secret" can hide a leak. All SSH keys without a passphrase have
the same first line, and my rule marks only this line. So a second leaked key would look like a copy
of the first one. Now everything up to the end of the key counts. To compare two secrets without
storing them, `Finding` has a fingerprint. It is an HMAC and not a plain hash, because anybody can
hash a list of weak passwords and compare. A shallow clone is dangerous too. It has only the newest
commits and looks clean, so it gives exit code 3.

**A bug found in review:** two things. To compare long tokens, I let the general rule read 2,000 more
characters. All tests passed, but then I measured the worst text: 4.9 seconds for 1 MB, before it was
1.6. With 1,000 characters it is 3.2. The second one was a test that tested nothing. I removed
`--date-order` on purpose, and the test for a wrong clock still passed. It needs a second branch, or
Git gets the order right anyway. I also compared the tool with a slow and simple search on 250 random
repositories, and both found the same secrets.

**Can you explain it?**
1. A secret was deleted one minute after the commit. Why is it still in the repository, and why is
   "replace the secret" the first step and not "clean the history"?
2. Why does `history` use `rev-list`, `diff-tree` and `cat-file`, and not `git log -p`? Name one
   secret that `git log -p` does not show, and one danger in a repository of somebody else.
3. The fingerprint has a random key that is new in every run. What could somebody do with a plain
   SHA-256 of a password? And why can the baseline file in the next step not use this fingerprint?

**Try it yourself:** make a commit with a fake secret, then remove it with `git commit --amend`.
`secretsniff history .` does not find it, but `git reflog` still knows the old commit. `git rev-list`
has an option for that. Add it to the program, as an own option. Write the test first.

## 2026-12-26: 04 secretsniff, scan a whole folder

**Built:** `secretsniff scan .` scans a folder. In a Git repository it leaves out what `.gitignore`
covers. It also reads binary files and UTF-16, and `--ignore`, `--max-size` and `--show-skipped`
are new. The project has 473 tests. It cannot scan the Git history yet, that is the next step.

**Main idea:** Git makes the list of files, I do not read `.gitignore` myself (`tree.py`). The
reason is a common accident: somebody commits `.env`, sees it, and adds it to `.gitignore`. But
that only works for files that are not tracked, so Git still has the secret. My own parser would
have skipped exactly this file. And binary files are scanned, not skipped. In 2024 a token of a
PyPI administrator got out in a compiled `.pyc` file. On 4,475 binary files of public packages,
only 2 files gave false alarms.

**Security point:** the scanned folder can attack the scanner. A repository has its own settings
in `.git/config`, and `core.fsmonitor` there names a program. I tried it: a plain `git ls-files`
started my test program. A missing object did the same, because Git asks the "server" of the
repository for it, and the address can also be a program. `_run_git` turns both off. File names
are hostile too. A line break could fake a line of the report, and a token in a file name would be
printed by the report itself. So names are escaped, and cut before a secret (`Report.name`).

**A bug found in review:** the first real run showed two bugs that the tests had not seen. In a
UTF-16 file the column in line 1 was wrong by two, because of the mark at the start. And one
warning of Git came twice. I also broke the code in more than 200 ways, and the tests missed nine
that matter. One was a list that loses items while a loop goes over it (`subfolders[:]` in `_walk`).
Now they miss five, and none of these changes what a scan finds on Linux.

**Can you explain it?**
1. `git ls-files` ends with code 0, but one folder is missing in its list. How can that happen, and
   how does secretsniff notice it?
2. A UTF-16 file starts with a mark that says so. Why does `to_text` not trust it?
3. `secretsniff scan build` finds no file, because `.gitignore` has `build/`. Why is this exit code
   3 and not 0?

**Try it yourself:** a `.zip` is only counted as `binary`, because its content is compressed. Look
into it with `zipfile` from the standard library. Write the test first. What does a small `.zip`
with 10 GB of zeros in it do to your code, and what stops it?

## 2026-12-26: 04 secretsniff, a rule engine for leaked secrets

**Built:** `secretsniff scan FILE` finds passwords, tokens and private keys in one text, and prints
only the place and the kind. There are ten rules in a TOML file, and `--rules` takes own ones. The
project has 309 tests. It cannot scan a folder or the Git history yet, those are the next steps.

**Main idea:** three questions, from cheap to strict: is a keyword there, does the regex match, does
the value look random? For the third one I wanted to use entropy with a limit of 3.5. Then I
measured it. Hex has only 16 symbols, so it has never more than 4 bits, and the limit missed 19 of
100 random hex keys. Names such as `config.default_token` have as many bits as these keys. The
question "is there a digit?" was much better: 46 false alarms in 72,342 files in place of 754
(`generic-secret` in `rules.toml`).

**Security point:** a scanner that prints the secret leaks it a second time, because its output
ends in the log of a build server. So `Finding` in `engine.py` does not even hold the secret. And a
rule with a mistake finds nothing, which looks like good news. So `rules.py` refuses everything that
it does not understand, and a UTF-16 file gives exit code 3 and not "no secret".

**A bug found in review:** my first general rule wanted a space or a quote after at most 200
characters. A longer token, such as a JWT, was not found at all. It is found now. One of my checks
was wrong too: a PGP key gave "no secret", but the file was empty, because gpg had failed. With a
real key the rule worked. I also broke the code in 130 ways, and the tests missed 12. One was the
missing `flush` again, as in the two projects before. After the fixes I tried 141 ways. The only one
that is still missed is a keyword without its last character, and that changes nothing.

**Can you explain it?**
1. `abcdefghijklmnop` has more entropy than most random hex keys. Why, and what does entropy really
   measure?
2. A keyword that does not fit its regex is dangerous. What happens, and why does nobody see it?
3. In `password: secret_key = "..."`, why must the search go on at `secret_key`, not behind it?

**Try it yourself:** PyPI tokens start with `pypi-`. Add a rule for them. First run the tests with
only the rule: which test asks you for a fake secret? What happens if your rule stands behind
`generic-secret`?

## 2026-12-25: 03 loghunter, reports as text, JSON and HTML

**Built:** `loghunter detect` prints a report that a person can read. With `--format json` or
`--format html` the same report goes to a program or a browser. The worst attack comes first. The
project has 464 tests and is done.

**Main idea:** a report must also say what it does not know. Somebody may read it weeks later,
without the terminal and the exit code. So every report says if the whole log was understood, and
with which limits (`headline` in `report.py`). For a damaged log the first line starts with
`INCOMPLETE`, and never says `No attack found`.

**Security point:** the attacker writes a part of the page, because a user name can be HTML. This
is called stored XSS. I tried it on a real OpenSSH server on a closed test network: sshd escapes
terminal codes, but it wrote `<img src=x onerror=alert(1)>` to the log as it is. There are two
walls against this. `tag` in `webpage.py` escapes all text that it did not build itself, so a
forgotten step is ugly but not dangerous. And a Content-Security-Policy tells the browser to run
no script. I took the walls away one after the other in Chromium. Without both, the script ran.
With only the policy, the browser refused it.

**A bug found in review:** my first browser test proved nothing. Also the page without any wall
was quiet. The first name was `<script>alert(1)</script>`, but sshd cuts a name at `/`, so the
script never ended and swallowed the rest of the page. Without this third page, I would have
believed a test that cannot fail. I also broke the code in 82 ways, and the tests missed 13. One
was a report with the default limits in place of the real ones. All 82 are caught now.

**Can you explain it?**
1. The page escapes everything already. Why does it still need a Content-Security-Policy?
2. A user name is 60 spaces and then `CRITICAL  198.51.100.7`. What is the trick, and what stops it?
3. Why is the JSON report one object, and not one line for each attack?

**Try it yourself:** the report shows UTC, but the log of this server is in the time of Karachi.
Show both times in the text report. Write the test first. Which time should stay in the JSON, and
why?

## 2026-12-25: 03 loghunter, one alert for one attack

**Built:** one attack is one alert now, also when it breaks several rules. Every alert has a
severity from low to critical. `--config FILE` reads the limits and an allowlist from a TOML
file. The project has 344 tests. The output is still only JSON, readable reports are next.

**Main idea:** two different times. The window (10 minutes) decides if something is an attack.
The quiet time (60 minutes) decides when it is over. The first broken rule opens an alert, and
all later events from this source go into it (`find_attacks` in `detect.py`). With the window
alone, a break of 10 minutes between two guesses would already make a second alert.

**Security point:** the attacker can slow down before the last guess. The old code counted the
wrong passwords in the window, so after a break of 10 minutes it did not see the login. Now
every login during an attack is reported. I tried this on a real OpenSSH server with a window
of 1 minute and a break of 70 seconds: the old code missed the login, the new code gave a
critical alert. The severity also does not use the number of guesses, because the attacker
chooses that number. And the allowlist never hides in silence, the summary always counts.

**A bug found in review:** a test for strange allowlist entries found one in my first version.
`fe80::1%eth0` means "this address on this network card", but Python ignores the card when it
compares. The entry allowed more than it said. It is refused now. I also broke the code in 66
ways, and the tests missed three. All 66 are caught now.

**Can you explain it?**
1. Why does a login not keep an attack open, but a wrong password does?
2. A million guesses for unknown names are `low`, and six guesses can be `critical`. Why?
3. Why does loghunter not look for a `loghunter.toml` in the current folder by itself?

**Try it yourself:** on a public server, `low` alerts come all day. Add a setting `min_severity`
that hides them. Write the test first. How do you make sure that nothing is hidden in silence?

## 2026-12-25: 03 loghunter, find password attacks

**Built:** `loghunter detect FILE` finds three things: many wrong passwords for one account
(brute force), wrong passwords for many accounts (password spraying), and a right password
after many wrong ones. Every alert has its MITRE ATT&CK number and the lines with the evidence.
The project has 229 tests. One attack can still give several alerts.

**Main idea:** a sliding window. It holds the wrong passwords of the last 10 minutes from one
source. For every event, old failures leave the window on one side and the new one enters on
the other (`Window` in `detect.py`). Fixed blocks of 10 minutes would be simpler, but three
failures before the border and three after it would never be five.

**Security point:** the attacker knows how such tools count. If a login sets the count back to
zero, an attacker with an own account logs in after every fourth guess and is never seen. With
IPv6 they can use a new address for every guess, so `source_of` counts a whole /64 network as
one source. I tried the first trick on a real OpenSSH server on a closed test network, and
loghunter still counted all 8 wrong passwords. The IPv6 trick is only in the tests, because
the test computer has no IPv6.

**A bug found in review:** none in the code, but gaps in the tests. I broke the code in 48
ways, and the tests missed four. One was the missing `flush` again, the same as in filewatch,
because I did not copy that fix to this project. All 48 are caught now.

**Can you explain it?**
1. The log says `Failed publickey` five times and then `Accepted password`. Why is this no alert?
2. `Partial password` is not a login yet. Why is it an alert after many failures?
3. Why does `detect` sort the events by time first, and what does that cost?

**Try it yourself:** many computers can attack one account together, with two guesses each. Add
a rule that counts the sources of one account. Write the test first. Why would `root` on a
public server give this alert every day?

## 2026-12-25: 03 loghunter, read SSH logs

**Built:** `loghunter events FILE` reads the log of an SSH server and prints every login event
as JSON. It understands classic `auth.log`, syslog with ISO times, and journald JSON. The
project has 172 tests. It cannot detect an attack yet, it only prepares clean events.

**Main idea:** a classic log line has no year. The simple way is to count: when January comes
after December, add one year. But then one false line moves all lines after it. So `resolve`
in `timestamps.py` looks at every line alone, and takes the newest year that does not put the
line in the future.

**Security point:** the attacker writes a part of the log, because a user name can be
`root from 198.51.100.7 port 22 ssh2`. A parser that takes the first address blames the wrong
computer. The usual answer is to take the last address. I tested this with a real OpenSSH
server on a closed test network, and it is not enough: the name of a certificate comes after
the real address, and the attacker chooses that name too. `_refuse_two_origins` in `sshd.py`
refuses such a line, because a guess could block somebody innocent. Also, any local user can
write a false login with `logger -t sshd`. Only journald shows who really wrote it.

**A bug found in review:** one long message, made on purpose, kept the patterns busy for 2
seconds. A thousand of them would stop the tool for half an hour. This is called ReDoS
(regular expression denial of service). Now a message has a maximum length. I also broke the
code in 55 ways, and the tests missed four that matter. They are caught now.

**Can you explain it?**
1. For a wrong password, why is the last address on the line always the real one?
2. Why is a login line that does not fit the pattern an error, and not just skipped?
3. `auth.log` and journald can hold the same false line. Why can loghunter refuse only one?

**Try it yourself:** sshd logs `Connection closed by authenticating user root ... [preauth]`
when somebody leaves without a login. Add this as a new kind of event. Write the test first.

## 2026-12-25: 02 filewatch, the watch command

**Built:** `filewatch watch FILE` checks the folder again and again, and logs what is new as
JSON lines. The README has a threat model now, and `demo.sh` plays a full attack. The project
has 172 tests and is done.

**Main idea:** a check only sees the present. In the demo the attacker changes a script and
then puts it back, so a later `check` finds nothing. The watcher saw both steps. It keeps a
set of open changes, and logs only the difference from the last scan (`Watcher.scan` in
`watch.py`). Otherwise one new change would be lost between a hundred old ones.

**Security point:** "I do not see the change any more" is not the same as "it was put back".
I did this attack for real as a normal user: I changed a file, then ran `chmod 000` on its
folder. The watcher reported a problem and kept the alarm open. It also logs a line after
every scan, because silence would look the same as a watcher that somebody killed. I also
found attacks that it does not see: a change that is undone between two scans, and a parent
folder swapped for a clean copy. They are in the threat model.

**A bug found in review:** I broke the code in 27 ways, and the tests missed two. One was a
missing `flush`. Without it, the last log lines are lost when the watcher is killed. The tests
missed it because this computer sets `PYTHONUNBUFFERED`, so Python never kept lines in a
buffer. The tests now remove that variable, and all 27 are caught.

**Can you explain it?**
1. An attacker changes a file and then makes it unreadable. Why must the log not say `restored`?
2. Why does the watcher log a line when nothing changed?
3. The attacker replaces the baseline file while the watcher runs. Why does that not help them?

**Try it yourself:** add the time a scan took, in seconds, to every `scan` line. Write the test
first. Why is it useful to know this when you choose the interval?

## 2026-12-25: 02 filewatch, the check command

**Built:** `filewatch check FILE` compares a folder with its signed baseline. It shows
added, removed and modified items, and changed permissions. It has exit codes, `--json` and
`--ignore`. The project has 140 tests now. It still cannot watch a folder by itself.

**Main idea:** put both lists in a dictionary with the path as the key. A path only in the
new list was added. A path only in the old list was removed. If it is in both, compare the
facts (`compare` in `compare.py`). Content and permissions are two separate results,
because "modified" alone could hide a new setuid bit.

**Security point:** "I did not see it" is not the same as "it is gone" or "it is fine". A
file that cannot be read is reported as a problem, and the exit code is 3, not 0 or 1. An
ignore pattern is a blind spot, so patterns cover little, and the tool always counts what
they hid. `is_ignored` in `ignore.py` never lets a pattern hide the watched folder itself.
I did the attack for real as a normal user: I changed a script, made it setuid and added a
web shell. All of it was found, and a forged baseline was refused with exit code 4.

**A bug found in review:** none in the code this time, but there was a gap in the tests. I
broke the code in 17 ways, one at a time, to see if the tests notice. They missed one:
nothing tested that a file replaced by a symlink is shown as a changed kind. Now there is
a test, and all 17 are caught.

**Can you explain it?**
1. An attacker edits a file, keeps its size and sets the old date back. Why is it still found?
2. Why does exit code 3 win over exit code 1 when there are both changes and unreadable files?
3. Why does `*.log` not cover `logs/app.log`, and why is that the safer choice?

**Try it yourself:** a renamed file is shown as one removed and one added. Show it as
"renamed" when the hash is the same. What should happen if two files have the same hash?

## 2026-12-24: 02 filewatch, sign the baseline

**Built:** every baseline is now signed with HMAC-SHA256, and `filewatch verify FILE`
refuses one with a wrong signature. The project has 82 tests now. It still cannot compare
a folder with its baseline.

**Main idea:** a baseline is useless if the attacker can edit it too. They would change a
file, then write its new hash into the baseline. A plain hash of the baseline does not
help, because anyone can compute a new one. An HMAC needs a secret key (`seal` and
`unseal` in `signing.py`).

**Security point:** verify first, parse second. `load` in `baseline.py` checks the
signature on the raw bytes before the JSON parser sees them. The format name is fixed, so
a file cannot say "I use no signature". I did the attack for real: I changed a script, put
its new hash in the baseline, and `verify` refused it with exit code 4. OpenSSL also
computed the same signature as the tool.

**A bug found in review:** reading a baseline has a size limit, but writing did not. A very
large folder would have given a baseline that could never be read back. Now it is refused
when it is written, and there is a test.

**Can you explain it?**
1. Why does a SHA-256 of the baseline not protect it, when an HMAC does?
2. Why must the key be 32 random bytes, and not a password you can remember?
3. An attacker puts back last month's baseline, with its valid signature. What happens?

**Try it yourself:** add `--max-age DAYS` to `verify`, so that it refuses a baseline that is
too old. Write the test first.

## 2026-12-23: 02 filewatch, scan a folder into a baseline

**Built:** `filewatch baseline FOLDER -o FILE`, with 41 tests. It records the SHA-256,
size, mode and owner of every file. It cannot compare or sign anything yet.

**Main idea:** you cannot see that a file changed unless you know what it looked like
before. The baseline is that memory. Size and date are not enough, because both can be
faked. A SHA-256 hash changes when even one byte changes (`_read_file` in `scan.py`).

**Security point:** checking a file and then opening it are two steps. An attacker can
swap the file for a symlink between them. This is called a TOCTOU race (time of check to
time of use). The scanner opens files with `O_NOFOLLOW` and takes the size, mode and owner
from the open file. The tests do the swap on purpose. I also removed each of ten defences
one at a time, and every time the tests failed or got stuck.

**A bug found in review:** the first version compared the modification time (mtime) before
and after reading, to notice a file that changed in between. But any program can set mtime
back with `utime`. A new test showed that such a change was missed. The code now compares
ctime, which only the kernel sets.

**Can you explain it?**
1. Why does the scanner store where a symlink points, instead of hashing the file behind it?
2. What would happen with a named pipe if `O_NONBLOCK` was missing?
3. Why is it safer to write no baseline than a baseline with one file missing?

**Try it yourself:** record folders too, with their mode and owner, and add a test. Why
does a folder that everyone can write to matter?

## 2026-12-22: 01 passaudit

**Built:** the complete tool, with 51 tests.

**Main idea:** `Password1!` passes "one capital, one digit, one symbol" but is one of the
first things a cracker tries. So the tool finds patterns and counts guesses. It uses
dynamic programming to find the cheapest way to cover the password
(`_cheapest_cover` in `strength.py`).

**Security point:** `breach.py` has three results: found, not found and unknown. If the
network fails, the answer is unknown and the exit code is 3. Treating a failed check as
"safe" is a common real-world bug.

**A bug found in review:** `argparse` prints unknown arguments in its error message. A
password typed there by mistake would have been shown again in the terminal and any log. It now has a test.

**Can you explain it?**
1. Why is sending 5 characters of a SHA-1 hash safe, when sending the full hash is not?
2. Why is SHA-1 acceptable here but not for storing passwords?
3. Why does the tool refuse a password given as a command argument?

**Try it yourself:** add a pattern for dates such as `14081947`, with a test.
