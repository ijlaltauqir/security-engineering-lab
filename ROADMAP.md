# Roadmap

One checkbox is one work session. Take the first unchecked box, top to bottom.
A box is ticked only when the code, tests and docs for it are pushed and
`./scripts/check.sh` passes.

## 01 passaudit (Easy)

Teaches: input handling for secrets, k-anonymity, failing closed.

- [x] Strength estimator, breach check, CLI, tests, README

## 02 filewatch (Easy)

File integrity monitor, like a small Tripwire. Python, standard library only.
Teaches: hashing, HMAC, why a baseline must be tamper-evident.

- [x] Scan a folder into a baseline: SHA-256, size, mode and owner per file. Do not follow symlinks. Read in chunks.
- [x] Sign the baseline with HMAC-SHA256, key from an environment variable or a 0600 file. Refuse a baseline whose signature is wrong.
- [x] `check` command: added, removed, modified and permission-changed files, exit codes, JSON output, ignore patterns.
- [x] `watch` command that rescans at an interval and logs JSON lines. Finish README with a threat model and a demo.

## 03 loghunter (Easy)

SSH log detection. Python, standard library only.
Teaches: log parsing, detection logic, false positives, MITRE ATT&CK.

- [x] Parser for OpenSSH `auth.log` and journald lines into typed events. Handle bad lines and year rollover. Synthetic fixtures using documentation IP ranges only.
- [x] Detections with sliding windows: brute force (T1110.001), password spraying (T1110.003), and a success after many failures.
- [x] Allowlist, tunable thresholds in TOML, severity, and grouped alerts so one attack gives one alert.
- [x] Reports as text, JSON and self-contained HTML. Escape every log value, since usernames are attacker-controlled. Finish README.

## 04 secretsniff (Medium)

Secret scanner for Git repositories. Python.
Teaches: DevSecOps, entropy, precision against recall.

- [x] Rule engine: rules in TOML with regex, keyword prefilter and entropy threshold. Start with 10 common secret types. Build fake test secrets at run time so that none are committed.
- [x] Scan working tree with binary, size and ignore handling. Findings always redact the secret.
- [x] Scan full Git history, reporting the commit that introduced each secret, once per secret.
- [x] Baseline file, inline allow comment, SARIF output, exit codes.
- [x] Pre-commit hook, a workflow that scans this repo, precision and recall measured on a labelled sample. Finish README.

## 05 vaultlite (Medium)

Encrypted password vault for the terminal. Python with `cryptography` and `argon2-cffi`.
Teaches: key derivation, authenticated encryption, nonce handling. Never invent a cipher.

- [x] File format and crypto core: Argon2id key, AES-256-GCM, header as associated data, versioned parameters. Tests for tampering, wrong password and nonce reuse.
- [x] Vault operations: create, add, get, list, delete. Atomic writes, 0600 permissions, file lock.
- [x] CLI with hidden prompts and a password generator using `secrets`.
- [x] Change master password, upgrade KDF parameters, encrypted backup and restore.
- [x] Reuse passaudit to flag weak entries. Threat model in the README that says what it does not protect against.

## 06 netsentry (Medium)

Offline intrusion detection for packet captures. Python, standard library only. `dpkt` was the
plan, but it hides damaged packets. The project README has the details.
Teaches: TCP/IP in practice, protocol abuse, detection tuning.

- [x] Read pcap and pcapng into flow records. Generate test captures in code. Survive malformed packets.
- [x] Detect SYN, FIN, NULL and Xmas scans, both vertical and horizontal.
- [x] Detect ARP spoofing and rogue gateway changes.
- [x] Detect DNS tunnelling from label length, entropy and query volume per domain.
- [x] Detect beaconing from regular connection timing, and cleartext credentials (redacted) in HTTP and FTP.
- [x] Alerts as JSON and HTML with a timeline, measured false-positive rate on benign synthetic traffic, README.

## 07 honeytrap (Hard)

Low-interaction honeypot. Python asyncio, Docker.
Teaches: attacker behaviour, isolation, treating all input as hostile. Listens on localhost unless told otherwise.

- [x] Async server core with connection limits, timeouts, size caps and JSON-lines event log.
- [x] HTTP trap: fake login and common probe paths. Never executes or reflects input.
- [x] SSH trap with `asyncssh`: records credentials and commands and gives canned replies. No real shell exists.
- [x] Store events in SQLite and group them into sessions with tags for common tools.
- [x] Read-only dashboard with escaping and a strict Content-Security-Policy.
- [x] Hardened container: non-root, read-only filesystem, no capabilities, no outbound network. Deployment and legal notes in README.

## 08 peek (Hard)

Static malware triage. Python with `pefile` and `yara-x`. Never runs a sample. `pyelftools` and `yara-python`
were also the plan. But the first one believes lists that Linux ignores, and the second one is old and written
in C. The project README has the details.
Teaches: executable formats, packing, indicators. Tests use harmless generated files only, never real malware.

- [x] File identification, hashes, size limits and entropy for any file.
- [x] PE analysis: headers, sections, imports, compile time, imphash, overlay, signature present or not.
- [x] ELF analysis: segments, symbols, linked libraries, and hardening flags (PIE, NX, RELRO, canary).
- [x] ASCII and UTF-16 strings with extraction and defanging of URLs, IPs, paths and registry keys.
- [x] YARA rules and capability hints from imports, mapped to ATT&CK, each with its evidence.
- [x] Explainable risk score, JSON and HTML reports, parsing in a resource-limited subprocess, README.

## 09 minisiem (Hard)

Small SIEM. Python, FastAPI, SQLite.
Teaches: detection engineering, normalisation, correlation, API security.

- [x] Event schema (a subset of Elastic Common Schema), SQLite storage with full-text search, retention.
- [x] Collectors for syslog, JSON lines and files, with back-pressure and per-source health.
- [x] Ingest API with hashed API keys, rate limits, size limits and strict validation.
- [x] Sigma rule loader and matcher for a documented subset. Unsupported rules give an error, never a silent skip.
- [x] Rules as code: every rule has a matching and a non-matching test event, enforced by CI.
- [x] Correlation over time windows, alert deduplication, alert states.
- [x] Dashboard with login (Argon2id), CSRF protection, roles and audit log.
- [x] Feed it from loghunter, netsentry and honeytrap, with a docker-compose demo and README.

## 10 zerogate (Advanced)

Identity-aware reverse proxy. Go. The first task also adds a pinned `actions/setup-go` to CI.
Teaches: zero trust, token validation, policy engines, secure Go.

- [x] Reverse proxy core with strict timeouts, header limits, hop-by-hop handling and removal of spoofed identity headers.
- [x] JWT validation against JWKS: algorithm allowlist, issuer, audience, expiry, key rotation. Tests for `alg: none` and key confusion.
- [x] OIDC login with PKCE, state and nonce, and encrypted session cookies. Tested against a local fake provider.
- [x] Policy engine: default deny, rules on user, group, path, method, time and network. A `test-policy` command.
- [x] mTLS to upstreams and optional client certificates, with certificate reload.
- [x] Per-identity rate limiting and a circuit breaker.
- [x] Tamper-evident audit log (hash chain) with a verify command, plus metrics.
- [x] Fuzz tests, `govulncheck`, SBOM, distroless container, STRIDE threat model, README.

## 11 rolecall (Advanced)

Who can do what in an AWS account, and who can make himself an admin? Python, standard library only.
It reads files that the owner of the account has saved, mostly the output of
`aws iam get-account-authorization-details`. It never contacts AWS and never asks for a key.
Teaches: cloud identity, how permissions are decided, least privilege, attack paths as a graph.

- [x] Read the saved account into typed users, groups, roles and policies. An export that is cut off, a policy that is named but missing, an unknown element and a doubled JSON key are errors. Test accounts are made in code, with account numbers from documentation such as `123456789012`.
- [x] Match actions, resources and principals: `*` and `?` in a time that a hostile pattern cannot blow up, `NotAction`, `NotResource`, `NotPrincipal` and policy variables.
- [ ] `can` command: may this user do this to that? Default deny, an explicit deny wins, groups count, and a permissions boundary is a limit. Each answer names the statement that decided it.
- [ ] Conditions for a documented subset of operators, and optional files with organization policies (SCPs) and resource policies, also between two accounts. If a value is not known, the answer is "it depends on ..." and never a guess.
- [ ] Findings with evidence and a fix: admin through wildcards, `Allow` with `NotAction`, roles that everybody can take, other accounts without `sts:ExternalId`, GitHub Actions trust that is not limited to one repository. Old keys and missing MFA from the credential report.
- [ ] Graph of who can become whom, through roles and through rights such as `iam:PassRole`. Show the shortest path to admin, why each step works, and which statement closes the most paths. It explains, and prints no commands for an attack.
- [ ] Least privilege: compare the permissions with CloudTrail logs made in code, and suggest a smaller policy. Prove with `can` that it still allows everything that was used, and nothing that the old one refused.
- [ ] `diff` of two exports: which access is new? Exit codes for CI, JSON and HTML reports that escape every name, hits and false alarms measured on labelled accounts, threat model, README.

## After the last project

When every box is ticked, add a new project here first: number, name, level, what it
teaches, and 4 to 8 one-day tasks. It must not overlap an existing project, and it
must be defensive. Add its row to the README table, then start on it the next day.
