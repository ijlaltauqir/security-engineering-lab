# security-engineering-lab

[![ci](https://github.com/ijlaltauqir/security-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ijlaltauqir/security-engineering-lab/actions/workflows/ci.yml)

Ten finished security tools, built from easy to advanced, and an eleventh is in progress. All of them are
defensive, tested, and small enough to read in one sitting.

| # | Project | What it does | Level | Status |
|---|---|---|---|---|
| 01 | [passaudit](projects/01-passaudit) | Audits password strength and checks breaches privately | Easy | Done |
| 02 | [filewatch](projects/02-filewatch) | Detects changed files with a signed baseline | Easy | Done |
| 03 | [loghunter](projects/03-loghunter) | Finds brute-force attacks in SSH logs, mapped to MITRE ATT&CK | Easy | Done |
| 04 | [secretsniff](projects/04-secretsniff) | Finds leaked secrets in Git history and stops them before a commit | Medium | Done |
| 05 | [vaultlite](projects/05-vaultlite) | Encrypted password vault with Argon2id and AES-GCM. Finds weak and repeated passwords | Medium | Done |
| 06 | [netsentry](projects/06-netsentry) | Detects scans, ARP spoofing, DNS tunnels, beacons and cleartext passwords in packet captures | Medium | Done |
| 07 | [honeytrap](projects/07-honeytrap) | SSH and HTTP honeypot in a closed container, with an attack dashboard | Hard | Done |
| 08 | [peek](projects/08-peek) | Static malware triage: finds disguised files, packed programs and hidden addresses, searches with YARA rules, says what a Windows or Linux program can do, and explains a risk score, without running the file | Hard | Done |
| 09 | [minisiem](projects/09-minisiem) | Small SIEM: collects logs, finds attacks with Sigma rules that are tested like code, makes one alert of 200 attempts, and has a dashboard with login and roles. loghunter, netsentry and honeytrap feed it, and a demo starts all of it with one command | Hard | Done |
| 10 | [zerogate](projects/10-zerogate) | Zero-trust reverse proxy in Go, without any package of others. Checks who somebody is (signed tokens, OpenID Connect with PKCE, mTLS) and what he may do (rules with a test command), has limits for each user and a circuit breaker, and an audit log in which every later change is visible. With fuzz tests, a container without a shell, an SBOM and a threat model | Advanced | Done |
| 11 | [rolecall](projects/11-rolecall) | Reads the saved permissions of an AWS account and will say who can do what, and who can make himself an admin. Never contacts AWS. Today it reads the whole account, refuses a file in which something is missing, and finds all statements that are about one request | Advanced | In progress |

- [ROADMAP.md](ROADMAP.md) splits each project into small tasks.
- [JOURNAL.md](JOURNAL.md) explains what each task added and the idea behind it.

## Run the checks

```bash
./scripts/check.sh                # every project
./scripts/check.sh 01-passaudit   # one project
```

This runs the linter (including security rules) and the tests. Project 10 needs Go 1.27, all others need Python 3.11. CI runs the same script. A second
workflow scans every commit of this repository with [secretsniff](projects/04-secretsniff).

## Use

These tools are for learning and for systems you own or have permission to test.

Code here is written with Claude as a coding partner. Those commits carry a
`Co-Authored-By` line.

[MIT License](LICENSE)
