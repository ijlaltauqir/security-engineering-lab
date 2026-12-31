# security-engineering-lab

[![ci](https://github.com/ijlaltauqir/security-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ijlaltauqir/security-engineering-lab/actions/workflows/ci.yml)

Ten security tools, built from easy to advanced. All of them are defensive, tested,
and small enough to read in one sitting.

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
| 09 | [minisiem](projects/09-minisiem) | Collects logs, runs Sigma rules and correlates alerts. So far: collectors for log files, syslog and JSON, an HTTP API with a key for each program, health of every source, one form for all events, search and retention, Sigma rules that find attacks in the stored events, each one with its own test events, correlations that make one alert of 200 attempts, and a dashboard with login, roles and an audit log | Hard | In progress |
| 10 | zerogate | Zero-trust reverse proxy in Go | Advanced | Planned |

- [ROADMAP.md](ROADMAP.md) splits each project into small tasks.
- [JOURNAL.md](JOURNAL.md) explains what each task added and the idea behind it.

## Run the checks

```bash
./scripts/check.sh                # every project
./scripts/check.sh 01-passaudit   # one project
```

This runs the linter (including security rules) and the tests. CI runs the same script. A second
workflow scans every commit of this repository with [secretsniff](projects/04-secretsniff).

## Use

These tools are for learning and for systems you own or have permission to test.

Code here is written with Claude as a coding partner. Those commits carry a
`Co-Authored-By` line.

[MIT License](LICENSE)
