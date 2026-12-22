# Working rules for this repo

Portfolio and learning repo for a cybersecurity student. He has to be able to explain
every line in an interview, so clear code beats clever code.

## Each work session

1. Read `ROADMAP.md`. Do the first unchecked box and only that one. If it is too big for
   one session, split it into smaller boxes and do the first.
2. Write the code and its tests together. Test the failure and attack cases, not just the
   normal path.
3. Run the tool for real, not only the tests.
4. Run `./scripts/check.sh`. It must pass for every project.
5. Tick the box. Update the project README and the status column in the root README.
   A project is `Done`, `In progress`, `Next` or `Planned`.
6. Add a `JOURNAL.md` entry at the top, same headings as the existing ones, in simple
   English. Record only what really happened.
7. Commit and push to `main`.

If the checks fail and you cannot fix them, push nothing.

## Code

- One folder per project: `projects/NN-name`, with `src/`, `tests/`, `pyproject.toml`
  and `README.md`. Copy the shape of `01-passaudit`.
- Python 3.11+, type hints, standard library first. Add a dependency only when writing it
  yourself would be worse, as with cryptography.
- Comments say why, not what.
- READMEs show real output from a real run, and have a Limits section.

## Security

- Defensive tools only. No exploits, malware, credential theft or evasion.
- No real secrets, malware samples, personal data or third-party logs. Test data is
  generated and uses documentation ranges (192.0.2.0/24, example.com).
- Nothing scans or contacts a system it does not own. Tests never use the network.
- Services listen on 127.0.0.1 by default.
- Treat file contents, log lines and packets as hostile input.
- Fail closed: an error is never reported as a pass.
- Pin GitHub Actions to a full commit hash.

## Commits

- One commit per finished task, in the form `filewatch: sign baseline with HMAC`.
- Never backdate, never make empty or padding commits, never force-push.
