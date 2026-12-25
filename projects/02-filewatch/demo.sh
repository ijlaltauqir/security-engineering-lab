#!/usr/bin/env bash
# Plays an attack on a temporary folder and shows what filewatch logs.
# Install filewatch first. Nothing outside the temporary folder is touched.
set -euo pipefail

work="$(mktemp -d)"
watcher=""
cleanup() {
  if [[ -n "$watcher" ]]; then kill "$watcher" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

echo "== 1. A small site, a key and a signed baseline"
mkdir -p site/logs
echo 'debug = false' > site/app.conf
printf '#!/bin/sh\necho deploying\n' > site/deploy.sh
chmod 755 site/deploy.sh
echo 'started' > site/logs/app.log
(umask 077; openssl rand -hex 32 > filewatch.key)
filewatch baseline site -o site.baseline --key-file filewatch.key

echo "== 2. Watch it every second"
filewatch watch site.baseline --key-file filewatch.key --interval 1 --ignore 'logs/*.log' \
  > watch.log &
watcher=$!
sleep 1.5

echo "== 3. The attack: edit a script, make it setuid, add a file. A normal log line too"
cp -p site/deploy.sh saved-by-attacker
echo 'echo pretend this is evil' >> site/deploy.sh
chmod 4755 site/deploy.sh
echo 'pretend this is a web shell' > site/logs/shell.php
echo 'one more request' >> site/logs/app.log
sleep 2

echo "== 4. The attacker puts everything back"
cp -p saved-by-attacker site/deploy.sh
rm site/logs/shell.php
sleep 2
kill "$watcher"
wait "$watcher" || echo "watch ended with exit code $?"
watcher=""

echo "== 5. A check now is too late, it finds nothing"
filewatch check site.baseline --key-file filewatch.key --ignore 'logs/*.log'

echo "== 6. But the log of the watcher has everything (file details cut to ...)"
sed 's/, "before": .*/, .../' watch.log
