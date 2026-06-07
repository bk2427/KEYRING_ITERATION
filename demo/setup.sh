#!/usr/bin/env bash
# One-command setup: prepare a clean demo board and start the proxy + dashboard.
# No secrets required — Valiron trust ratings are public reads. Slack is optional.
set -u
cd "$(dirname "$0")/.."
export KEYRING_STATE="${KEYRING_STATE:-/tmp/keyring-demo.json}"
KR="node bin/keyring"

# stop anything already running
pkill -f "bin/keyring serve" 2>/dev/null; pkill -f "keyring proxy" 2>/dev/null; sleep 1

# fresh board: a task, one guarded CLI, two demo agents (Valiron sample agents on ethereum)
rm -f "$KEYRING_STATE"
$KR task create --id demo >/dev/null
$KR guard add gh >/dev/null
$KR agent add 25459 --name "deploy-bot (trusted)" >/dev/null
$KR agent add 25464 --name "scraper (risky)" >/dev/null

# start dashboard + proxy in the background (5-min approval window)
KEYRING_STATE="$KEYRING_STATE" KEYRING_TASK=demo node bin/keyring serve > /tmp/keyring-serve.log 2>&1 &
echo $! > /tmp/keyring-serve.pid
KEYRING_STATE="$KEYRING_STATE" VALIRON_CHAIN=ethereum KEYRING_APPROVAL_TIMEOUT=300000 node bin/keyring proxy --task demo > /tmp/keyring-proxy.log 2>&1 &
echo $! > /tmp/keyring-proxy.pid
sleep 3

up=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/ 2>/dev/null)
echo
echo "  ✅ KEYRING is ready."
echo "  • Dashboard:  http://localhost:3000   (HTTP ${up:-down})"
echo "  • Proxy:      http://127.0.0.1:8080"
echo "  • Guarded:    gh (Ask Valiron)    Agents: 25459 (trusted), 25464 (risky)"
echo
echo "  Next →  npm run demo:tests      (the narrated demo)"
echo "  Stop →  npm run stop"
