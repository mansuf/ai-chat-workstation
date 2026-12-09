#!/usr/bin/env bash
# Manual foreground launcher for the PC Agent on Linux/macOS.
#
# This script only runs the agent in the current terminal. It installs nothing and
# registers nothing: closing the terminal or pressing Ctrl+C stops the agent.
#
# Standalone (no monorepo): build the self-contained artifact on a dev machine with
#   bun run --cwd pc-agent build:standalone
# then copy pc-agent/ to the target PC and run scripts/start-agent.sh there. The launcher
# uses dist/pc-agent.js whenever the monorepo is absent (see pc-agent/.env.example).
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
agent_root=$(dirname -- "$script_dir")

if ! command -v bun >/dev/null 2>&1; then
  echo "Bun is not installed or not on PATH. Install Bun (https://bun.sh) and run this script again." >&2
  exit 1
fi

# Read .env first: a machine that is already configured must not be prompted again (AUD-H07),
# and a value already exported in the shell wins over the file.
if [[ -f "$agent_root/.env" ]]; then
  while IFS='=' read -r key value || [[ -n "$key" ]]; do
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    value=${value%$'\r'}
    if [[ "$value" == \"*\" && ${#value} -ge 2 ]]; then
      value=${value#\"}
      value=${value%\"}
    elif [[ "$value" == \'*\' && ${#value} -ge 2 ]]; then
      value=${value#\'}
      value=${value%\'}
    fi
    if [[ -n "$value" ]] && ! printenv "$key" >/dev/null 2>&1; then export "$key=$value"; fi
  done < "$agent_root/.env"
fi

if [[ -z "${RELAY_URL:-}" ]]; then
  read -r -p "RELAY_URL (wss://...): " answer || true
  if [[ -n "$answer" ]]; then RELAY_URL=$answer; fi
fi
if [[ -z "${WORKSTATION_ID:-}" ]]; then
  read -r -p "WORKSTATION_ID: " answer || true
  if [[ -n "$answer" ]]; then WORKSTATION_ID=$answer; fi
fi
if [[ -z "${AGENT_TOKEN:-}" ]]; then
  read -r -s -p "AGENT_TOKEN: " answer || true
  echo
  if [[ -n "$answer" ]]; then AGENT_TOKEN=$answer; fi
fi

# Export only what is set: an empty export would shadow the .env value and defeat the file.
if [[ -n "${RELAY_URL:-}" ]]; then export RELAY_URL; fi
if [[ -n "${WORKSTATION_ID:-}" ]]; then export WORKSTATION_ID; fi
if [[ -n "${AGENT_TOKEN:-}" ]]; then export AGENT_TOKEN; fi

echo
echo "Starting the PC Agent in this terminal. Press Ctrl+C or close it to stop."
echo "Nothing is installed as a background service or auto-start entry."
echo

# pc-agent/tsconfig.json extends ../tsconfig.base.json, so that file marks the monorepo. Without
# it we are a copy on a user PC and the only runnable thing is the bundled artifact.
if [[ -f "$agent_root/dist/pc-agent.js" && ! -f "$agent_root/../tsconfig.base.json" ]]; then
  exec bun "$agent_root/dist/pc-agent.js"
fi

cd -- "$agent_root"
exec bun run start
