#!/usr/bin/env bash
# agent-wrapper.sh — sandboxed execution harness for coding agents.
#
# What it enforces, in the order it enforces it:
#   1. Environment scrubbing  — the agent process starts from `env -i` plus an
#      explicit passlist. Ambient cloud credentials never reach the agent.
#   2. Egress control         — proxy mode (default, works anywhere): a local
#      filtering CONNECT proxy allows only the domains in the allowlist and
#      logs every attempt. Firewall mode (--firewall, root on a dedicated
#      runner): iptables OUTPUT rules for hard enforcement.
#   3. Time budget            — hard timeout; a looping agent gets killed.
#   4. Audit log              — hash-chained lines (each line carries the
#      SHA-256 of the previous line), so post-hoc edits break the chain.
#
# Usage:
#   ./agent-wrapper.sh [options] -- <agent command...>
#   ./agent-wrapper.sh --allowlist egress-allowlist.txt --timeout 1500 \
#                      --log agent-audit.log -- claude -p "fix the tests"
#
# Options:
#   --allowlist FILE   Egress allowlist (default: egress-allowlist.txt beside this script)
#   --timeout SECONDS  Kill the agent after this budget (default: 1800)
#   --log FILE         Audit log path (default: ./agent-audit.log)
#   --pass VAR         Additional env var to pass through (repeatable)
#   --firewall         Use iptables instead of the proxy (requires root)
#   -h, --help         This text
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ALLOWLIST="${SCRIPT_DIR}/egress-allowlist.txt"
TIMEOUT=1800
LOG_FILE="./agent-audit.log"
FIREWALL_MODE=0
PROXY_PORT=18080
PROXY_PID=""
declare -a PASS_VARS=(PATH HOME LANG TERM ANTHROPIC_API_KEY AGENT_TASK)
declare -a AGENT_CMD=()

usage() { sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --allowlist) ALLOWLIST="$2"; shift 2 ;;
        --timeout)   TIMEOUT="$2"; shift 2 ;;
        --log)       LOG_FILE="$2"; shift 2 ;;
        --pass)      PASS_VARS+=("$2"); shift 2 ;;
        --firewall)  FIREWALL_MODE=1; shift ;;
        -h|--help)   usage; exit 0 ;;
        --)          shift; AGENT_CMD=("$@"); break ;;
        *)           echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
done

[[ ${#AGENT_CMD[@]} -gt 0 ]] || { echo "ERROR: no agent command given (use -- <cmd>)" >&2; exit 2; }
[[ -r "$ALLOWLIST" ]] || { echo "ERROR: allowlist not readable: $ALLOWLIST" >&2; exit 2; }

# --- portability shims (Linux + macOS/BSD) ------------------------------------
# sha256: GNU coreutils ships sha256sum; macOS ships shasum. Refuse to run
# without either — silent empty hashes would corrupt the audit chain.
if command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 | cut -d' ' -f1; }
else
    echo "ERROR: neither sha256sum nor shasum found — cannot write the audit log" >&2
    exit 3
fi

# timeout: GNU timeout, or gtimeout (brew coreutils), or a bash watchdog.
TIMEOUT_BIN="$(command -v timeout || command -v gtimeout || true)"
run_with_budget() { # budget_seconds cmd...
    local budget="$1"; shift
    if [[ -n "$TIMEOUT_BIN" ]]; then
        "$TIMEOUT_BIN" --kill-after=30 "$budget" "$@"
        return $?
    fi
    # Fallback watchdog: TERM at budget, KILL 30s later; report GNU's 124.
    local flag rc=0 cmd_pid wd_pid
    flag="$(mktemp)"
    "$@" &
    cmd_pid=$!
    (
        sleep "$budget"
        if kill -TERM "$cmd_pid" 2>/dev/null; then
            echo fired > "$flag"
            sleep 30
            kill -KILL "$cmd_pid" 2>/dev/null || true
        fi
    ) &
    wd_pid=$!
    wait "$cmd_pid" || rc=$?
    kill "$wd_pid" 2>/dev/null || true
    wait "$wd_pid" 2>/dev/null || true
    [[ -s "$flag" ]] && rc=124
    rm -f "$flag"
    return "$rc"
}

# --- hash-chained audit log --------------------------------------------------
PREV_HASH="genesis"
audit() {
    local line ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    line="${ts}|$1|$2|prev=${PREV_HASH}"
    PREV_HASH="$(printf '%s' "$line" | sha256)"
    printf '%s|this=%s\n' "$line" "$PREV_HASH" >> "$LOG_FILE"
}

# --- egress control ----------------------------------------------------------
start_proxy() {
    command -v python3 >/dev/null || { echo "ERROR: python3 required for proxy mode" >&2; exit 3; }
    python3 "${SCRIPT_DIR}/filter-proxy.py" \
        --port "$PROXY_PORT" --allowlist "$ALLOWLIST" --log "$LOG_FILE.egress" &
    PROXY_PID=$!
    sleep 1
    kill -0 "$PROXY_PID" 2>/dev/null || { echo "ERROR: filter proxy failed to start" >&2; exit 3; }
    audit "egress" "proxy mode on 127.0.0.1:${PROXY_PORT}, allowlist=${ALLOWLIST}"
}

setup_firewall() {
    # Firewall mode is Linux-only by design (iptables + getent). On macOS/BSD
    # use proxy mode. Note: domains are resolved ONCE at startup — for
    # CDN-backed endpoints with short DNS TTLs the IPs can rotate mid-run and
    # legitimate requests get blocked. Prefer proxy mode for CDN-heavy
    # allowlists; firewall mode fits stable/static endpoints on dedicated
    # runners.
    [[ $EUID -eq 0 ]] || { echo "ERROR: --firewall requires root" >&2; exit 3; }
    command -v iptables >/dev/null || { echo "ERROR: --firewall requires iptables (Linux)" >&2; exit 3; }
    command -v getent >/dev/null || { echo "ERROR: --firewall requires getent (Linux)" >&2; exit 3; }
    iptables -N AGENT_EGRESS 2>/dev/null || iptables -F AGENT_EGRESS
    iptables -A AGENT_EGRESS -o lo -j ACCEPT
    iptables -A AGENT_EGRESS -p udp --dport 53 -j ACCEPT
    iptables -A AGENT_EGRESS -m state --state ESTABLISHED,RELATED -j ACCEPT
    local domain ip
    while read -r domain; do
        [[ -z "$domain" || "$domain" == \#* ]] && continue
        while read -r ip; do
            [[ -n "$ip" ]] && iptables -A AGENT_EGRESS -d "$ip" -j ACCEPT
        done < <(getent ahostsv4 "$domain" 2>/dev/null | awk '{print $1}' | sort -u)
    done < "$ALLOWLIST"
    iptables -A AGENT_EGRESS -j REJECT
    iptables -I OUTPUT 1 -j AGENT_EGRESS
    audit "egress" "firewall mode, allowlist=${ALLOWLIST}"
}

cleanup() {
    local rc=$?
    [[ -n "$PROXY_PID" ]] && kill "$PROXY_PID" 2>/dev/null || true
    if [[ $FIREWALL_MODE -eq 1 && $EUID -eq 0 ]]; then
        iptables -D OUTPUT -j AGENT_EGRESS 2>/dev/null || true
        iptables -F AGENT_EGRESS 2>/dev/null || true
        iptables -X AGENT_EGRESS 2>/dev/null || true
    fi
    audit "end" "exit=${rc}"
    exit "$rc"
}
trap cleanup EXIT INT TERM

# --- run ----------------------------------------------------------------------
audit "start" "cmd=${AGENT_CMD[*]} timeout=${TIMEOUT}s"

declare -a ENV_ARGS=()
for var in "${PASS_VARS[@]}"; do
    [[ -n "${!var:-}" ]] && ENV_ARGS+=("${var}=${!var}")
done
if [[ $FIREWALL_MODE -eq 1 ]]; then
    setup_firewall
else
    start_proxy
    ENV_ARGS+=("HTTP_PROXY=http://127.0.0.1:${PROXY_PORT}"
               "HTTPS_PROXY=http://127.0.0.1:${PROXY_PORT}"
               "http_proxy=http://127.0.0.1:${PROXY_PORT}"
               "https_proxy=http://127.0.0.1:${PROXY_PORT}"
               "NO_PROXY=127.0.0.1,localhost")
fi
audit "env" "passlist=${PASS_VARS[*]}"

set +e
run_with_budget "$TIMEOUT" env -i "${ENV_ARGS[@]}" "${AGENT_CMD[@]}"
RC=$?
set -e

if [[ $RC -eq 124 ]]; then
    audit "timeout" "agent exceeded ${TIMEOUT}s budget and was killed"
    echo "WRAPPER: agent killed after ${TIMEOUT}s" >&2
fi
exit "$RC"
