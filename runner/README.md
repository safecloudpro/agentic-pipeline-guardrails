![SafeCloud.PRO](../docs/assets/wm-white.png)

# Runner — sandboxed agent execution

## `agent-wrapper.sh`

Execution harness. Four enforcement points:

1. **Environment scrubbing** — the agent starts from `env -i` plus an explicit
   passlist (`--pass VAR` to extend). AWS keys, deploy tokens, and whatever
   else your shell is carrying never reach the agent process.
2. **Egress control** — two modes:
   - **Proxy mode** (default, works on any runner): starts
     `filter-proxy.py` on localhost, points `HTTP(S)_PROXY` at it. Only
     domains in `egress-allowlist.txt` connect; every attempt (allowed or
     denied) is logged to `<log>.egress`.
   - **Firewall mode** (`--firewall`, root, dedicated runner): resolves the
     allowlist and programs `iptables` OUTPUT rules, cleaned up on exit.
3. **Time budget** — `timeout --kill-after`; a looping agent dies at the
   budget, exit 124, logged.
4. **Hash-chained audit log** — every line carries the SHA-256 of the previous
   line. Editing line N breaks verification of N+1 onward:

```
2026-07-07T14:02:11Z|start|cmd=claude -p fix tests timeout=1500s|prev=genesis|this=9f2c…
2026-07-07T14:02:12Z|egress|proxy mode on 127.0.0.1:18080…|prev=9f2c…|this=41ab…
```

## Threat honesty

Proxy mode is enforced by environment variables. Well-behaved tools respect
them; a hostile payload with root does not. The escalation ladder is:

| Level | Mechanism | Stops |
|---|---|---|
| 1 | Proxy mode | Accidents, casual exfiltration, honest tools |
| 2 | Firewall mode on a dedicated runner | Any process without root |
| 3 | Network-restricted container/VM per run | Root inside the sandbox |

Pick the level that matches what the agent can touch. Level 1 is dramatically
better than nothing and deploys in one line; don't let level 3 be the enemy
of level 1.

## Portability & mode caveats

- **macOS/BSD:** the wrapper auto-detects `sha256sum`/`shasum` and
  `timeout`/`gtimeout` (falling back to a bash watchdog that still reports
  exit 124 on budget kills). Proxy mode works everywhere Python 3 does.
- **Firewall mode is Linux-only** (iptables + getent) and resolves the
  allowlist **once at startup** — CDN-backed endpoints with short DNS TTLs
  can rotate IPs mid-run and get blocked despite being allowlisted. Use
  firewall mode for stable/static endpoints on dedicated runners; prefer
  proxy mode for CDN-heavy allowlists (it matches by hostname, so TTL churn
  doesn't affect it).
