![SafeCloud.PRO](../docs/assets/wm-white.png)

# Scripts — day-2 operations

Both scripts are read-only against the GitHub API (need `gh` authenticated +
`jq`), emit text or JSON, and exit non-zero on findings — drop them into a
scheduled workflow or your compliance cron.

## `verify-guardrails.sh`

Posture audit: are the guardrails actually installed, or just documented?
Eight checks (G01–G08): branch protection, the policy gate as a required
check, `enforce_admins`, code-owner reviews + stale dismissal, force-push/
deletion blocks, CODEOWNERS coverage of the control surfaces, read-only
default workflow token, and SHA-pinned actions.

```bash
./verify-guardrails.sh -R owner/repo            # human-readable
./verify-guardrails.sh -R owner/repo -o json    # evidence pipeline
```

## `audit-agent-activity.sh`

Activity + anomaly report over a lookback window: agent PR volume and merge
rate, most-touched files, PRs touching sensitive paths, and anomalies —
agent PRs from non-`agent/*` branches, and merged PRs with no passing
`policy-verdict` check (the gate was bypassed or wasn't required).

```bash
./audit-agent-activity.sh -R owner/repo -a 'my-bot[bot]' -d 30
```

The point of sourcing everything from the API: an agent that went wrong (or
was steered wrong) can edit its own logs and commit messages; it cannot edit
GitHub's record of what merged with which checks.
