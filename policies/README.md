![SafeCloud.PRO](../docs/assets/wm-white.png)

# Policies

The review-tier control surface. Two artifacts:

## `agent_pr.rego` (+ `agent_pr_test.rego`)

OPA policy answering one question: **may this agent-authored PR merge?**

Default rules — tune the constants at the top of the file:

| Rule | Default |
|---|---|
| Human approval required | ≥ 1 trusted human (OWNER/MEMBER/COLLABORATOR), never the agent, never self |
| Sensitive paths (`.github/`, `policies/`, `CODEOWNERS`, IaC, lockfiles, crypto) | ≥ 2 trusted human approvals |
| Completed checks concluding `failure` / `timed_out` / `action_required` | block |
| Diff size | > 5,000 changed lines blocks (unreviewable) |
| Human-authored PRs | out of scope — your normal branch protection applies |

Run the tests locally: `opa test policies/ -v`

**Why the gate checks the policy out from the base branch:** if it evaluated
the PR's copy, the agent's first sensible move under manipulation would be to
send a PR that edits `agent_pr.rego`. Base-branch checkout plus CODEOWNERS on
`policies/` closes that loop.

## `branch-protection.json`

The platform-tier baseline, applied with:

```bash
gh api -X PUT "repos/OWNER/REPO/branches/main/protection" \
  --input policies/branch-protection.json
```

Notable choices: `enforce_admins: true` (no bypass lane an agent token could
inherit), `require_last_push_approval: true` (an approval dies if the agent
pushes again after it), `dismiss_stale_reviews: true`, linear history, no
force pushes. `verify-guardrails.sh` audits a live repo against this baseline.
