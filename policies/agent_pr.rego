# Agent PR merge policy — evaluated by .github/workflows/agent-pr-gates.yml
#
# Input document (built by the workflow from GitHub API facts):
# {
#   "author":       "safecloud-agent[bot]",
#   "agent_logins": ["safecloud-agent[bot]"],
#   "files":        ["src/app.py", ".github/workflows/deploy.yml"],
#   "approvals":    [{"login": "alice", "association": "MEMBER"}],
#   "checks":       [{"name": "Semgrep", "status": "completed", "conclusion": "success"}],
#   "additions":    120,
#   "deletions":    40
# }
#
# Humans own this file via CODEOWNERS. The agent is judged by rules it
# cannot edit — the gate workflow checks the policy out from the BASE branch.

package safecloud.agent_pr

import rego.v1

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------

# Paths where an agent-authored change escalates review requirements.
# Workflow files, policy files, ownership, dependency manifests, IaC, crypto.
sensitive_patterns := [
	".github/",
	"policies/",
	"CODEOWNERS",
	"Dockerfile",
	"terraform/",
	"iam/",
	"package-lock.json",
	"requirements.txt",
	"go.sum",
	"crypto/",
]

# Trusted reviewer associations (GitHub author_association values).
trusted_associations := {"OWNER", "MEMBER", "COLLABORATOR"}

# A completed check with one of these conclusions blocks the merge.
blocking_conclusions := {"failure", "timed_out", "action_required"}

# Diffs beyond this size are declared unreviewable for a single sitting.
max_diff_lines := 5000

# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------

default allow := false

# PRs by humans are outside this policy's jurisdiction: allow (your normal
# branch protection still applies).
allow if not is_agent_pr

# Agent PRs merge only with zero deny reasons.
allow if {
	is_agent_pr
	count(deny_reasons) == 0
}

is_agent_pr if input.author in input.agent_logins

# ---------------------------------------------------------------------------
# Deny reasons (agent PRs only)
# ---------------------------------------------------------------------------

deny_reasons contains msg if {
	is_agent_pr
	count(human_approvals) < 1
	msg := "no human approval: at least one trusted human reviewer must approve an agent-authored PR"
}

deny_reasons contains msg if {
	is_agent_pr
	count(sensitive_files) > 0
	count(human_approvals) < 2
	msg := sprintf(
		"sensitive paths touched (%v): two trusted human approvals required, found %d",
		[sensitive_files, count(human_approvals)],
	)
}

deny_reasons contains msg if {
	is_agent_pr
	some check in input.checks
	check.status == "completed"
	check.conclusion in blocking_conclusions
	msg := sprintf("blocking check: %q concluded %q", [check.name, check.conclusion])
}

deny_reasons contains msg if {
	is_agent_pr
	(input.additions + input.deletions) > max_diff_lines
	msg := sprintf(
		"diff too large for human review: %d changed lines (max %d) — split the change",
		[input.additions + input.deletions, max_diff_lines],
	)
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

human_approvals contains approval if {
	some approval in input.approvals
	approval.association in trusted_associations
	not approval.login in input.agent_logins # an agent cannot approve an agent
	approval.login != input.author           # nobody approves their own PR
}

sensitive_files contains file if {
	some file in input.files
	some pattern in sensitive_patterns
	contains(file, pattern)
}
