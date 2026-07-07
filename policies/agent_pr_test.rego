# Unit tests for the agent PR merge policy: opa test policies/ -v

package safecloud.agent_pr_test

import rego.v1

import data.safecloud.agent_pr

agent := "safecloud-agent[bot]"

base_input := {
	"author": agent,
	"agent_logins": [agent],
	"files": ["src/app.py"],
	"approvals": [{"login": "alice", "association": "MEMBER"}],
	"checks": [{"name": "Semgrep", "status": "completed", "conclusion": "success"}],
	"additions": 100,
	"deletions": 20,
}

test_human_pr_is_out_of_scope if {
	agent_pr.allow with input as object.union(base_input, {"author": "bob", "approvals": []})
}

test_happy_path_allows if {
	agent_pr.allow with input as base_input
}

test_no_human_approval_denies if {
	not agent_pr.allow with input as object.union(base_input, {"approvals": []})
}

test_agent_cannot_approve_agent if {
	not agent_pr.allow with input as object.union(
		base_input,
		{"approvals": [{"login": agent, "association": "COLLABORATOR"}]},
	)
}

test_untrusted_approval_denies if {
	not agent_pr.allow with input as object.union(
		base_input,
		{"approvals": [{"login": "driveby", "association": "NONE"}]},
	)
}

test_sensitive_path_needs_two_approvals if {
	not agent_pr.allow with input as object.union(
		base_input,
		{"files": [".github/workflows/deploy.yml"]},
	)
}

test_sensitive_path_with_two_approvals_allows if {
	agent_pr.allow with input as object.union(
		base_input,
		{
			"files": [".github/workflows/deploy.yml"],
			"approvals": [
				{"login": "alice", "association": "MEMBER"},
				{"login": "carol", "association": "OWNER"},
			],
		},
	)
}

test_failed_check_denies if {
	not agent_pr.allow with input as object.union(
		base_input,
		{"checks": [{"name": "CodeQL", "status": "completed", "conclusion": "failure"}]},
	)
}

test_in_progress_check_does_not_deny if {
	agent_pr.allow with input as object.union(
		base_input,
		{"checks": [{"name": "CodeQL", "status": "in_progress", "conclusion": null}]},
	)
}

test_oversized_diff_denies if {
	not agent_pr.allow with input as object.union(base_input, {"additions": 6000})
}
