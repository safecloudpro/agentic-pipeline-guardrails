![SafeCloud.PRO — Agentic Pipeline Guardrails](docs/assets/wm-white.png)

# Agentic Pipeline Guardrails

**A reference implementation of platform-enforced security guardrails for AI agents that write, review, and ship code.**

Welcome to an official open-source repository of **[SafeCloud.PRO](https://safecloud.pro)**. It contains the GitHub Actions workflows, OPA policy gates, branch-protection baselines, MCP tool allowlists, sandboxed runner wrappers, and audit tooling we use to keep coding agents (Claude Code, Copilot agents, custom MCP-driven agents) inside enforceable boundaries.

The design premise: **prompts are not controls.** A system prompt is a request; a branch-protection rule is a fact. Everything in this repository is enforced by the platform — the CI runner, the merge gate, the firewall, the token scope — in places the agent cannot reach, rewrite, or talk its way out of.

---

## 🏗 The control plane

![Agentic pipeline control plane: agent identity, platform permissions, sandboxed execution, policy-gated review, immutable audit](docs/assets/architecture.svg)

### Five layers, each assuming the one above it failed

1. **Identity tier — the agent is not you.** Agents run under a dedicated machine identity (GitHub App or fine-grained bot account) — never a human's PAT. Blast radius is defined by the token, not by trust: repo-scoped, expiring, no org admin, no secrets access.
2. **Permission tier — the platform says no.** Default `GITHUB_TOKEN` permissions are `contents: read` and nothing else; jobs opt *up* per workflow. Branch protection + `CODEOWNERS` are enforced server-side — an agent can open a PR but can never merge one, approve its own work, or push to a protected branch. The baseline lives in [`policies/branch-protection.json`](policies/branch-protection.json).
3. **Execution tier — sandboxed runs.** The [`runner/agent-wrapper.sh`](runner/) harness executes the agent with a scrubbed environment (no ambient cloud credentials, no secret env vars), an **egress allowlist** (the agent talks to its model API and the package registries you name — nothing else), pinned tool versions, and a hard timeout.
4. **Review tier — policy as the merge gate.** The [`agent-pr-gates.yml`](.github/workflows/agent-pr-gates.yml) workflow collects facts about every agent-authored PR (author, diff scope, scanner verdicts, human approvals) and evaluates them against [OPA/Rego policy](policies/agent_pr.rego). No human approval → no merge. Touches CI config, IAM, or crypto code → second reviewer required. Scanner findings above threshold → blocked. The policy file is code-owned by humans, so the agent cannot amend the rules it is judged by.
5. **Audit tier — evidence the agent can't erase.** [`scripts/audit-agent-activity.sh`](scripts/) reconstructs what your agents did — PRs opened, files touched, gate verdicts, anomalies like force-pushes or workflow edits — from the GitHub API, not from anything the agent wrote. Output is text or JSON, suitable for SOC 2 / ISO 42001 evidence folders.

![Guardrail enforcement points across an agent PR lifecycle](docs/assets/gate-flow.svg)

---

## 📦 Repository structure

```
agentic-pipeline-guardrails/
├── .github/workflows/
│   ├── agent-pr-gates.yml       # Policy gate for agent-authored PRs (copy into your repo)
│   ├── agent-run-sandbox.yml    # Template: run an agent as a locked-down CI job
│   └── ci.yml                   # This repo's own lint/validation gates
├── policies/
│   ├── agent_pr.rego            # OPA policy: when may an agent PR merge?
│   ├── agent_pr_test.rego       # Policy unit tests (opa test)
│   ├── branch-protection.json   # Branch-protection baseline (applied via gh api)
│   └── README.md
├── mcp/
│   ├── allowlist.example.json   # Tiered MCP tool allowlist with rationale fields
│   └── README.md
├── runner/
│   ├── agent-wrapper.sh         # Sandboxed agent execution harness
│   ├── egress-allowlist.txt     # Domains the agent may reach — everything else is denied
│   └── README.md
├── scripts/
│   ├── verify-guardrails.sh     # Audits a repo's guardrail posture (text/JSON/CI exit codes)
│   ├── audit-agent-activity.sh  # Agent activity & anomaly report from the GitHub API
│   └── README.md
├── docs/                        # Threat model, assets
├── CODEOWNERS.example           # Human ownership of the control surfaces
├── CONTRIBUTING.md
└── LICENSE                      # Apache-2.0
```

---

## 🚀 Adoption playbook

### Step 1 — Give the agent its own identity

Create a GitHub App (preferred) or a fine-grained-PAT bot account for your agent. Scope it to the target repos, `contents: write` + `pull_requests: write` only. Put the handle(s) in `AGENT_LOGINS` (see `.env.example`).

### Step 2 — Apply the platform baseline

```bash
# Branch protection the agent cannot vote around
gh api -X PUT "repos/OWNER/REPO/branches/main/protection" \
  --input policies/branch-protection.json

# Human ownership of the control surfaces
cp CODEOWNERS.example .github/CODEOWNERS   # then edit the team handles
```

### Step 3 — Install the merge gate

Copy `.github/workflows/agent-pr-gates.yml` and `policies/` into your repository, then make **`Agent PR Gates / policy-verdict`** a required status check (it is already listed in the branch-protection baseline). From that moment, agent PRs merge only when the Rego policy says so.

### Step 4 — Sandbox the agent's execution

Run your agent through the wrapper instead of bare:

```bash
./runner/agent-wrapper.sh -- claude -p "fix the failing tests" 
```

The wrapper scrubs the environment to an explicit passlist, applies the egress allowlist (iptables/nftables on a dedicated runner, or the built-in proxy mode anywhere else), enforces a timeout, and writes a signed-line audit log.

### Step 5 — Verify and keep verifying

```bash
./scripts/verify-guardrails.sh -R owner/repo            # posture audit, human-readable
./scripts/verify-guardrails.sh -R owner/repo -o json    # same, for your evidence pipeline
./scripts/audit-agent-activity.sh -R owner/repo -d 30   # what did the agents do last month?
```

Both scripts exit non-zero on failed checks, so they drop straight into a scheduled workflow or your compliance cron.

---

## 🔍 Honest scope & shared responsibility

- **This is a reference implementation, not a product.** It hardens the *pipeline surface* of agentic development on GitHub. GitLab/Bitbucket ports are conceptually straightforward (protected branches + approval rules + external status checks) but not shipped here.
- **The egress allowlist is only as strong as its enforcement point.** On a shared runner you get proxy-mode enforcement (good against accidents and casual exfiltration, weaker against a hostile payload with root). For real containment, use dedicated runners where the wrapper can program the host firewall, or run agents in network-restricted containers.
- **Prompt injection is mitigated, not solved.** These controls assume the agent *will* eventually be manipulated — that's why merge rights, secrets, and infrastructure edits sit behind platform enforcement rather than instructions. Nothing here makes a model immune to malicious context.
- **Policy files govern only if humans own them.** The gates check that `policies/` and workflow files are CODEOWNERS-protected; if you skip Step 2, an agent can amend its own rules and the review tier is theater.

## 🤝 Contributing & security disclosures

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the validation gates CI enforces (ShellCheck, `opa check` + `opa test`, actionlint, JSON/YAML validation). **Security vulnerabilities:** never open a public issue; email **dev@safecloud.pro**.

## ⚖ License

Distributed under the **[Apache License 2.0](LICENSE)** — free commercial and private use, explicit patent grant, no warranty.

---

*Maintained and audited by the [SafeCloud.PRO](https://safecloud.pro) security engineering practice. If you want the governance layer that sits on top of these controls — control catalogs, threat worksheets, briefing decks — see the [Guardrails-as-Code Kit](https://safecloud.pro); if you want your agentic pipeline assessed, [that's what we do](https://safecloud.pro/contact/).*
