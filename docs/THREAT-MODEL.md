![SafeCloud.PRO](assets/wm-white.png)

# Threat model — agents in the pipeline

Scope: a coding agent (LLM-driven, MCP/tool-equipped) operating on your
repositories via CI. Assets: source integrity, secrets, infrastructure,
the controls themselves.

## Actors and failure modes

| # | Threat | Vector | Mitigating tier |
|---|---|---|---|
| T1 | Prompt injection via repo content | Malicious issue text, README, dependency docs steer the agent | Review (policy gate), Permission (no merge rights) |
| T2 | Tool poisoning | A compromised MCP server redefines a tool's behavior | Identity + MCP allowlist (deny-by-default, code-owned) |
| T3 | Secret exfiltration | Agent reads a credential, sends it out via any egress channel | Execution (env scrubbing + egress allowlist) |
| T4 | Self-amendment | Agent PRs changes to workflows, policies, CODEOWNERS | Permission (CODEOWNERS + 2-approval rule), gate evaluates base-branch policy |
| T5 | Approval laundering | Agent approves its own or another agent's PR | Review (human_approvals excludes agent logins + self) |
| T6 | Supply-chain via actions | Mutable action tag repointed to malicious code | G08 SHA pinning, verified continuously |
| T7 | Runaway execution | Looping agent burns compute or hammers APIs | Execution (hard timeout, concurrency group) |
| T8 | Audit tampering | Agent rewrites logs/history to hide activity | Audit (API-sourced reports, hash-chained local log, no force-push) |
| T9 | Scope creep | "Temporary" broad token never revoked | Identity (fine-grained, expiring), G07 read-only default |

## The residual

What this model does **not** cover: a malicious model provider, a compromised
CI platform, or a human who approves without reading. The first two are
trust decisions above this repo's pay grade; the third is why sensitive paths
require two humans — halving the odds is the honest claim.

The unifying assumption: **the agent will eventually do something you didn't
intend.** Design so that the blast radius of that moment is a rejected PR,
not an incident report.
