![SafeCloud.PRO](../docs/assets/wm-white.png)

# MCP tool allowlist

`allowlist.example.json` is a deny-by-default, tiered allowlist for the tools
an agent may call through MCP, with a written rationale per entry.

Four tiers:

| Tier | Meaning |
|---|---|
| `read` | Observe only |
| `write_workspace` | Mutate the working copy, nothing else |
| `write_external` | Side effects beyond the workspace — human-in-the-loop per call |
| `forbidden` | Never callable, regardless of prompt, approval, or apparent emergency |

Design notes:

- **The allowlist is config for your gateway, not a suggestion for your model.**
  Enforce it where tool calls are dispatched (MCP gateway, client tool filter),
  not in the system prompt. Keep the file code-owned so agents can't PR
  themselves new capabilities quietly — `.github/CODEOWNERS` in this repo
  covers `mcp/`.
- **`forbidden` exists because "requires approval" decays.** Approval fatigue
  is real; the merge button, secrets, and cloud mutation are cheap to hold as
  hard nos and expensive to give back.
- **The lethal-trifecta test.** Before adding a tool, check the combination:
  private-data access + untrusted content exposure + external egress in one
  agent context is an exfiltration machine. If a new tool completes the
  trifecta, split the agent or drop the tool.

Adapt the tool names to your MCP servers; the tiers and rationale discipline
are the transferable part.
