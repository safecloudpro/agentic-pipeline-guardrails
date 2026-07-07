![SafeCloud.PRO](docs/assets/wm-white.png)

# Contributing

Contributions are welcome — especially GitLab/Bitbucket ports of the gate
pattern, additional Rego rules with tests, and real-world allowlist profiles.

## Validation gates (CI enforces all of these)

- **ShellCheck** on every `*.sh`, severity `style`
- **`opa check policies/` + `opa test policies/ -v`** — no policy change
  merges without passing tests; new rules require new tests
- **actionlint** on workflow files
- **`jq empty`** on every JSON file

Run locally before pushing:

```bash
shellcheck runner/*.sh scripts/*.sh
opa check policies/ && opa test policies/ -v
```

## Ground rules

- Controls must be **platform-enforced**. A PR that "adds a guardrail" by
  adding prompt text will be declined — that's the anti-pattern this repo
  exists to replace.
- Keep the honest-scope section honest: if your control has a bypass, document
  the bypass.
- Actions in workflows are pinned to full commit SHAs. PRs that introduce
  tag-pinned actions fail G08 and review.

## Security disclosures

**Never open a public issue for a vulnerability.** Email **dev@safecloud.pro**
and we will respond within 72 hours.
