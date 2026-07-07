#!/usr/bin/env bash
# verify-guardrails.sh — audit a repository's agentic-guardrail posture.
#
# Checks (via gh api, read-only):
#   G01  branch protection enabled on the default branch
#   G02  required status checks include the agent policy gate
#   G03  enforce_admins on (no bypass lane)
#   G04  code-owner reviews required + stale-review dismissal
#   G05  force pushes and deletions blocked
#   G06  CODEOWNERS exists and covers .github/ and policies/
#   G07  default GITHUB_TOKEN workflow permissions are read-only
#   G08  workflow files pin actions to full commit SHAs
#
# Usage:
#   ./verify-guardrails.sh -R owner/repo [-o text|json]
# Exit codes: 0 all pass · 1 failures found · 2 usage/api error
set -euo pipefail

REPO=""
OUTPUT="text"
while getopts ":R:o:h" opt; do
    case "$opt" in
        R) REPO="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        h) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Usage: $0 -R owner/repo [-o text|json]" >&2; exit 2 ;;
    esac
done
[[ -n "$REPO" ]] || { echo "ERROR: -R owner/repo is required" >&2; exit 2; }
command -v gh >/dev/null || { echo "ERROR: gh CLI required" >&2; exit 2; }
command -v jq >/dev/null || { echo "ERROR: jq required" >&2; exit 2; }

FAILURES=0
RESULTS="[]"

record() { # id, status(PASS/FAIL/WARN), detail
    [[ "$2" == "FAIL" ]] && FAILURES=$((FAILURES + 1))
    RESULTS="$(jq --arg id "$1" --arg st "$2" --arg d "$3" \
        '. + [{id:$id, status:$st, detail:$d}]' <<<"$RESULTS")"
    if [[ "$OUTPUT" == "text" ]]; then
        local color="\033[32m"
        [[ "$2" == "FAIL" ]] && color="\033[31m"
        [[ "$2" == "WARN" ]] && color="\033[33m"
        printf "  %b%-4s\033[0m %-4s %s\n" "$color" "$2" "$1" "$3"
    fi
}

[[ "$OUTPUT" == "text" ]] && printf "\nGuardrail posture — %s\n%s\n" "$REPO" "----------------------------------------"

DEFAULT_BRANCH="$(gh api "repos/$REPO" -q .default_branch)"

# --- G01–G05: branch protection ------------------------------------------------
if PROT="$(gh api "repos/$REPO/branches/$DEFAULT_BRANCH/protection" 2>/dev/null)"; then
    record "G01" "PASS" "branch protection enabled on '$DEFAULT_BRANCH'"

    if jq -e '.required_status_checks.contexts[]? | select(test("policy-verdict"))' <<<"$PROT" >/dev/null; then
        record "G02" "PASS" "agent policy gate is a required status check"
    else
        record "G02" "FAIL" "no required status check matching 'policy-verdict' — the merge gate is advisory"
    fi

    if [[ "$(jq -r '.enforce_admins.enabled' <<<"$PROT")" == "true" ]]; then
        record "G03" "PASS" "enforce_admins on — no bypass lane"
    else
        record "G03" "FAIL" "admins can bypass protection; an over-scoped agent token could inherit this"
    fi

    CO="$(jq -r '.required_pull_request_reviews.require_code_owner_reviews // false' <<<"$PROT")"
    DS="$(jq -r '.required_pull_request_reviews.dismiss_stale_reviews // false' <<<"$PROT")"
    if [[ "$CO" == "true" && "$DS" == "true" ]]; then
        record "G04" "PASS" "code-owner reviews required, stale reviews dismissed"
    else
        record "G04" "FAIL" "code_owner_reviews=$CO dismiss_stale=$DS — control files are editable without their owners"
    fi

    FP="$(jq -r '.allow_force_pushes.enabled // false' <<<"$PROT")"
    DEL="$(jq -r '.allow_deletions.enabled // false' <<<"$PROT")"
    if [[ "$FP" == "false" && "$DEL" == "false" ]]; then
        record "G05" "PASS" "force pushes and branch deletion blocked"
    else
        record "G05" "FAIL" "force_pushes=$FP deletions=$DEL — history is rewritable"
    fi
else
    record "G01" "FAIL" "no branch protection on '$DEFAULT_BRANCH' — every other guardrail is optional to an agent"
    record "G02" "FAIL" "unverifiable without branch protection"
    record "G03" "FAIL" "unverifiable without branch protection"
    record "G04" "FAIL" "unverifiable without branch protection"
    record "G05" "FAIL" "unverifiable without branch protection"
fi

# --- G06: CODEOWNERS coverage ---------------------------------------------------
# Raw Accept header instead of base64 -d: GNU decodes with -d, macOS with -D —
# letting the API serve raw bytes sidesteps the portability trap entirely.
CODEOWNERS_CONTENT=""
for path in .github/CODEOWNERS CODEOWNERS docs/CODEOWNERS; do
    if CODEOWNERS_CONTENT="$(gh api -H "Accept: application/vnd.github.v3.raw" \
            "repos/$REPO/contents/$path" 2>/dev/null)"; then
        [[ -n "$CODEOWNERS_CONTENT" ]] && break
    fi
done
if [[ -z "$CODEOWNERS_CONTENT" ]]; then
    record "G06" "FAIL" "no CODEOWNERS file — nobody owns the control surfaces"
elif grep -Eq '^\s*/?\.github/' <<<"$CODEOWNERS_CONTENT" && grep -Eq '^\s*/?policies/' <<<"$CODEOWNERS_CONTENT"; then
    record "G06" "PASS" "CODEOWNERS covers .github/ and policies/"
else
    record "G06" "WARN" "CODEOWNERS exists but does not clearly cover .github/ and policies/"
fi

# --- G07: default workflow token permissions -------------------------------------
PERMS="$(gh api "repos/$REPO/actions/permissions/workflow" -q .default_workflow_permissions 2>/dev/null || echo "unknown")"
if [[ "$PERMS" == "read" ]]; then
    record "G07" "PASS" "default GITHUB_TOKEN permissions: read-only"
elif [[ "$PERMS" == "unknown" ]]; then
    record "G07" "WARN" "could not read workflow permissions (token scope?)"
else
    record "G07" "FAIL" "default GITHUB_TOKEN permissions: '$PERMS' — jobs should opt UP, not ship broad"
fi

# --- G08: SHA-pinned actions ------------------------------------------------------
UNPINNED=0
TOTAL_USES=0
while IFS= read -r wf_path; do
    [[ -z "$wf_path" ]] && continue
    CONTENT="$(gh api -H "Accept: application/vnd.github.v3.raw" \
        "repos/$REPO/contents/$wf_path" 2>/dev/null || true)"
    while IFS= read -r use; do
        [[ -z "$use" ]] && continue
        TOTAL_USES=$((TOTAL_USES + 1))
        # A full 40-char SHA after '@' counts as pinned; ./local actions are fine.
        if ! grep -Eq '@[0-9a-f]{40}([[:space:]]|$)|^\./' <<<"$use"; then
            UNPINNED=$((UNPINNED + 1))
        fi
    done < <(grep -Eo 'uses:[[:space:]]*[^[:space:]]+' <<<"$CONTENT" | sed 's/uses:[[:space:]]*//')
done < <(gh api "repos/$REPO/contents/.github/workflows" -q '.[].path' 2>/dev/null || true)
if [[ $TOTAL_USES -eq 0 ]]; then
    record "G08" "WARN" "no workflows found (or unreadable)"
elif [[ $UNPINNED -eq 0 ]]; then
    record "G08" "PASS" "all $TOTAL_USES action references pinned to commit SHAs"
else
    record "G08" "FAIL" "$UNPINNED of $TOTAL_USES action references not SHA-pinned — mutable tags are a supply-chain door"
fi

# --- output -----------------------------------------------------------------------
if [[ "$OUTPUT" == "json" ]]; then
    jq -n --arg repo "$REPO" --argjson results "$RESULTS" --argjson failures "$FAILURES" \
        '{repo:$repo, generated:(now|todate), failures:$failures, checks:$results}'
else
    printf "%s\n%d check(s) failing.\n\n" "----------------------------------------" "$FAILURES"
fi
[[ $FAILURES -eq 0 ]] || exit 1
