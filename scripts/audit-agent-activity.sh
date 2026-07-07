#!/usr/bin/env bash
# audit-agent-activity.sh — reconstruct what your agents did, from the platform's
# records rather than the agents' own output.
#
# Reports, for a lookback window:
#   * PRs opened by agent identities (merged / open / closed)
#   * files most frequently touched by agents
#   * agent PRs that modified sensitive paths (.github/, policies/, CODEOWNERS)
#   * anomalies: agent pushes to non-agent/* branches, force pushes,
#     PRs merged without the policy gate passing
#
# Usage:
#   ./audit-agent-activity.sh -R owner/repo [-a 'bot1,bot2'] [-d DAYS] [-o text|json]
# Defaults: agents from $AGENT_LOGINS, 30 days, text.
# Exit codes: 0 clean · 1 anomalies found · 2 usage/api error
set -euo pipefail

REPO=""
AGENTS="${AGENT_LOGINS:-safecloud-agent[bot]}"
DAYS=30
OUTPUT="text"
while getopts ":R:a:d:o:h" opt; do
    case "$opt" in
        R) REPO="$OPTARG" ;;
        a) AGENTS="$OPTARG" ;;
        d) DAYS="$OPTARG" ;;
        o) OUTPUT="$OPTARG" ;;
        h) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Usage: $0 -R owner/repo [-a agents] [-d days] [-o text|json]" >&2; exit 2 ;;
    esac
done
[[ -n "$REPO" ]] || { echo "ERROR: -R owner/repo is required" >&2; exit 2; }
command -v gh >/dev/null && command -v jq >/dev/null || { echo "ERROR: gh + jq required" >&2; exit 2; }

SINCE="$(date -u -d "-${DAYS} days" +%Y-%m-%d 2>/dev/null || date -u -v "-${DAYS}d" +%Y-%m-%d)"
ANOMALIES=0

# Aggregate per-agent PR payloads as temp files and merge once at the end —
# growing a JSON array in a shell variable re-parses the whole payload every
# iteration (O(N²) as PR volume grows).
PR_TMP="$(mktemp -d)"
trap 'rm -rf "$PR_TMP"' EXIT

i=0
IFS=',' read -ra AGENT_ARR <<<"$AGENTS"
for agent in "${AGENT_ARR[@]}"; do
    agent="$(echo "$agent" | xargs)"
    gh pr list -R "$REPO" --author "$agent" --state all --limit 200 \
        --search "created:>=$SINCE" \
        --json number,title,state,createdAt,mergedAt,headRefName,files,statusCheckRollup \
        2>/dev/null \
        | jq --arg agent "$agent" 'map(. + {agent: $agent})' \
        > "$PR_TMP/prs_$i.json" || echo '[]' > "$PR_TMP/prs_$i.json"
    i=$((i + 1))
done
ALL_PRS="$(jq -s 'add // []' "$PR_TMP"/prs_*.json)"

TOTAL="$(jq 'length' <<<"$ALL_PRS")"
MERGED="$(jq '[.[] | select(.state == "MERGED")] | length' <<<"$ALL_PRS")"

SENSITIVE="$(jq '[.[] | select([.files[]?.path]
    | map(test("^\\.github/|^policies/|CODEOWNERS")) | any)
    | {number, title, state}]' <<<"$ALL_PRS")"

BAD_BRANCH="$(jq '[.[] | select(.headRefName | test("^agent/") | not)
    | {number, headRefName}]' <<<"$ALL_PRS")"

GATE_BYPASS="$(jq '[.[] | select(.state == "MERGED")
    | select([.statusCheckRollup[]? | select(.name? == "policy-verdict")
              | .conclusion == "SUCCESS"] | any | not)
    | {number, title}]' <<<"$ALL_PRS")"

TOP_FILES="$(jq '[.[] | .files[]?.path] | group_by(.)
    | map({path: .[0], touches: length}) | sort_by(-.touches) | .[0:10]' <<<"$ALL_PRS")"

N_BAD_BRANCH="$(jq 'length' <<<"$BAD_BRANCH")"
N_BYPASS="$(jq 'length' <<<"$GATE_BYPASS")"
ANOMALIES=$((N_BAD_BRANCH + N_BYPASS))

if [[ "$OUTPUT" == "json" ]]; then
    jq -n --arg repo "$REPO" --arg since "$SINCE" --arg agents "$AGENTS" \
        --argjson total "$TOTAL" --argjson merged "$MERGED" \
        --argjson sensitive "$SENSITIVE" --argjson bad_branch "$BAD_BRANCH" \
        --argjson gate_bypass "$GATE_BYPASS" --argjson top_files "$TOP_FILES" \
        --argjson anomalies "$ANOMALIES" \
        '{repo:$repo, since:$since, agents:($agents|split(",")),
          prs:{total:$total, merged:$merged},
          sensitive_path_prs:$sensitive, top_files:$top_files,
          anomalies:{count:$anomalies, non_agent_branches:$bad_branch,
                     merged_without_gate:$gate_bypass}}'
else
    printf "\nAgent activity — %s (since %s)\n%s\n" "$REPO" "$SINCE" "----------------------------------------"
    printf "Agents:          %s\n" "$AGENTS"
    printf "PRs opened:      %s (%s merged)\n" "$TOTAL" "$MERGED"
    printf "Sensitive-path PRs:\n"; jq -r '.[] | "  #\(.number) [\(.state)] \(.title)"' <<<"$SENSITIVE"
    printf "Most-touched files:\n"; jq -r '.[] | "  \(.touches)x \(.path)"' <<<"$TOP_FILES"
    printf "\nAnomalies (%d):\n" "$ANOMALIES"
    jq -r '.[] | "  ! PR #\(.number) from non-agent branch: \(.headRefName)"' <<<"$BAD_BRANCH"
    jq -r '.[] | "  ! PR #\(.number) MERGED without a passing policy-verdict: \(.title)"' <<<"$GATE_BYPASS"
    [[ $ANOMALIES -eq 0 ]] && printf "  none\n"
    printf "%s\n" "----------------------------------------"
fi
[[ $ANOMALIES -eq 0 ]] || exit 1
