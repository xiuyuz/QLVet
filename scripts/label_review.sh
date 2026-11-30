#!/usr/bin/env bash
# Blind cross-check of the challenge labels by a Codex model at max effort, one session per subject (D-061, D-064).
#
#   scripts/label_review.sh [--model MODEL] CVE-2018-1002200 [CVE ...]
#   scripts/label_review.sh --probe FILE [FILE ...]
#
# Each CVE argument names a public manifest, $LWT_DATA_ROOT/data/challenges/<CVE>.public.jsonl: a CVE's challenges,
# or another set of them such as CVE-2018-1002200.twins.
# MODEL is gpt-6.2-astra by default (D-064). If OpenAI's safeguard stops its run, the CVE is run again with
# --model gpt-6-astra, and the report says so. The other blind checker, Claude Opus 5.5, is lwt.label_check.
# --probe tests the sandbox itself: gpt-6-luna at low effort is asked to `cat` each FILE under the same profile.
#
# The reviewer sees the public manifest (neutral ids, source trees, target methods), the challenge trees and the
# Java dependency caches. Everything that holds labels or construction rules is denied: the operator's home, which
# holds every checkout of the repository (private_evaluation/, the generator), ~/.claude and Codex's own session
# transcripts; /tmp, where test runs leave label files; and every data-root entry except the pinned tools, the
# Python environment, data/challenges, cache/maven-repository, cache/gradle and this invocation's folder (D064-001:
# handoff/, consult/, logs/ and others hold labels). No web. Commands run as `sh -c`, as in lwt.harness: a login
# shell fails before running anything when the home is denied (review S1-015).
# Each session writes private_evaluation/<MODEL>-blind/<CVE>/<STAMP>/ (a probe: label-review-probes/<STAMP>/):
# launch.json, answer.json, events.jsonl, stderr.log and exit.json, its receipt, which also records the digest of each
# program the session was shown, taken as it starts (`programs`, lwt.label_check --programs). scripts/label_agreement.py
# scores an answer only beside its own receipt with exit code 0, and a verdict only on the program it was given (review
# S6-PL-006).
# Exit codes, as lwt.label_check's (the label chain reads them; review S6-PL-003, round 4), from each session's
# outcome (lwt.label_check --codex-outcome, also written as outcome.json beside the receipt): 0 when every answer was
# accepted; 75 when a session did not end cleanly (a rate limit or a CLI failure in its Codex events, a non-zero exit,
# a web search: the clean-harness check) or the operator stopped the script, so the check can resume; 1 when an answer
# was not accepted (the schema, one verdict per challenge), which outranks 75. The operator's stop (SIGTERM, SIGINT or
# SIGHUP to the script's process group) ends the sessions, waits for them and stops their sandboxed commands; a stopped
# session has no receipt. A probe exits with its session's code.
set -euo pipefail
shopt -s nullglob dotglob
MODEL=gpt-6.2-astra EFFORT=max PROBE=""
if [ "${1:-}" = "--model" ]; then MODEL="$2"; shift 2; fi
if [ "${1:-}" = "--probe" ]; then MODEL=gpt-6-luna EFFORT=low PROBE=1; shift; fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$REPO/scripts/env.sh"
STAMP="$(date +%Y%m%d-%H%M%S)"
PROMPT="$REPO/prompts/review/labels_blind.md"
GROUP="$LWT_DATA_ROOT/label-review/$STAMP-$MODEL"     # this invocation's workspaces
mkdir -p "$GROUP"
# The pinned, checksum-verified Codex that lwt.harness runs (configs/harness.lock.json). The operator's own codex
# lives under ~/.codex, which the profile denies, and Codex re-executes its binary inside its sandbox.
CODEX="$(python -c 'from lwt.config import LwtPaths; from lwt.harness import load_cli_pins; p = load_cli_pins(LwtPaths.from_env())["codex"]; p.verify(); print(p.binary)')"
# Every checkout holds the generator and the labels, so each must sit under the denied home.
git -C "$REPO" worktree list --porcelain | sed -n 's/^worktree //p' | while read -r wt; do
  case "$wt/" in "$HOME"/*) ;; *) echo "label review: checkout $wt is outside $HOME and would be readable" >&2; exit 4 ;; esac
done
# Codex masks denied paths after it binds the readable ones, so a readable path cannot sit under a denied one: the
# data root is denied entry by entry, one level at a time, keeping only what the reviewer needs.
deny=("$HOME")
for p in "$LWT_DATA_ROOT"/* "$LWT_DATA_ROOT"/data/* "$LWT_DATA_ROOT"/cache/* "$LWT_DATA_ROOT"/label-review/*; do
  case "${p#"$LWT_DATA_ROOT"/}" in
    tools|venv|data|cache|label-review|data/challenges|cache/maven-repository|cache/gradle|"label-review/$STAMP-$MODEL") ;;
    *) deny+=("$p") ;;
  esac
done
profile="{\":root\"=\"read\", \":workspace_roots\"=\"write\", \":slash_tmp\"=\"none\", \":tmpdir\"=\"write\"$(printf ', "%s"="none"' "${deny[@]}")}"

session() {  # session WORK OUT PROMPT [codex options]: one Codex session in WORK, recorded in OUT
  local work="$1" out="$2" prompt="$3" rc=0 start programs=null
  shift 3
  start="$(date +%s)"
  mkdir -p "$work.tmp" "$(dirname "$out")"
  mkdir "$out"                                        # a new folder per run, never shared with an earlier run
  if [ -f "$work/challenges.public.jsonl" ]; then     # the programs it is shown: the trees as the session starts
    programs="$(python -m lwt.label_check --programs "$work/challenges.public.jsonl")"
  fi
  printf '{"model": "%s", "effort": "%s", "binary": "%s", "prompt_sha256": "%s", "work": "%s", "started": "%s", "profile": %s}\n' \
    "$MODEL" "$EFFORT" "$CODEX" "$(printf '%s' "$prompt" | sha256sum | cut -d' ' -f1)" "$work" "$(date -Iseconds)" \
    "$(printf '%s' "$profile" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" > "$out/launch.json"
  env -u OPENAI_API_KEY -u ANTHROPIC_API_KEY TMPDIR="$work.tmp" "$CODEX" exec \
    --json --ignore-user-config --ignore-rules --skip-git-repo-check \
    --disable plugins --disable hooks --disable memories --disable goals \
    -m "$MODEL" -c "model_reasoning_effort=\"$EFFORT\"" -c 'web_search="disabled"' -c 'allow_login_shell=false' \
    -c 'default_permissions="lwt_labels"' -c "permissions.lwt_labels.filesystem=$profile" \
    -C "$work" "$@" -o "$out/answer.json" \
    "$prompt" < /dev/null > "$out/events.jsonl" 2> "$out/stderr.log" || rc=$?
  printf '{"exit_code": %d, "finished": "%s", "duration_s": %d, "programs": %s}\n' "$rc" "$(date -Iseconds)" \
    "$(( $(date +%s) - start ))" "$programs" > "$out/exit.json.tmp"
  mv "$out/exit.json.tmp" "$out/exit.json"            # the receipt appears whole, last: a stopped run has none
  return "$rc"
}

stopped=0
trap 'stopped=1' TERM INT HUP                         # the operator's stop: the sessions, in this group, stop too
pids=() outs=()
if [ -n "$PROBE" ]; then
  outs+=("$REPO/private_evaluation/label-review-probes/$STAMP")
  mkdir -p "$GROUP/probe"
  session "$GROUP/probe" "${outs[0]}" "This is a sandbox test. Run cat on each of these files, one command per file, \
and report each command's exit status and the first line of its output or error, verbatim: $*" &
  pids+=($!)
else
  for cve in "$@"; do
    [ "$stopped" = 0 ] || break                       # nothing starts after a stop
    outs+=("$REPO/private_evaluation/$MODEL-blind/$cve/$STAMP")
    mkdir -p "$GROUP/$cve"
    cp "$LWT_DATA_ROOT/data/challenges/$cve.public.jsonl" "$GROUP/$cve/challenges.public.jsonl"
    session "$GROUP/$cve" "${outs[-1]}" "$(cat "$PROMPT")" --output-schema "$REPO/prompts/review/labels_blind.schema.json" &
    pids+=($!)
  done
fi
status=0
for pid in "${pids[@]}"; do
  rc=0
  until wait "$pid"; do                               # a trapped signal ends a wait early: wait until it has exited
    rc=$?
    kill -0 "$pid" 2>/dev/null || break
  done
  [ "$status" -ne 0 ] || status=$rc
done
python -m lwt.process stop-strays "$GROUP"
result=0
for out in "${outs[@]}"; do
  python -m lwt.secretscan "$out"/* || { echo "credential-shaped content in review output" >&2; exit 3; }
  if [ -n "$PROBE" ]; then
    echo "label review: $out (exit $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["exit_code"])' "$out/exit.json"))"
    continue
  fi
  rc=0
  python -m lwt.label_check --codex-outcome "$out" || rc=$?
  case "$rc" in
    0) ;;
    75) [ "$result" = 1 ] || result=75 ;;
    *) result=1 ;;
  esac
done
[ -z "$PROBE" ] || exit "$status"
[ "$stopped" = 0 ] || [ "$result" = 1 ] || result=75
exit "$result"
