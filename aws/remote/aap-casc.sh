#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# aap-casc.sh - runs ON the AAP host as user "aap" (aap-pqc-lab.sh copies it there).
#
#   apply [bootstrap]      apply casc/configure.yml from ~/pqc/repo inside the supported EE
#                          (bootstrap = also launch "PQC | Lab | Bootstrap" and wait for it)
#   launch <name> [json]   launch a workflow or job template by name, wait, print the result
#   why                    print the errors of the newest failed job
#   ping                   is the platform gateway answering?
#
# Reads ~/pqc/install.env (AAP_ADMIN_PASSWORD, REGISTRY_*) and ~/pqc/repo/casc/secrets.yml.
# secrets.yml is deleted when apply finishes, whatever the result.
# ---------------------------------------------------------------------------
set -euo pipefail
W="$HOME/pqc"
REPO="$W/repo"
EE=registry.redhat.io/ansible-automation-platform-27/ee-supported-rhel9:latest
URL="${PQC_AAP_URL:-https://aap.pqc.lab}"
API="$URL/api/controller/v2"

die() { echo "ERROR: $*" >&2; exit 1; }
# shellcheck disable=SC1091
. "$W/install.env"

ping_gw() { curl -ksf --max-time 10 "$URL/api/gateway/v1/ping/" >/dev/null; }

apply() {
  local boot=false
  [ "${1:-}" = bootstrap ] && boot=true
  [ -f "$REPO/casc/configure.yml" ] || die "$REPO/casc/configure.yml is missing"
  [ -f "$REPO/casc/secrets.yml" ] || die "$REPO/casc/secrets.yml is missing"
  trap 'rm -f "$REPO/casc/secrets.yml"' EXIT
  ping_gw || die "the platform gateway does not answer at $URL"
  printf '%s' "$REGISTRY_PASSWORD" | podman login --username "$REGISTRY_USERNAME" --password-stdin registry.redhat.io >/dev/null
  podman pull -q "$EE" >/dev/null
  podman run --rm --network host --user 0:0 \
    -v "$REPO":/runner/project:Z -w /runner/project \
    -e AAP_HOSTNAME="$URL" -e AAP_USERNAME=admin -e AAP_PASSWORD="$AAP_ADMIN_PASSWORD" \
    -e CONTROLLER_OPTIONAL_API_URLPATTERN_PREFIX=/api/controller/ \
    -e ANSIBLE_FORCE_COLOR=0 -e ANSIBLE_STDOUT_CALLBACK=default -e ANSIBLE_CALLBACK_RESULT_FORMAT=yaml \
    "$EE" ansible-playbook casc/configure.yml -e @casc/secrets.yml -e "pqc_casc_launch_bootstrap=$boot"
}

api() {  # api <GET|POST> <path> [json] : prints the answer; a refused request says why
  local out rc=0
  out="$(curl -ksS --fail-with-body -u "admin:$AAP_ADMIN_PASSWORD" -H 'Content-Type: application/json' \
           -X "$1" "$API$2" ${3:+--data "$3"})" || rc=$?
  if [ "$rc" -ne 0 ]; then echo "ERROR: AAP refused $1 $2: ${out:0:600}" >&2; return "$rc"; fi
  printf '%s\n' "$out"
}

launch() {
  local name="${1:-}" extra="${2:-}" enc kind id job status i=0 answers body
  [ -n "$name" ] || die "usage: launch <workflow or job template name> [extra_vars json]"
  enc="$(jq -rn --arg n "$name" '$n|@uri')"
  for kind in workflow_job_templates job_templates; do
    id="$(api GET "/$kind/?name=$enc" | jq -r '.results[0].id // empty')"
    [ -n "$id" ] && break
  done
  [ -n "$id" ] || die "no workflow or job template named '$name'"
  # The AAP UI fills in the survey's defaults; the API does not and refuses a launch without them.
  answers="$(api GET "/$kind/$id/survey_spec/" \
    | jq -c '[.spec[]? | select(.default != null and .default != "") | {key: .variable, value: .default}] | from_entries')"
  [ -n "$extra" ] || extra='{}'
  jq -e 'type == "object"' >/dev/null 2>&1 <<<"$extra" || die "the answers must be a JSON object, for example '{\"pqc_scanner\": \"native\"}'"
  body="$(jq -cn --argjson a "$answers" --argjson b "$extra" '{extra_vars: ($a + $b)}')"
  job="$(api POST "/$kind/$id/launch/" "$body" | jq -r '.id')"
  [ -n "$job" ] && [ "$job" != null ] || die "launch refused"
  local jobs=jobs ui=playbook
  if [ "$kind" = workflow_job_templates ]; then jobs=workflow_jobs; ui=workflow; fi
  echo "launched '$name' -> $URL/execution/jobs/$ui/$job/output (id $job)"
  while :; do
    status="$(api GET "/$jobs/$job/" | jq -r .status)"
    case "$status" in
      successful) echo "RESULT successful"; break ;;
      failed|error|canceled) echo "RESULT $status"; break ;;
    esac
    i=$((i + 1)); [ $((i % 6)) -eq 0 ] && echo "  ... $status ($((i * 10)) s)"
    sleep 10
  done
  if [ "$jobs" = workflow_jobs ]; then
    api GET "/workflow_jobs/$job/workflow_nodes/?page_size=50" \
      | jq -r '.results[] | select(.summary_fields.job) | "  \(.summary_fields.job.status)\t\(.summary_fields.job.name)"' | sort -k2
  fi
  [ "$status" = successful ]
}

why() {  # the newest failed job that ran a playbook, and what failed in it
  local j
  j="$(api GET "/jobs/?status__in=failed,error&order_by=-id&page_size=1" | jq -r '.results[0] | select(.) | "\(.id) \(.name)"')"
  [ -n "$j" ] || { echo "no failed job found"; return 0; }
  echo "failed job: ${j#* } (id ${j%% *}), $URL/execution/jobs/playbook/${j%% *}/output"
  curl -ksS -u "admin:$AAP_ADMIN_PASSWORD" "$API/jobs/${j%% *}/stdout/?format=txt" \
    | awk '/^(fatal|failed|ERROR)/ { p = 1; n = 0 } /^(TASK \[|PLAY )/ { p = 0; t = $0 } p { if (!n) print t; if (n++ < 40) print }' | tail -120
}

case "${1:-}" in
  why)    why ;;
  apply)  shift; apply "${1:-}" ;;
  launch) shift; launch "$@" ;;
  ping)   if ping_gw; then echo UP; else echo DOWN; exit 1; fi ;;
  *) sed -n '2,12p' "$0"; exit 1 ;;
esac
