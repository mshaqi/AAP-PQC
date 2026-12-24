#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# aap-pqc-lab.sh - builds the AAP-PQC lab on AWS from AWS CloudShell (or a laptop with AWS CLI v2):
# Ansible Automation Platform 2.7, RHEL 10.3, a FIPS + PIV green image, Windows Server 2025,
# an F5 BIG-IP VE and a tools/report server, then configures AAP as code and runs the bootstrap.
#
#   init             one time: registry service account, AAP setup tarball, manifest, your laptop IP
#   plan             dry run of "up": AWS access, repo, AMIs, F5 BIG-IP subscription, vCPU quota; creates nothing
#   up               build or update everything and configure AAP (about 60-75 minutes the first time)
#   green-ami <ami>  register the FIPS + PIV image you built with Red Hat Image Builder, then run: up
#   check            validate every part of the lab (read-only)
#   urls             where to click: AAP UI, reports, SonarQube, BIG-IP, Windows RDP
#   secrets          show the lab passwords (AAP admin, BIG-IP admin, Windows)
#   run <name>       launch a workflow or job template and wait. Shortcuts: rhel fips windows network
#                    bootstrap reach   e.g.  ./aws/aap-pqc-lab.sh run rhel
#   casc             apply the AAP configuration as code again (after you change casc/vars)
#   myip <a.b.c.d>   allow your laptop's browser (AAP UI, reports, RDP) from this IP
#   ssh <host>       log in: aap (default), tools, rhel10, fips, bigip
#   status           instances and their state
#   stop | start     stop or start every instance (stopped = no compute or PAYG license charges)
#   clean            delete EVERYTHING the lab created in this region, then verify nothing is left
#
# Settings (environment variables, all optional):
#   AWS_REGION / AWS_PROFILE      account and region (default: CLI config, else us-east-1)
#   PQC_STACK=aap-pqc-lab         CloudFormation stack name
#   PQC_ADMIN_CIDR=1.2.3.4/32     where this script runs (default: detected public IP)
#   PQC_RHEL_AMI / PQC_WINDOWS_AMI / PQC_BIGIP_AMI   use these AMIs instead of looking them up
#   PQC_SKIP_BIGIP=1              build without the F5 BIG-IP (network platform); run up again later to add it
#   PQC_AAP_TYPE / PQC_TOOLS_TYPE / PQC_TARGET_TYPE / PQC_WINDOWS_TYPE   other EC2 instance types
#   PQC_GIT_URL / PQC_GIT_BRANCH  repository AAP syncs (default: this clone's origin, main)
#   PQC_ASSUME_YES=1              do not ask before deleting in "clean"
#   PQC_STATE_DIR=~/.aap-pqc-lab  where the lab key, settings and generated passwords are kept
# ---------------------------------------------------------------------------
set -Eeuo pipefail
# Never stop silently: any unexpected failure names the line and command.
# shellcheck disable=SC2154  # rc is assigned inside the trap string
trap 'rc=$?; [ "$BASH_SUBSHELL" -eq 0 ] && case "$BASH_COMMAND" in return*|exit*) false ;; esac && printf "%sERROR:%s stopped at line %s (%s, exit %s). Paste this line when asking for help.\n" "${R:-}" "${O:-}" "$LINENO" "$BASH_COMMAND" "$rc" >&2' ERR

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
STACK="${PQC_STACK:-aap-pqc-lab}"
PROJECT_TAG="aap-pqc-lab"
REDHAT_OWNER=309956199498            # Red Hat's AWS account for official RHEL AMIs
RH_REGISTRY_AUTH='https://sso.redhat.com/auth/realms/rhcc/protocol/redhat-docker-v2/auth?service=docker-registry&client_id=curl&scope=repository:rhel:pull'
WIN_SSM=/aws/service/ami-windows-latest/Windows_Server-2025-English-Full-Base
TOOLS_IP=10.50.1.11; RHEL_IP=10.50.1.12; GREEN_IP=10.50.1.13; WIN_IP=10.50.1.14; BIGIP_IP=10.50.1.20
DEFAULT_GIT=https://github.com/mshaqi/AAP-PQC.git
F5_LISTING=https://aws.amazon.com/marketplace/pp/prodview-lphsy6izllsmq   # F5 BIG-IP Virtual Edition - GOOD (PAYG, 25Mbps)

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; O=$'\e[0m'
[ -t 1 ] || { B=; G=; Y=; R=; D=; O=; }
say()  { printf '%s==>%s %s\n' "$B" "$O" "$*"; }
ok()   { printf '    %sOK%s  %s\n' "$G" "$O" "$*"; }
warn() { printf '    %sWARN%s %s\n' "$Y" "$O" "$*"; }
info() { printf '    ...  %s\n' "$*"; }
die()  { printf '%sERROR:%s %s\n' "$R" "$O" "$*" >&2; exit 1; }

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
if [ -z "$REGION" ] && command -v aws >/dev/null 2>&1; then REGION="$(aws configure get region 2>/dev/null || true)"; fi
REGION="${REGION:-us-east-1}"
STATE_ROOT="${PQC_STATE_DIR:-$HOME/.aap-pqc-lab}"
STATE="$STATE_ROOT/$STACK-$REGION"
KEY_NAME="$STACK-$REGION"
KEY_FILE="$STATE/lab-key.pem"
SSH_CFG="$STATE/ssh_config"
SETTINGS="$STATE/settings.env"
SECRETS="$STATE/secrets.env"

awsr() { aws --region "$REGION" "$@"; }
# shellcheck disable=SC2088  # the ~ is for display only
tildify() { case "$1" in "$HOME"/*) printf '~/%s' "${1#"$HOME"/}" ;; *) printf '%s' "$1" ;; esac; }
mkstate() { mkdir -p "$STATE"; chmod 700 "$STATE_ROOT" "$STATE"; }

need_tools() {
  local t missing=""
  for t in aws ssh scp ssh-keygen tar curl python3; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
  [ -z "$missing" ] || die "missing tools:$missing (AWS CloudShell has all of them)"
  aws --version 2>&1 | grep '^aws-cli/2' >/dev/null || warn "AWS CLI v2 is recommended ($(aws --version 2>&1 | cut -d' ' -f1))"
}

whoami_aws() {
  local who
  who="$(awsr sts get-caller-identity --query Arn --output text 2>&1)" \
    || die "AWS credentials are not working: $who
       CloudShell: reload the page. Laptop: aws configure (or set AWS_PROFILE)."
  ok "AWS identity: $who"
  ok "Region: $REGION   Stack: $STACK"
}

# --- settings and generated secrets ------------------------------------------
save_kv() {  # save_kv <file> <KEY> <value>  (replaces the key, shell-quoted so the file can be sourced)
  local f="$1" k="$2" v="$3" tmp
  tmp="$(mktemp "$f.XXXX")"
  { [ -f "$f" ] && grep -v "^$k=" "$f" || true; printf '%s=%q\n' "$k" "$v"; } > "$tmp"
  chmod 600 "$tmp"; mv "$tmp" "$f"
}

load_settings() {
  [ -f "$SETTINGS" ] || die "the lab is not initialized here. Run: ./aws/aap-pqc-lab.sh init"
  # shellcheck disable=SC1090
  . "$SETTINGS"
  local v
  for v in REGISTRY_USERNAME REGISTRY_PASSWORD AAP_SETUP AAP_MANIFEST; do
    [ -n "${!v:-}" ] || die "$v is missing in $(tildify "$SETTINGS"). Run: ./aws/aap-pqc-lab.sh init"
  done
  GREEN_AMI="${GREEN_AMI:-}"; BROWSER_IP="${BROWSER_IP:-}"
  TPA_API_URL="${TPA_API_URL:-}"; TPA_TOKEN_URL="${TPA_TOKEN_URL:-}"; TPA_CLIENT_ID="${TPA_CLIENT_ID:-}"; TPA_CLIENT_SECRET="${TPA_CLIENT_SECRET:-}"
}

gen_pw() {  # 22 characters: upper, lower and digits guaranteed, no characters that need quoting anywhere
  python3 -c 'import secrets, string
a = string.ascii_letters + string.digits
print("Pq" + "".join(secrets.choice(a) for _ in range(18)) + "7x", end="")'
}

ensure_secrets() {
  mkstate
  local k
  for k in AAP_ADMIN_PASSWORD AAP_DB_PASSWORD WINDOWS_PASSWORD BIGIP_PASSWORD SONAR_PASSWORD; do
    if [ ! -f "$SECRETS" ] || ! grep -q "^$k=" "$SECRETS"; then save_kv "$SECRETS" "$k" "$(gen_pw)"; fi
  done
  # shellcheck disable=SC1090
  . "$SECRETS"
  # SonarQube refuses an admin password without a special character (server PasswordPolicy.java)
  if ! [[ $SONAR_PASSWORD =~ [^a-zA-Z0-9] ]]; then
    SONAR_PASSWORD="$SONAR_PASSWORD-S"; save_kv "$SECRETS" SONAR_PASSWORD "$SONAR_PASSWORD"
  fi
  ok "lab passwords generated and kept in $(tildify "$SECRETS") (chmod 600; show them with: secrets)"
}

git_url() {
  if [ -n "${PQC_GIT_URL:-}" ]; then printf '%s' "$PQC_GIT_URL"; return; fi
  local u
  u="$(git -C "$REPO" remote get-url origin 2>/dev/null || true)"
  case "$u" in
    git@github.com:*) u="https://github.com/${u#git@github.com:}" ;;
    https://*@github.com/*) u="https://github.com/${u#https://*@github.com/}" ;;
  esac
  case "$u" in https://*) printf '%s' "$u" ;; *) printf '%s' "$DEFAULT_GIT" ;; esac
}
git_branch() {
  if [ -n "${PQC_GIT_BRANCH:-}" ]; then printf '%s' "$PQC_GIT_BRANCH"; return; fi
  local b; b="$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
  case "$b" in ""|HEAD) printf main ;; *) printf '%s' "$b" ;; esac
}

check_git_public() {
  local u b
  u="$(git_url)"; b="$(git_branch)"
  if curl -fsS --max-time 15 -o /dev/null "${u%.git}.git/info/refs?service=git-upload-pack"; then
    ok "AAP will sync the project from $u (branch $b)"
  else
    die "AAP cannot read $u without a password.
       Push this folder to GitHub and make the repository public (README: step 1), or set PQC_GIT_URL."
  fi
  if git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1; then
    if [ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] \
       || [ -n "$(git -C "$REPO" log '@{u}..' --oneline 2>/dev/null || true)" ]; then
      warn "this clone has changes that are not pushed; AAP runs what is on GitHub ($b)"
    fi
  fi
}

# --- init ----------------------------------------------------------------------
ask() {  # ask <var> <prompt> [silent]
  local v
  if [ "${3:-}" = silent ]; then read -rsp "  $2: " v; echo; else read -rp "  $2: " v; fi
  printf -v "$1" '%s' "$v"
}

find_one() {  # find_one <glob> : newest match in ~ or the repo folder
  local f
  # shellcheck disable=SC2086
  f="$(ls -1t $HOME/$1 "$REPO"/$1 2>/dev/null | head -1 || true)"
  printf '%s' "$f"
}

valid_setup() {
  [ -f "$1" ] || { warn "not found: $1"; return 1; }
  tar tzf "$1" 2>/dev/null | grep '/inventory-growth$' >/dev/null \
    || { warn "$1 is not the AAP containerized setup (no inventory-growth inside)"; return 1; }
  case "$(basename "$1")" in *-2.7*) ;; *) warn "$(basename "$1") does not look like AAP 2.7; continuing" ;; esac
}

MANIFEST_FIX="open it at https://access.redhat.com/management/subscription_allocations, Subscriptions tab >
       Add Subscriptions > an Ansible Automation Platform subscription, Export Manifest, upload the new .zip.
       No rights to do that? Use no manifest: run init and press Enter at the manifest question; you then
       activate AAP once in its own subscription screen with your Red Hat login"
# The same test AAP's license step makes (awx/main/utils/licensing.py): entitlements under export/entitlements
# in consumer_export.zip, one of them active today and providing product 480 (Ansible Automation Platform).
valid_manifest() {
  MANIFEST_INFO=""
  [ -f "$1" ] || { warn "not found: $1"; return 1; }
  local out
  if out="$(python3 - "$1" 2>&1 <<'PY'
import io, json, re, sys, zipfile
from datetime import datetime, timezone
def when(s):
    return datetime.strptime(re.sub(r"\.\d+", "", s), "%Y-%m-%dT%H:%M:%S%z")
try:
    outer = zipfile.ZipFile(sys.argv[1])
    names = outer.namelist()
    if "consumer_export.zip" not in names or "signature" not in names:
        sys.exit("is not a subscription manifest (no consumer_export.zip and signature inside)")
    inner = zipfile.ZipFile(io.BytesIO(outer.read("consumer_export.zip")))
    subs = [json.loads(inner.read(n)) for n in inner.namelist()
            if n.startswith("export/entitlements") and n.endswith(".json")]
except (zipfile.BadZipFile, ValueError, KeyError, OSError) as e:
    sys.exit("is not a readable subscription manifest (%s)" % e)
if not subs:
    sys.exit("contains no subscriptions (AAP refuses it: \"manifest contains no subscriptions\")")
now, seen = datetime.now(timezone.utc), []
for s in subs:
    p = s.get("pool") or {}
    name = p.get("productName") or "unnamed subscription"
    if not any(str(x.get("productId")) == "480" for x in p.get("providedProducts") or []):
        seen.append(name + " (not Ansible Automation Platform)"); continue
    if p.get("activeSubscription") is False:
        seen.append(name + " (inactive)"); continue
    try:
        start, end = when(s["startDate"]), when(s["endDate"])
    except (KeyError, ValueError):
        start = end = None
    if start and start > now:
        seen.append(name + " (starts " + s["startDate"][:10] + ")"); continue
    if end and end < now:
        seen.append(name + " (expired " + s["endDate"][:10] + ")"); continue
    print("%s, quantity %s%s" % (name, s.get("quantity", "?"), ", ends " + s["endDate"][:10] if end else ""))
    sys.exit(0)
sys.exit("has no active Ansible Automation Platform subscription; it holds: " + "; ".join(seen))
PY
  )"; then MANIFEST_INFO="$out"; return 0; fi
  warn "$(tildify "$1") $out"
  return 1
}

check_manifest() {  # before anything is created: AAP's installer only reads the manifest after 25 minutes
  if stack_live && [ -z "${1:-}" ]; then return 0; fi   # existing lab: AAP keeps its own copy (install_aap checks if it still needs one)
  if [ "$AAP_MANIFEST" = none ]; then
    info "no manifest: after the install you activate AAP once in its subscription screen (up tells you when)"; return 0
  fi
  if valid_manifest "$AAP_MANIFEST"; then ok "manifest: $MANIFEST_INFO"; return 0; fi
  die "the subscription manifest cannot activate AAP. Fix: $MANIFEST_FIX,
       then run ./aws/aap-pqc-lab.sh init (it asks for the new file)"
}

cmd_init() {
  need_tools; whoami_aws; mkstate
  [ -f "$SETTINGS" ] && { # shellcheck disable=SC1090
    . "$SETTINGS"; }
  local ru="${PQC_REGISTRY_USERNAME:-${REGISTRY_USERNAME:-}}" rp="${PQC_REGISTRY_PASSWORD:-${REGISTRY_PASSWORD:-}}"
  local setup="${PQC_AAP_SETUP:-${AAP_SETUP:-}}" man="${PQC_AAP_MANIFEST:-${AAP_MANIFEST:-}}" bip="${PQC_BROWSER_IP:-${BROWSER_IP:-}}" yn
  say "1/4 Red Hat registry service account (pulls the AAP container images)"
  printf '      Create one at https://access.redhat.com/terms-based-registry/ (New Service Account).\n'
  if [ -n "$ru" ] && [ -n "$rp" ]; then ok "registry account: $ru (kept)"
  else
    ask ru "Username (looks like 1234567|aap-pqc)"; ask rp "Token (hidden)" silent
    [ -n "$ru" ] && [ -n "$rp" ] || die "the registry username and token are both required"
  fi
  local code; code="$(curl -s --max-time 20 -o /dev/null -w '%{http_code}' -u "$ru:$rp" "$RH_REGISTRY_AUTH" || true)"
  case "$code" in
    200) ok "registry.redhat.io accepts the service account" ;;
    401|403) die "registry.redhat.io refused the service account (HTTP $code). Check the username and token." ;;
    *) warn "could not test the registry from here (HTTP ${code:-none}); the AAP host tests it again (podman login)" ;;
  esac
  save_kv "$SETTINGS" REGISTRY_USERNAME "$ru"; save_kv "$SETTINGS" REGISTRY_PASSWORD "$rp"

  say "2/4 AAP 2.7 containerized setup (online installer, a few MB)"
  printf '      Download "Ansible Automation Platform 2.7 Containerized Setup" (not the bundle) from\n'
  printf '      https://access.redhat.com/downloads/content/480/ and upload it to CloudShell (Actions > Upload file).\n'
  [ -n "$setup" ] || setup="$(find_one 'ansible-automation-platform-containerized-setup-2.7*.tar.gz')"
  while ! valid_setup "${setup:-/nonexistent}"; do ask setup "Path to ansible-automation-platform-containerized-setup-2.7-*.tar.gz"; done
  ok "setup: $(tildify "$setup") ($(du -h "$setup" | cut -f1))"
  save_kv "$SETTINGS" AAP_SETUP "$(cd "$(dirname "$setup")" && pwd)/$(basename "$setup")"

  say "3/4 Subscription manifest (optional)"
  printf '      https://access.redhat.com/management/subscription_allocations > your allocation > Subscriptions tab >\n'
  printf '      Add Subscriptions > an Ansible Automation Platform subscription > Export Manifest, upload the .zip.\n'
  printf '      Or press Enter for no manifest: after the install you activate AAP once in its own subscription\n'
  printf '      screen with your Red Hat login (no manifest rights needed).\n'
  [ -n "$man" ] || man="$(find_one 'manifest*.zip')"
  while [ "$man" != none ]; do
    if [ -n "$man" ] && valid_manifest "$man"; then break; fi
    if [ -n "$man" ] && [ -f "$man" ]; then printf '      Fix: %s\n' "$MANIFEST_FIX"; fi
    ask man "Path to the manifest .zip (Enter: no manifest)"
    [ -n "$man" ] || man=none
  done
  if [ "$man" = none ]; then
    ok "no manifest: you activate AAP with your Red Hat login after the install"
    save_kv "$SETTINGS" AAP_MANIFEST none
  else
    ok "manifest: $(tildify "$man") ($MANIFEST_INFO)"
    save_kv "$SETTINGS" AAP_MANIFEST "$(cd "$(dirname "$man")" && pwd)/$(basename "$man")"
  fi

  say "4/4 Your laptop's public IP (for the AAP UI, reports and RDP in your browser)"
  printf '      Open https://checkip.amazonaws.com on your laptop. Press Enter to skip (set it later with: myip).\n'
  [ -n "$bip" ] || ask bip "Laptop public IP"
  bip="${bip%/32}"
  if [ -n "$bip" ]; then
    grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' <<<"$bip" || die "not an IPv4 address: $bip"
    save_kv "$SETTINGS" BROWSER_IP "$bip"; ok "browser access from $bip/32"
  else warn "no laptop IP yet: only this shell can reach the lab"; fi

  if [ -z "${TPA_API_URL:-}" ] && [ -z "${PQC_TPA_API_URL:-}" ]; then
    read -rp "  Optional: upload CBOMs to a Red Hat Trusted Profile Analyzer you run (RHTPA API)? [y/N] " yn
    if [ "$yn" = y ] || [ "$yn" = Y ]; then
      local a t c s
      ask a "TPA API URL (https://.../)"; ask t "OIDC token URL"; ask c "OIDC client ID"; ask s "OIDC client secret (hidden)" silent
      save_kv "$SETTINGS" TPA_API_URL "$a"; save_kv "$SETTINGS" TPA_TOKEN_URL "$t"
      save_kv "$SETTINGS" TPA_CLIENT_ID "$c"; save_kv "$SETTINGS" TPA_CLIENT_SECRET "$s"
    fi
  fi
  for yn in API_URL TOKEN_URL CLIENT_ID CLIENT_SECRET; do
    local ev="PQC_TPA_$yn"; [ -n "${!ev:-}" ] && save_kv "$SETTINGS" "TPA_$yn" "${!ev}"
  done
  ensure_secrets
  printf '\n%sInitialized.%s Settings: %s   AWS account: %s\n' "$G$B" "$O" "$(tildify "$SETTINGS")" \
    "$(awsr sts get-caller-identity --query Account --output text)"
  printf '  Share your Image Builder green image with that AWS account number (docs/GREEN-IMAGE.md).\n'
  printf '  Next: %s./aws/aap-pqc-lab.sh up%s\n' "$B" "$O"
}

# --- AMIs ------------------------------------------------------------------------
stack_out() {
  awsr cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text 2>/dev/null || true
}
stack_param() {
  awsr cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue" --output text 2>/dev/null || true
}
stack_status() {
  awsr cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true
}
stack_live() { case "$(stack_status)" in ""|ROLLBACK_COMPLETE|DELETE_COMPLETE) return 1 ;; *) return 0 ;; esac; }

find_rhel_ami() {  # find_rhel_ami <major> <minor> : newest Red Hat PAYG (Hourly2) x86_64 image of that minor
  # Release images are named RHEL-10.3.0_HVM_GA-<date>-x86_64-0-Hourly2-GP3, later refreshes RHEL-10.3.0_HVM-<date>-...;
  # beta images (_HVM_BETA-) are skipped.
  awsr ec2 describe-images --owners "$REDHAT_OWNER" \
    --filters "Name=name,Values=RHEL-$1.$2.*_HVM*Hourly2*" "Name=architecture,Values=x86_64" "Name=state,Values=available" \
    --query 'Images[].[CreationDate,ImageId,Name]' --output text \
    | { grep -vi beta || true; } | sort | tail -n 1 | cut -f2-
}

rhel_newest() {  # the newest RHEL 10 pay-as-you-go image names in this region (for the error message)
  awsr ec2 describe-images --owners "$REDHAT_OWNER" \
    --filters "Name=name,Values=RHEL-10.*_HVM*Hourly2*" "Name=architecture,Values=x86_64" "Name=state,Values=available" \
    --query 'Images[].Name' --output text 2>/dev/null | tr '\t' '\n' | { grep -vi beta || true; } | sort -V | tail -n 2 | tr '\n' ' ' || true
}

bigip_candidates() {  # bigip_candidates [PAYG|BYOL] : F5 BIG-IP VE x86_64 images, 17.5.1 or later: <product>\t<ami>\t<name>
  # Names look like "F5 BIGIP-17.5.1.2-0.0.5 PAYG-Best Plus 25Mbps-250916015527" (one Marketplace product per bundle
  # and throughput). Order: 25Mbps products first (BEST, GOOD, BETTER: the usual lab subscriptions), then the
  # others; newest release first in each product. The Marketplace subscription decides which one launches.
  awsr ec2 describe-images --owners aws-marketplace \
    --filters "Name=name,Values=F5 BIGIP-*${1:-PAYG}*" "Name=architecture,Values=x86_64" "Name=state,Values=available" \
    --query 'Images[].[CreationDate,ImageId,Name,ProductCodes[0].ProductCodeId]' --output text \
    | python3 -c '
import re, sys
rows = []
for line in sys.stdin:
    p = line.rstrip("\n").split("\t")
    if len(p) < 3:
        continue
    m = re.match(r"F5 BIGIP-(\d+(?:\.\d+){2,3})-\S+ (.+)", p[2])
    if not m:
        continue
    v = tuple(int(x) for x in m.group(1).split("."))
    if v < (17, 5, 1):
        continue
    label = re.sub(r"-\d{9,}.*$", "", m.group(2))
    code = p[3] if len(p) > 3 and p[3] not in ("", "None") else label.replace(" ", "_")
    n = label.lower()
    bundle = next((i for i, b in enumerate(("payg-best 25", "payg-good 25", "payg-better 25")) if n.startswith(b)), 9)
    rows.append(((bundle, 0 if "25mbps" in n else 1, label, code), tuple(-x for x in v), [-ord(c) for c in p[0]], p[1], p[2]))
rows.sort()
for r in rows:
    print("%s\t%s\t%s" % (r[0][3], r[3], r[4]))'
}

f5_licenses() {  # what AWS License Manager says this account got from the Marketplace for F5: name, status, end
  aws --region us-east-1 license-manager list-received-licenses \
    --query "Licenses[?contains(ProductName,'F5') || contains(ProductName,'BIG-IP')].[ProductName,Status,Validity.End]" --output text 2>/dev/null \
    | python3 -c '
import datetime, sys
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
for line in sys.stdin:
    p = line.rstrip("\n").split("\t")
    if len(p) < 2 or not p[0] or p[0] == "None":
        continue
    end = p[2] if len(p) > 2 and p[2] != "None" else ""
    print("%s: %s%s" % (p[0], "EXPIRED" if end and end[:19] < now else p[1], ", ends " + end[:10] if end else ""))' || true
}

root_device() { awsr ec2 describe-images --image-ids "$1" --query 'Images[0].RootDeviceName' --output text; }

pick_amis() {
  local row
  if stack_live; then
    RHEL_AMI="$(stack_param RhelAmiId)"; WIN_AMI="$(stack_param WindowsAmiId)"; BIGIP_AMI="$(stack_param BigIpAmiId)"
    RHEL_ROOT="$(stack_param RhelRootDevice)"
    ok "existing lab: keeping its AMIs (a new AMI would rebuild the instances)"
    bigip_deployed || BIGIP_AMI="${PQC_BIGIP_AMI:-}"   # no BIG-IP yet: check_marketplace picks one to add
  else
    if [ -n "${PQC_RHEL_AMI:-}" ]; then RHEL_AMI="$PQC_RHEL_AMI"
    else
      row="$(find_rhel_ami 10 3)"
      [ -n "$row" ] || die "no RHEL 10.3 pay-as-you-go AMI in $REGION (newest RHEL 10 here: $(rhel_newest)).
       Try another region (switch the console region, open CloudShell there), or set PQC_RHEL_AMI=ami-..."
      RHEL_AMI="$(printf '%s' "$row" | cut -f1)"; ok "RHEL AMI: $RHEL_AMI  $(printf '%s' "$row" | cut -f2)"
    fi
    if [ -n "${PQC_WINDOWS_AMI:-}" ]; then WIN_AMI="$PQC_WINDOWS_AMI"
    else
      WIN_AMI="$(awsr ssm get-parameter --name "$WIN_SSM" --query Parameter.Value --output text 2>/dev/null || true)"
      [ -n "$WIN_AMI" ] || die "could not read $WIN_SSM. Set PQC_WINDOWS_AMI=ami-..."
      ok "Windows AMI: $WIN_AMI  (latest Windows Server 2025 English Full Base)"
    fi
    BIGIP_AMI="${PQC_BIGIP_AMI:-}"   # empty: check_marketplace picks a 17.5.1+ image this account is subscribed to
    RHEL_ROOT="$(root_device "$RHEL_AMI")"
  fi
  GREEN_ROOT=/dev/sda1
  if [ -n "$GREEN_AMI" ]; then
    GREEN_ROOT="$(root_device "$GREEN_AMI" 2>/dev/null || true)"
    [ -n "$GREEN_ROOT" ] && [ "$GREEN_ROOT" != None ] || die "green AMI $GREEN_AMI is not visible in $REGION (run: green-ami <ami-id> again)"
    ok "green FIPS + PIV AMI: $GREEN_AMI"
  else
    warn "no green FIPS + PIV image yet: the lab is built without it (docs/GREEN-IMAGE.md, then: green-ami <ami-id>)"
  fi
}

DRY_SUBNET=""
dry_subnet() {  # test launches need a subnet when the account has no default VPC (sandbox accounts often don't)
  local def
  def="$(awsr ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text 2>/dev/null || true)"
  if [ -z "$def" ] || [ "$def" = None ]; then
    DRY_SUBNET="$(awsr ec2 describe-subnets --query 'Subnets[0].SubnetId' --output text 2>/dev/null || true)"
    [ "$DRY_SUBNET" = None ] && DRY_SUBNET=""
  fi
  return 0
}

mp_dry_run() {  # mp_dry_run <ami> <type> -> ok | optin | type | denied:<reason> | other:<first error line>  (nothing is launched)
  local out net=()
  [ -n "$DRY_SUBNET" ] && net=(--subnet-id "$DRY_SUBNET")
  out="$(awsr ec2 run-instances --dry-run --image-id "$1" --instance-type "$2" --count 1 "${net[@]}" 2>&1 || true)"
  case "$out" in
    *DryRunOperation*) echo ok ;;
    *OptInRequired*) echo optin ;;
    *Unsupported*|*InvalidParameterCombination*) echo type ;;
    *UnauthorizedOperation*) echo "denied:${out%%$'\n'*}" ;;
    *) echo "other:${out%%$'\n'*}" ;;
  esac
}

lab_types() {  # label, AMI and instance type of every lab machine besides the BIG-IP
  printf 'AAP-host %s %s\ntools-server %s %s\nrhel10 %s %s\nwin2025 %s %s\n' \
    "$RHEL_AMI" "${PQC_AAP_TYPE:-r6i.xlarge}" "$RHEL_AMI" "${PQC_TOOLS_TYPE:-m6i.xlarge}" \
    "$RHEL_AMI" "${PQC_TARGET_TYPE:-t3.medium}" "$WIN_AMI" "${PQC_WINDOWS_TYPE:-t3.large}"
}

check_instance_types() {  # sandbox accounts can restrict instance types or launches; find out before building
  local label ami type r bad="" unknown=""
  stack_live && return 0
  while read -r label ami type; do
    r="$(mp_dry_run "$ami" "$type")"
    case "$r" in
      ok) ;;
      type) bad="$bad
       $label: $type is not offered with this image in $REGION" ;;
      denied:*) bad="$bad
       $label: $type refused: ${r#denied:}" ;;
      optin) bad="$bad
       $label: the image needs a Marketplace subscription" ;;
      *) unknown="$unknown $label" ;;
    esac
  done < <(lab_types)
  [ -z "$bad" ] || die "this account cannot launch every lab machine:$bad
       Ask the account owner to allow it, or pick other types, e.g. PQC_AAP_TYPE=m6i.2xlarge ./aws/aap-pqc-lab.sh plan"
  [ -z "$unknown" ] && ok "instance types allowed: AAP ${PQC_AAP_TYPE:-r6i.xlarge}, tools ${PQC_TOOLS_TYPE:-m6i.xlarge}, rhel10 ${PQC_TARGET_TYPE:-t3.medium}, Windows ${PQC_WINDOWS_TYPE:-t3.large}"
  [ -z "$unknown" ] || warn "could not test the instance types for:$unknown (the stack shows any problem)"
}

check_marketplace() {  # choose the BIG-IP image: 17.5.1+ that this account's Marketplace subscription can launch
  local rows p a t r name closed=" " tested=0 optin=0 notype=0 other="" denied="" held byol="" acct
  if [ "${PQC_SKIP_BIGIP:-}" = 1 ]; then
    BIGIP_AMI=""; BIGIP_TYPE=m5.xlarge
    warn "PQC_SKIP_BIGIP=1: building without the F5 BIG-IP (network platform). Run up again without it to add it later."
    return 0
  fi
  if stack_live && bigip_deployed; then BIGIP_TYPE="$(stack_param BigIpInstanceType)"; return 0; fi   # keep the existing one
  stack_live && info "adding the F5 BIG-IP to the running lab; the other machines stay as they are"
  if [ -n "$BIGIP_AMI" ]; then rows="PQC_BIGIP_AMI"$'\t'"$BIGIP_AMI"$'\t'"(PQC_BIGIP_AMI)"
  else
    rows="$(bigip_candidates)"
    [ -n "$rows" ] || die "no F5 BIG-IP pay-as-you-go image with 17.5.1 or later in $REGION. Set PQC_BIGIP_AMI=ami-..."
    info "testing which of the $(printf '%s\n' "$rows" | cut -f1 | sort -u | wc -l | tr -d ' ') F5 pay-as-you-go products this account can launch (up to a minute, nothing starts)"
  fi
  while IFS=$'\t' read -r p a name; do
    case "$closed" in *" $p "*) continue ;; esac      # no subscription: other releases of this product need the same one
    tested=$((tested + 1))
    for t in m5.xlarge m6i.xlarge c5.xlarge; do
      r="$(mp_dry_run "$a" "$t" </dev/null)"
      case "$r" in
        ok) BIGIP_AMI="$a"; BIGIP_TYPE="$t"; ok "F5 BIG-IP AMI: $a  $name"
            ok "F5 Marketplace subscription active (instance type $t)"; return 0 ;;
        optin) optin=$((optin + 1)); closed="$closed$p "; break ;;
        type) notype=$((notype + 1)) ;;
        denied:*) [ -n "$denied" ] || denied="$t: ${r#denied:}" ;;
        *) [ -n "$other" ] || other="$a $t ${r#other:}"; break ;;
      esac
    done
  done <<<"$rows"
  [ -n "$denied" ] && die "this account may not launch the F5 BIG-IP ($denied).
       Use an account that allows it, or build without the network platform: PQC_SKIP_BIGIP=1 ./aws/aap-pqc-lab.sh up"
  if [ "$optin" = 0 ] && [ -n "$other" ]; then   # the dry run itself failed (permissions, throttling): fall back to the first image
    BIGIP_AMI="$(printf '%s\n' "$rows" | head -n 1 | cut -f2)"; BIGIP_TYPE=m5.xlarge
    warn "could not dry-run the BIG-IP here ($other); using $BIGIP_AMI on $BIGIP_TYPE.
       If the launch fails, set PQC_BIGIP_AMI to the AMI ID your F5 subscription shows."
    return 0
  fi
  if [ "$optin" -gt 0 ]; then
    acct="$(awsr sts get-caller-identity --query Account --output text 2>/dev/null || echo 'this one')"
    held="$(f5_licenses | sed 's/^/         - /')"
    if [ -n "$held" ]; then held=$'\n'"$held"; else held=" none"; fi
    while IFS=$'\t' read -r p a name; do   # a bring-your-own-license subscription also looks like "I have F5"
      [ -n "$a" ] || continue
      case "$closed" in *" $p "*) continue ;; esac
      closed="$closed$p "
      if [ "$(mp_dry_run "$a" m5.xlarge </dev/null)" = ok ]; then byol="$name"; break; fi
    done <<<"$(bigip_candidates BYOL)"
    die "AWS account $acct has no active F5 BIG-IP pay-as-you-go subscription ($tested products tested, all need one).
       F5 licenses AWS lists for this account:$held${byol:+
       It can launch the bring-your-own-license image ($byol), but that one
       needs a license key from F5. This lab uses the pay-as-you-go product, which licenses itself.}
       To fix it, signed in to the AWS console as account $acct:
         1. open $F5_LISTING
            (F5 BIG-IP Virtual Edition - GOOD, PAYG, 25Mbps: enough for this lab; BETTER and BEST work too)
         2. View purchase options > Subscribe. Do not launch it there.
         3. wait until AWS Marketplace > Manage subscriptions shows it (1-5 min), then: ./aws/aap-pqc-lab.sh plan
       If AWS refuses the subscription, the owner of this account has to allow it (aws-marketplace:Subscribe).
       Everything except the network platform works without it."
  fi
  die "no F5 BIG-IP 17.5.1+ image here runs on m5.xlarge, m6i.xlarge or c5.xlarge in $REGION ($notype refused). Set PQC_BIGIP_AMI to another image."
}

check_quota() {  # the lab needs 16 vCPUs (18 with the green image) of "Running On-Demand Standard" instances
  local need=16 q
  [ -n "$GREEN_AMI" ] && need=18
  [ -n "$BIGIP_AMI" ] || need=$((need - 4))
  if stack_live; then { [ -n "$BIGIP_AMI" ] && ! bigip_deployed; } || return 0; fi   # only a new machine needs quota
  q="$(awsr service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --query Quota.Value --output text 2>/dev/null || true)"
  case "$q" in
    ''|None) warn "could not read the EC2 vCPU quota (L-1216C47A); the lab needs $need vCPUs of On-Demand Standard instances"; return 0 ;;
  esac
  q="${q%%.*}"
  [ "$q" -ge "$need" ] || die "the EC2 quota 'Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances' is $q vCPUs in $REGION;
       the lab needs $need. Service Quotas > Amazon EC2 > that quota > Request increase (ask for 32), then run up again."
  ok "EC2 On-Demand Standard vCPU quota: $q (the lab needs $need, plus anything already running in $REGION)"
}

# --- key pair, admin IP, stack ---------------------------------------------------
ensure_key_pair() {
  mkstate
  if [ -f "$KEY_FILE" ]; then
    ssh-keygen -y -f "$KEY_FILE" >/dev/null 2>&1 || die "the lab key $(tildify "$KEY_FILE") is damaged"
    if ! awsr ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
      awsr ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://$KEY_FILE.pub" \
        --tag-specifications "ResourceType=key-pair,Tags=[{Key=Project,Value=$PROJECT_TAG}]" >/dev/null
    fi
    ok "key pair: $KEY_NAME (private key: $(tildify "$KEY_FILE"))"; return
  fi
  if awsr ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
    stack_live && die "the lab exists but its private key is not on this machine, so nobody can log in.
       Copy the key to $(tildify "$KEY_FILE") (chmod 600), or rebuild: clean, then up."
    awsr ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null
  fi
  # RSA 3072 in PEM: accepted by AAP credentials, by the FIPS host and by EC2 for Windows.
  ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -C "$KEY_NAME" -f "$KEY_FILE"
  chmod 600 "$KEY_FILE"
  awsr ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://$KEY_FILE.pub" \
    --tag-specifications "ResourceType=key-pair,Tags=[{Key=Project,Value=$PROJECT_TAG}]" >/dev/null \
    || die "could not import key pair $KEY_NAME"
  ok "key pair: $KEY_NAME (RSA 3072, made here; private key: $(tildify "$KEY_FILE"))"
}

admin_cidr() {
  if [ -n "${PQC_ADMIN_CIDR:-}" ]; then ADMIN_CIDR="$PQC_ADMIN_CIDR"
  else
    local ip; ip="$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')" \
      || die "could not detect this shell's public IP. Set PQC_ADMIN_CIDR=x.x.x.x/32"
    ADMIN_CIDR="$ip/32"
  fi
}

deploy_stack() {  # deploy_stack [reason]
  local status
  status="$(stack_status)"
  case "$status" in
    ROLLBACK_COMPLETE)
      warn "an earlier attempt failed and rolled back; removing it first"
      awsr cloudformation describe-stack-events --stack-name "$STACK" \
        --query "StackEvents[?ResourceStatus=='CREATE_FAILED'].[LogicalResourceId,ResourceStatusReason]" --output text \
        | head -5 | sed 's/^/           /' || true
      awsr cloudformation delete-stack --stack-name "$STACK"
      awsr cloudformation wait stack-delete-complete --stack-name "$STACK" ;;
    ""|CREATE_COMPLETE|UPDATE_COMPLETE|UPDATE_ROLLBACK_COMPLETE) ;;
    *) die "stack $STACK is $status. Wait for it to finish (CloudFormation console), then run up again." ;;
  esac
  local TYPE_PARAMS=()
  [ -n "${PQC_AAP_TYPE:-}" ] && TYPE_PARAMS+=("AapInstanceType=$PQC_AAP_TYPE")
  [ -n "${PQC_TOOLS_TYPE:-}" ] && TYPE_PARAMS+=("ToolsInstanceType=$PQC_TOOLS_TYPE")
  [ -n "${PQC_TARGET_TYPE:-}" ] && TYPE_PARAMS+=("TargetInstanceType=$PQC_TARGET_TYPE")
  [ -n "${PQC_WINDOWS_TYPE:-}" ] && TYPE_PARAMS+=("WindowsInstanceType=$PQC_WINDOWS_TYPE")
  say "${1:-Creating or updating the lab stack (VPC, 5-6 instances). First time about 6 minutes...}"
  awsr cloudformation deploy --stack-name "$STACK" --template-file "$HERE/aap-pqc-lab.yaml" \
    --no-fail-on-empty-changeset --tags "Project=$PROJECT_TAG" \
    --parameter-overrides \
      "KeyName=$KEY_NAME" "AdminCidr=$ADMIN_CIDR" "BrowserCidr=${BROWSER_IP:+$BROWSER_IP/32}" \
      "RhelAmiId=$RHEL_AMI" "RhelRootDevice=$RHEL_ROOT" "GreenAmiId=$GREEN_AMI" "GreenRootDevice=$GREEN_ROOT" \
      "WindowsAmiId=$WIN_AMI" "BigIpAmiId=$BIGIP_AMI" "BigIpInstanceType=$BIGIP_TYPE" \
      "WindowsPassword=$WINDOWS_PASSWORD" "${TYPE_PARAMS[@]}" >/dev/null \
    || { awsr cloudformation describe-stack-events --stack-name "$STACK" \
           --query "StackEvents[?contains(ResourceStatus,'_FAILED')].[LogicalResourceId,ResourceStatusReason]" --output text 2>/dev/null \
           | head -4 | cut -c1-400 | sed 's/^/           /' || true
         die "stack deploy failed (newest reasons above). A lab that was already running is unchanged."; }
  ok "stack $STACK: $(stack_status)"
}

sync_admin_cidr() {  # this shell's IP changes between CloudShell sessions; follow it
  admin_cidr
  local cur; cur="$(stack_param AdminCidr)"
  [ "$cur" = "$ADMIN_CIDR" ] && return 0
  warn "this shell's public IP changed ($cur -> $ADMIN_CIDR); updating the security group (about 30 s)"
  awsr cloudformation deploy --stack-name "$STACK" --template-file "$HERE/aap-pqc-lab.yaml" \
    --no-fail-on-empty-changeset --parameter-overrides "AdminCidr=$ADMIN_CIDR" >/dev/null \
    || die "could not update AdminCidr on $STACK"
  ok "lab reachable from $ADMIN_CIDR"
}

# --- SSH -----------------------------------------------------------------------
write_ssh_config() {
  local aap_ip; aap_ip="$(stack_out AapPublicIp)"
  [ -n "$aap_ip" ] && [ "$aap_ip" != None ] || die "the stack has no AapPublicIp output"
  mkstate
  {
    printf '# Generated by aap-pqc-lab.sh for %s in %s\n' "$STACK" "$REGION"
    printf 'Host *\n  IdentityFile "%s"\n  IdentitiesOnly yes\n  StrictHostKeyChecking accept-new\n' "$KEY_FILE"
    printf '  UserKnownHostsFile "%s/known_hosts"\n  ServerAliveInterval 30\n  ConnectTimeout 15\n  LogLevel ERROR\n\n' "$STATE"
    printf 'Host pqc-aap\n  HostName %s\n  User aap\n\n' "$aap_ip"
    printf 'Host pqc-aap-ec2\n  HostName %s\n  User ec2-user\n\n' "$aap_ip"
    printf 'Host pqc-tools\n  HostName %s\n  User ec2-user\n  ProxyJump pqc-aap-ec2\n\n' "$TOOLS_IP"
    printf 'Host pqc-rhel10\n  HostName %s\n  User ec2-user\n  ProxyJump pqc-aap-ec2\n\n' "$RHEL_IP"
    printf 'Host pqc-fips\n  HostName %s\n  User ec2-user\n  ProxyJump pqc-aap-ec2\n\n' "$GREEN_IP"
    printf 'Host pqc-bigip\n  HostName %s\n  User admin\n  ProxyJump pqc-aap-ec2\n' "$BIGIP_IP"
  } > "$SSH_CFG"
}
sshc() { ssh -F "$SSH_CFG" "$@"; }
scpc() { scp -q -F "$SSH_CFG" "$@"; }

wait_ssh() {  # wait_ssh <alias> <label> [minutes]
  local i n=$(( ${3:-6} * 6 ))
  for i in $(seq 1 "$n"); do
    if sshc -o BatchMode=yes "$1" true 2>/dev/null; then ok "$2 answers on SSH"; return 0; fi
    sleep 10
  done
  die "$2 did not answer on SSH within ${3:-6} minutes (./aws/aap-pqc-lab.sh status)"
}

wait_first_boot() {  # wait_first_boot <alias> <label>
  info "$2: waiting for first boot to finish"
  if ! sshc -o BatchMode=yes "$1" 'sudo cloud-init status --wait >/dev/null 2>&1; test -f /var/lib/aap-pqc-ready'; then
    sshc "$1" 'sudo tail -n 25 /var/log/cloud-init-output.log' || true
    die "$2: first-boot setup failed (log above)"
  fi
  ok "$2: first boot finished ($(sshc "$1" 'cat /etc/redhat-release' 2>/dev/null))"
}

wait_port_from_aap() {  # wait_port_from_aap <url> <label> <minutes>
  local i code n=$(( $3 * 4 ))
  for i in $(seq 1 "$n"); do
    code="$(sshc pqc-aap-ec2 "curl -ks -o /dev/null -w '%{http_code}' --max-time 10 '$1'" 2>/dev/null || true)"
    case "$code" in 2*|3*|401|403|404|405) ok "$2 answers from the AAP host ($1, HTTP $code)"; return 0 ;; esac
    [ $((i % 8)) -eq 0 ] && info "$2: still waiting ($((i / 4)) min)"
    sleep 15
  done
  die "$2 did not answer at $1 within $3 minutes"
}

bigip_deployed() { local a; a="$(stack_param BigIpAmiId)"; [ -n "$a" ] && [ "$a" != None ]; }

bigip_rest() {  # bigip_rest <user:password> <path> [curl config lines...] : iControl REST, run on the AAP host.
  # Credentials and request bodies go to curl on stdin (--config -), never on a command line.
  local cred="$1" path="$2" line; shift 2
  {
    printf 'user = "%s"\n' "$cred"
    for line in "$@"; do printf '%s\n' "$line"; done
  } | sshc pqc-aap-ec2 "curl -ks --max-time 15 --config - https://$BIGIP_IP:8443/mgmt/tm/$path" 2>/dev/null || true
}
bigip_code() { bigip_rest "$1" sys/version 'output = "/dev/null"' 'write-out = "%{http_code}"'; }

ensure_bigip_admin() {
  # BIG-IP VE pay-as-you-go images start with the EC2 instance ID as the admin password, and the lab key
  # works for 'admin' over SSH (tmsh shell). Set the lab password once (REST first, SSH as the fallback),
  # then wait until licensing and provisioning are done (sys ready).
  local i out iid
  if [ "$(bigip_code "admin:$BIGIP_PASSWORD")" = 200 ]; then
    ok "BIG-IP admin password already set"
  else
    iid="$(stack_out BigIpInstanceId)"
    for i in $(seq 1 30); do
      out="$(bigip_rest "admin:$iid" auth/user/admin 'request = "PATCH"' 'header = "Content-Type: application/json"' \
               "data = \"{\\\"password\\\":\\\"$BIGIP_PASSWORD\\\"}\"")"
      [ "$(bigip_code "admin:$BIGIP_PASSWORD")" = 200 ] && break
      # fallback documented by F5: SSH with the key pair as admin, then tmsh "modify auth user admin password"
      out="$(sshc -o BatchMode=yes pqc-bigip "modify auth user admin password $BIGIP_PASSWORD" 2>&1 || true)"
      [ "$(bigip_code "admin:$BIGIP_PASSWORD")" = 200 ] && break
      [ $((i % 4)) -eq 0 ] && say "  waiting for the BIG-IP first boot to finish (${out%%$'\n'*})"
      sleep 20
    done
    [ "$(bigip_code "admin:$BIGIP_PASSWORD")" = 200 ] || die "could not set the BIG-IP admin password (${out%%$'\n'*}).
       EC2 > aap-pqc-bigip > Actions > Monitor > Get system log shows the boot; then run up again."
    bigip_rest "admin:$BIGIP_PASSWORD" sys/global-settings 'request = "PATCH"' 'header = "Content-Type: application/json"' \
      'data = "{\"guiSetup\":\"disabled\"}"' >/dev/null
    bigip_rest "admin:$BIGIP_PASSWORD" sys/config 'header = "Content-Type: application/json"' 'data = "{\"command\":\"save\"}"' >/dev/null
    ok "BIG-IP admin password set (user admin; ./aws/aap-pqc-lab.sh secrets shows it)"
  fi
  for i in $(seq 1 40); do
    out="$(bigip_rest "admin:$BIGIP_PASSWORD" sys/ready)"
    if grep -Eq '"description" *: *"yes"' <<<"$out" && ! grep -Eq '"description" *: *"no"' <<<"$out"; then
      ok "BIG-IP ready (config, license, provisioning)"; return 0
    fi
    sleep 15
  done
  warn "BIG-IP not ready yet (pay-as-you-go licensing can take a few more minutes); the bootstrap checks again"
}

# --- AAP install and configuration ----------------------------------------------
install_aap() {
  local st
  st="$(sshc pqc-aap 'pqc/aap-install.sh status 2>/dev/null | head -1' 2>/dev/null || true)"
  if [ "$st" = DONE ] && sshc pqc-aap "curl -ksf --max-time 10 https://aap.pqc.lab/api/gateway/v1/ping/ >/dev/null"; then
    ok "AAP 2.7 is already installed and answering"; return 0
  fi
  [ "$st" = RUNNING ] || check_manifest now
  say "Installing Ansible Automation Platform 2.7 (containerized, growth topology). 25-40 minutes..."
  sshc pqc-aap 'mkdir -p ~/pqc && chmod 700 ~/pqc'
  scpc "$HERE/remote/aap-install.sh" "$HERE/remote/aap-casc.sh" pqc-aap:pqc/
  if [ "$st" != RUNNING ]; then
    info "uploading the setup tarball and the manifest"
    scpc "$AAP_SETUP" pqc-aap:pqc/setup.tar.gz
    if [ "$AAP_MANIFEST" = none ]; then sshc pqc-aap 'rm -f ~/pqc/manifest.zip'
    else scpc "$AAP_MANIFEST" pqc-aap:pqc/manifest.zip; fi
    printf 'REGISTRY_USERNAME=%q\nREGISTRY_PASSWORD=%q\nAAP_ADMIN_PASSWORD=%q\nAAP_DB_PASSWORD=%q\n' \
      "$REGISTRY_USERNAME" "$REGISTRY_PASSWORD" "$AAP_ADMIN_PASSWORD" "$AAP_DB_PASSWORD" \
      | sshc pqc-aap 'umask 077; cat > ~/pqc/install.env'
    sshc pqc-aap 'chmod +x ~/pqc/*.sh && ~/pqc/aap-install.sh prepare' | sed 's/^/    /' \
      || die "the installer inventory could not be prepared (message above)"
    sshc pqc-aap 'pqc/aap-install.sh start' >/dev/null || die "could not start the AAP installer on the AAP host"
  fi
  local i last="" line start; start=$(date +%s)
  for i in $(seq 1 360); do
    sleep 15
    st="$(sshc pqc-aap 'pqc/aap-install.sh status' 2>/dev/null || true)"
    case "${st%%$'\n'*}" in
      DONE) ok "AAP installed in $(( ($(date +%s) - start) / 60 )) min"; break ;;
      FAILED) printf '%s\n' "$st" | tail -n 25 | sed 's/^/    /'
              die "the AAP installer failed (log above; full log: ./aws/aap-pqc-lab.sh ssh, then less ~/pqc/install.log).
       Fix the cause, then run up again: the installer is safe to rerun." ;;
    esac
    line="$(sshc pqc-aap "grep -E '^TASK \\[' ~/pqc/install.log | tail -1 | cut -c1-110" 2>/dev/null || true)"
    if [ -n "$line" ] && [ "$line" != "$last" ] && [ $((i % 4)) -eq 0 ]; then
      info "$(( ($(date +%s) - start) / 60 )) min  $line"; last="$line"
    fi
  done
  [ "${st%%$'\n'*}" = DONE ] || die "the AAP install is still running after 90 minutes (./aws/aap-pqc-lab.sh ssh; tail -f ~/pqc/install.log)"
  sshc pqc-aap "curl -ksf --max-time 20 https://aap.pqc.lab/api/gateway/v1/ping/ >/dev/null" \
    || die "AAP installed, but the gateway does not answer yet. Wait 2 minutes and run up again."
  ok "platform gateway answers at https://aap.pqc.lab"
}

ensure_job_network() {  # podman 6 on RHEL 10.3 has no slirp4netns, the controller's job network (aap-install.sh fix-job-network)
  local out i
  scpc "$HERE/remote/aap-install.sh" "$HERE/remote/aap-casc.sh" pqc-aap:pqc/
  out="$(sshc pqc-aap 'chmod +x ~/pqc/*.sh && ~/pqc/aap-install.sh fix-job-network' 2>&1)" \
    || die "could not set the job container network on the AAP host:
$(printf '%s\n' "$out" | tail -5 | sed 's/^/       /')"
  case "$out" in
    *UNCHANGED*) ok "job containers: no slirp4netns in the controller settings" ;;
    *RESTARTED*)
      ok "job containers: slirp4netns replaced by pasta in the controller settings (podman 6); controller restarted"
      for i in $(seq 1 36); do
        sshc pqc-aap ". ~/pqc/install.env; curl -ksf --max-time 10 -u admin:\$AAP_ADMIN_PASSWORD https://aap.pqc.lab/api/controller/v2/settings/jobs/ | jq -e '[.DEFAULT_CONTAINER_RUN_OPTIONS[] | select(test(\"slirp4netns\"))] | length == 0' >/dev/null" 2>/dev/null \
          && { ok "controller answers again with the new job settings"; return 0; }
        sleep 5
      done
      die "the controller did not come back within 3 minutes after the restart (./aws/aap-pqc-lab.sh ssh, then: podman ps)" ;;
    *) die "unexpected answer from the AAP host: $out" ;;
  esac
}

aap_subscription() {  # prints the active subscription name, nothing when AAP has none
  sshc pqc-aap ". ~/pqc/install.env; curl -ks --max-time 20 -u admin:\$AAP_ADMIN_PASSWORD https://aap.pqc.lab/api/controller/v2/config/ | jq -r 'if .license_info.valid_key == true then (.license_info.subscription_name // \"active\") else empty end'" 2>/dev/null || true
}

ensure_aap_subscription() {  # job templates cannot run until AAP has a subscription
  local sub; sub="$(aap_subscription)"
  if [ -n "$sub" ]; then ok "AAP subscription: $sub"; return 0; fi
  printf '\n%s%sACTION NEEDED:%s AAP is installed and needs its subscription, once, in its own screen:\n' "$Y" "$B" "$O"
  printf '  1. On your laptop open https://%s/ (accept the self-signed certificate) and log in as admin\n' "$(stack_out AapPublicIp)"
  printf '     (password: ./aws/aap-pqc-lab.sh secrets).\n'
  printf '  2. The subscription screen opens. On the Service Account tab, in Client ID and Client secret, enter\n'
  printf '     a Red Hat service account ID and secret, or your own Red Hat username and password.\n'
  printf '     Pick an Ansible Automation Platform subscription, then Next and Finish.\n'
  printf '     (Have a manifest after all? Use the Subscription manifest tab instead.)\n'
  printf '  3. Run the same command again; it continues from here:\n       %s./aws/aap-pqc-lab.sh %s\n' \
    "${PQC_SKIP_BIGIP:+PQC_SKIP_BIGIP=1 }" "${PQC_CMD:-up}"
  exit 3
}

secrets_yaml() {  # every string !unsafe: Ansible never templates a secret, whatever characters it holds
  local tools_ip; tools_ip="$(stack_out ToolsPublicIp)"
  local bigip=""; bigip_deployed && bigip=true
  KEY="$(cat "$KEY_FILE")" GIT_URL="$(git_url)" GIT_BRANCH="$(git_branch)" TOOLS="$tools_ip" GREEN="${GREEN_AMI:+true}" BIGIP="$bigip" \
  python3 - <<'PY'
import json, os
e = os.environ
data = {
    "pqc_secret_ssh_key": e["KEY"].strip() + "\n",
    "pqc_secret_windows_password": e["WINDOWS_PASSWORD"],
    "pqc_secret_bigip_password": e["BIGIP_PASSWORD"],
    "pqc_secret_sonar_password": e["SONAR_PASSWORD"],
    "pqc_secret_registry_username": e["REGISTRY_USERNAME"],
    "pqc_secret_registry_password": e["REGISTRY_PASSWORD"],
    "pqc_secret_tpa_api_url": e.get("TPA_API_URL", ""),
    "pqc_secret_tpa_token_url": e.get("TPA_TOKEN_URL", ""),
    "pqc_secret_tpa_client_id": e.get("TPA_CLIENT_ID", ""),
    "pqc_secret_tpa_client_secret": e.get("TPA_CLIENT_SECRET", ""),
    "pqc_git_url": e["GIT_URL"],
    "pqc_git_branch": e["GIT_BRANCH"],
    "pqc_public_tools": e["TOOLS"],
    "pqc_green_deployed": e.get("GREEN") == "true",
    "pqc_bigip_deployed": e.get("BIGIP") == "true",
}
for k, v in data.items():  # a JSON string is a valid YAML double-quoted scalar
    print("%s: %s" % (k, ("true" if v else "false") if isinstance(v, bool) else "!unsafe " + json.dumps(v)))
PY
}

apply_casc() {  # apply_casc [bootstrap]
  say "Configuring AAP as code (credentials, inventory, project, job templates, workflows)..."
  export WINDOWS_PASSWORD BIGIP_PASSWORD SONAR_PASSWORD REGISTRY_USERNAME REGISTRY_PASSWORD \
         TPA_API_URL TPA_TOKEN_URL TPA_CLIENT_ID TPA_CLIENT_SECRET
  scpc "$HERE/remote/aap-install.sh" "$HERE/remote/aap-casc.sh" pqc-aap:pqc/
  ( cd "$REPO" && COPYFILE_DISABLE=1 tar czf - --exclude ./.git --exclude ./casc/secrets.yml . ) \
    | sshc pqc-aap 'rm -rf ~/pqc/repo && mkdir -p ~/pqc/repo && tar xzf - -C ~/pqc/repo 2>/dev/null; chmod +x ~/pqc/*.sh'
  secrets_yaml | sshc pqc-aap 'umask 077; cat > ~/pqc/repo/casc/secrets.yml'
  if [ "${1:-}" = bootstrap ]; then
    info "then the bootstrap workflow: reachability, tools server (SonarQube, CBOMkit), targets in the before state (15-25 min)"
  fi
  # Progress lines, plus every error in full (the lines after fatal:/failed: up to the next task); full log on the host
  sshc pqc-aap "pqc/aap-casc.sh apply ${1:-} 2>&1 | tee ~/pqc/casc.log" 2>&1 | awk '
    /^(fatal|failed):/ { err = 1; n = 0 }
    /^(TASK \[|PLAY RECAP)/ { err = 0 }
    err && n++ < 40 { print; next }
    /^(PLAY|TASK|ok:|changed:|fatal:|failed:|PLAY RECAP|  *"|aap |localhost )/ && !/^ok: \[localhost\] => \(item/ { print }' \
    | sed 's/^/    /' || true
  sshc pqc-aap "test ! -f ~/pqc/repo/casc/secrets.yml" || warn "secrets.yml was not removed from the AAP host"
  local n
  n="$(sshc pqc-aap ". ~/pqc/install.env; curl -ks -u admin:\$AAP_ADMIN_PASSWORD 'https://aap.pqc.lab/api/controller/v2/workflow_job_templates/?name__startswith=PQC' | jq -r .count" 2>/dev/null || true)"
  [ "$n" = 5 ] || die "AAP configuration did not complete (found ${n:-no} PQC workflows, expected 5). The error is above
       (full log: ./aws/aap-pqc-lab.sh ssh, then less ~/pqc/casc.log). After the fix: ./aws/aap-pqc-lab.sh casc"
  ok "AAP configured: 5 workflows, 28 job templates, inventory 'PQC Lab', project 'AAP-PQC'"
  if [ "${1:-}" = bootstrap ]; then
    local s
    s="$(sshc pqc-aap ". ~/pqc/install.env; curl -ks -u admin:\$AAP_ADMIN_PASSWORD 'https://aap.pqc.lab/api/controller/v2/workflow_jobs/?name=PQC%20%7C%20Lab%20%7C%20Bootstrap&order_by=-id&page_size=1' | jq -r '.results[0].status'" 2>/dev/null || true)"
    [ "$s" = successful ] || { sshc pqc-aap 'pqc/aap-casc.sh why' 2>&1 | sed 's/^/    /' || true; }
    [ "$s" = successful ] || die "the bootstrap workflow ended '$s'. Open it in the AAP UI (Automation Execution > Jobs), fix, then: ./aws/aap-pqc-lab.sh run bootstrap"
    ok "bootstrap workflow successful: AAP reaches every machine, tools server ready, targets in the before state"
  fi
}

# --- commands ----------------------------------------------------------------------
cmd_plan() {  # every check "up" makes before it creates anything; creates nothing
  need_tools; whoami_aws; load_settings
  check_git_public; check_manifest
  pick_amis; dry_subnet; check_instance_types; check_marketplace; check_quota
  say "Plan: ./aws/aap-pqc-lab.sh up would build stack $STACK in $REGION with"
  printf '      RHEL 10.3   %s (AAP, tools, rhel10)\n      Windows     %s\n      F5 BIG-IP   %s on %s\n      Green       %s\n' \
    "$RHEL_AMI" "$WIN_AMI" "${BIGIP_AMI:-skipped (PQC_SKIP_BIGIP=1)}" "$BIGIP_TYPE" "${GREEN_AMI:-not yet (lab builds without it)}"
  ok "plan complete: nothing was created"
}

cmd_up() {
  need_tools; whoami_aws; load_settings; ensure_secrets
  check_git_public; check_manifest
  pick_amis; dry_subnet; check_instance_types; check_marketplace; check_quota; ensure_key_pair; admin_cidr
  ok "lab reachable from this shell ($ADMIN_CIDR)${BROWSER_IP:+ and your laptop ($BROWSER_IP/32)}"
  deploy_stack
  write_ssh_config
  say "Waiting for the instances..."
  wait_ssh pqc-aap-ec2 "AAP host" 8
  wait_first_boot pqc-aap-ec2 "AAP host"
  wait_ssh pqc-aap "AAP host (user aap)" 2
  wait_first_boot pqc-tools "tools server"
  wait_first_boot pqc-rhel10 "RHEL 10.3 target"
  if [ -n "$GREEN_AMI" ]; then
    wait_ssh pqc-fips "FIPS + PIV host" 8
    wait_first_boot pqc-fips "FIPS + PIV host"
    if [ "$(sshc pqc-fips 'cat /proc/sys/crypto/fips_enabled' 2>/dev/null || true)" = 1 ]; then ok "FIPS + PIV host: FIPS mode is on"
    else warn "FIPS + PIV host: FIPS mode is OFF (was 'Enable FIPS mode' set in Image Builder?)"; fi
  fi
  wait_port_from_aap "https://$WIN_IP:5986/wsman" "Windows Server 2025 (WinRM over HTTPS)" 25
  if bigip_deployed; then
    wait_port_from_aap "https://$BIGIP_IP:8443/" "F5 BIG-IP (iControl REST, 8443)" 20
    ensure_bigip_admin
  else
    info "no F5 BIG-IP in this lab (PQC_SKIP_BIGIP=1): the network workflow has nothing to run on"
  fi
  install_aap
  ensure_job_network
  ensure_aap_subscription
  apply_casc bootstrap
  run_checks || die "the lab is not ready (see the FAIL line above)"
  cmd_urls
}

cmd_green_ami() {
  local src="${1:-}" name state copy
  [ -n "$src" ] || die "usage: ./aws/aap-pqc-lab.sh green-ami ami-0123456789abcdef0"
  need_tools; whoami_aws; load_settings
  name="$(awsr ec2 describe-images --image-ids "$src" --query 'Images[0].Name' --output text 2>/dev/null || true)"
  [ -n "$name" ] && [ "$name" != None ] || die "$src is not visible in $REGION. In Image Builder, share the image with
       this account ($(awsr sts get-caller-identity --query Account --output text)) and region $REGION."
  ok "found $src ($name)"
  # Image Builder's shared images expire after 14 days, so keep a copy that this account owns.
  copy="$(awsr ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=tag:SourceAmi,Values=$src" \
          --query 'Images[0].ImageId' --output text 2>/dev/null || true)"
  if [ -z "$copy" ] || [ "$copy" = None ]; then
    say "Copying it into this account so it does not expire (5-15 minutes)..."
    if copy="$(awsr ec2 copy-image --source-image-id "$src" --source-region "$REGION" --name "aap-pqc-green-$(date +%Y%m%d%H%M)" \
               --description "AAP-PQC FIPS + PIV green image (copy of $src)" --encrypted \
               --tag-specifications "ResourceType=image,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=SourceAmi,Value=$src}]" \
                 "ResourceType=snapshot,Tags=[{Key=Project,Value=$PROJECT_TAG}]" \
               --query ImageId --output text 2>&1)"; then
      awsr ec2 wait image-available --image-ids "$copy" || die "the copy $copy did not become available"
      ok "copied: $copy"
    else
      warn "could not copy the image (${copy%%$'\n'*}); using the shared image directly (it expires 14 days after sharing)"
      copy="$src"
    fi
  else ok "already copied: $copy"; fi
  state="$(awsr ec2 describe-images --image-ids "$copy" --query 'Images[0].State' --output text)"
  [ "$state" = available ] || die "$copy is $state"
  save_kv "$SETTINGS" GREEN_AMI "$copy"
  ok "green image registered. Next: ./aws/aap-pqc-lab.sh up (adds the FIPS + PIV host and reconfigures AAP)"
}

need_lab() {
  need_tools; load_settings
  # shellcheck disable=SC1090
  [ -f "$SECRETS" ] && . "$SECRETS"
  stack_live || die "no lab ($STACK) in $REGION. Run: ./aws/aap-pqc-lab.sh up"
  [ -f "$KEY_FILE" ] || die "the lab key is not on this machine ($(tildify "$KEY_FILE")); copy it here or: clean, then up"
  sync_admin_cidr
  write_ssh_config
  sshc -o BatchMode=yes pqc-aap true 2>/dev/null || die "cannot SSH to the AAP host. Is it stopped? ./aws/aap-pqc-lab.sh start"
}

cmd_casc() { need_lab; ensure_job_network; PQC_CMD=casc ensure_aap_subscription; apply_casc; }

cmd_run() {
  local name="${1:-}" extra="${2:-}"
  case "$name" in
    rhel) name="PQC | E2E | RHEL" ;;  fips) name="PQC | E2E | RHEL FIPS+PIV" ;;
    windows) name="PQC | E2E | Windows" ;;  network) name="PQC | E2E | Network" ;;
    bootstrap) name="PQC | Lab | Bootstrap" ;;  reach) name="PQC | Lab | 0 Reachability" ;;
    reset) name="PQC | Lab | 9 Reset to before" ;;
    "") die "usage: run <rhel|fips|windows|network|bootstrap|reach|reset|'exact name'> ['{\"pqc_scanner\": \"all\"}']" ;;
  esac
  need_lab
  local q_name q_extra
  q_name="$(printf '%q' "$name")"; q_extra="$(printf '%q' "$extra")"
  scpc "$HERE/remote/aap-casc.sh" pqc-aap:pqc/   # this copy of the kit may be newer than the last up
  sshc pqc-aap "pqc/aap-casc.sh launch $q_name $q_extra" | sed "s#https://aap.pqc.lab#https://$(stack_out AapPublicIp)#"
  printf '  Reports: https://%s/reports/\n' "$(stack_out ToolsPublicIp)"
}

cmd_urls() {
  load_settings
  # shellcheck disable=SC1090
  [ -f "$SECRETS" ] && . "$SECRETS"
  local aap tools bigip win
  aap="$(stack_out AapPublicIp)"; tools="$(stack_out ToolsPublicIp)"; bigip="$(stack_out BigIpPublicIp)"; win="$(stack_out WindowsPublicIp)"
  cat <<EOF

${G}${B}AAP-PQC lab${O}  ($STACK, $REGION)
  AAP 2.7 UI        https://$aap/            user admin  (password: ./aws/aap-pqc-lab.sh secrets)
  Reports           https://$tools/reports/  (index of every run, per platform; CBOMs and signed evidence)
  SonarQube         https://$tools/sonar/    user admin
$( [ -n "$bigip" ] && [ "$bigip" != None ] && printf '  BIG-IP GUI        https://%s:8443/      user admin\n  BIG-IP demo site  https://%s/           (TLS 1.3 virtual server; hybrid ML-KEM after the network remediation)\n' "$bigip" "$bigip")
  Windows RDP       $win:3389                user ansible
  Browser access    ${BROWSER_IP:-${Y}not set${O}: ./aws/aap-pqc-lab.sh myip <your laptop IP>}   (certificates are self-signed)

  Demo:  AAP UI > Automation Execution > Templates > "PQC | E2E | RHEL" > Launch, answer the survey.
         Or from here:  ./aws/aap-pqc-lab.sh run rhel   (also: fips, windows, network, reset)
  Costs: ./aws/aap-pqc-lab.sh stop   when you are done;   ./aws/aap-pqc-lab.sh clean   deletes everything.
EOF
}

cmd_secrets() {
  [ -f "$SECRETS" ] || die "no secrets yet ($(tildify "$SECRETS")); run init and up first"
  # shellcheck disable=SC1090
  . "$SECRETS"
  printf '  AAP admin       %s\n  BIG-IP admin    %s\n  Windows ansible %s\n  SonarQube admin %s\n' \
    "$AAP_ADMIN_PASSWORD" "${BIGIP_PASSWORD:-}" "$WINDOWS_PASSWORD" "$SONAR_PASSWORD"
  printf '  %s(lab only: kept in %s)%s\n' "$D" "$(tildify "$SECRETS")" "$O"
}

cmd_myip() {
  local ip="${1:-}"; ip="${ip%/32}"
  grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' <<<"$ip" || die "usage: myip <a.b.c.d>  (open https://checkip.amazonaws.com on your laptop)"
  need_tools; load_settings
  save_kv "$SETTINGS" BROWSER_IP "$ip"; BROWSER_IP="$ip"
  if stack_live; then
    awsr cloudformation deploy --stack-name "$STACK" --template-file "$HERE/aap-pqc-lab.yaml" \
      --no-fail-on-empty-changeset --parameter-overrides "BrowserCidr=$ip/32" >/dev/null || die "could not update the stack"
  fi
  ok "browser access allowed from $ip/32"
}

cmd_ssh() {
  local h="${1:-aap}"
  need_lab
  case "$h" in
    aap) exec ssh -F "$SSH_CFG" -t pqc-aap ;;
    tools|rhel10|fips|bigip) exec ssh -F "$SSH_CFG" -t "pqc-$h" ;;
    *) die "ssh <aap|tools|rhel10|fips|bigip>" ;;
  esac
}

instance_ids() {
  local k v
  for k in AapInstanceId ToolsInstanceId RhelInstanceId GreenInstanceId WindowsInstanceId BigIpInstanceId; do
    v="$(stack_out "$k")"; [ -n "$v" ] && [ "$v" != None ] && printf '%s ' "$v"
  done
  return 0
}

cmd_status() {
  stack_live || { echo "No lab ($STACK) in $REGION."; return 0; }
  # shellcheck disable=SC2046
  awsr ec2 describe-instances --instance-ids $(instance_ids) \
    --query 'Reservations[].Instances[].[Tags[?Key==`Name`]|[0].Value,State.Name,InstanceType,PrivateIpAddress,PublicIpAddress]' \
    --output table
}
cmd_stop() {
  stack_live || die "no lab ($STACK) in $REGION"
  # shellcheck disable=SC2046
  awsr ec2 stop-instances --instance-ids $(instance_ids) >/dev/null
  # shellcheck disable=SC2046
  awsr ec2 wait instance-stopped --instance-ids $(instance_ids)
  ok "all instances stopped (disks and the AAP/tools Elastic IPs are kept). Start again with: start"
}
cmd_start() {
  stack_live || die "no lab ($STACK) in $REGION"
  need_tools; load_settings
  # shellcheck disable=SC2046
  awsr ec2 start-instances --instance-ids $(instance_ids) >/dev/null
  # shellcheck disable=SC2046
  awsr ec2 wait instance-running --instance-ids $(instance_ids)
  sync_admin_cidr; write_ssh_config
  wait_ssh pqc-aap "AAP host" 6
  local i
  for i in $(seq 1 30); do
    sshc pqc-aap "curl -ksf --max-time 10 https://aap.pqc.lab/api/gateway/v1/ping/ >/dev/null" 2>/dev/null && break
    sleep 10
  done
  ok "lab running. ./aws/aap-pqc-lab.sh check, then urls"
}

# --- check: read-only validation, one row per step -----------------------------------
CK_FAILS=0; CK_SKIP=""; CK_FIX=""
row() {  # row <PASS|WARN|FAIL|SKIP> <check> [detail] [fix]
  local c="$G"; case "$1" in WARN) c="$Y";; FAIL) c="$R";; SKIP) c="$D";; esac
  printf '  %s[%-4s]%s %-38s %s\n' "$c" "$1" "$O" "$2" "${3:-}"
  if [ "$1" = FAIL ]; then
    CK_FAILS=$((CK_FAILS + 1)); [ -n "${4:-}" ] && printf '         %sfix:%s %s\n' "$B" "$O" "$4"
    [ -z "$CK_FIX" ] && CK_FIX="${4:-}"
  fi
  if [ "$1" = WARN ] && [ -n "${4:-}" ]; then printf '         %snote:%s %s\n' "$B" "$O" "$4"; fi
  return 0
}
gate() { [ -z "$CK_SKIP" ] && return 0; row SKIP "$1" "(needs: $CK_SKIP)"; return 1; }

run_checks() {
  CK_FAILS=0; CK_SKIP=""; CK_FIX=""
  printf '\n  %sLab check%s  stack %s, region %s\n' "$B" "$O" "$STACK" "$REGION"
  local who status ids states n want out aap tools
  if who="$(awsr sts get-caller-identity --query Arn --output text 2>&1)"; then row PASS "AWS credentials" "$who"
  else row FAIL "AWS credentials" "${who%%$'\n'*}" "CloudShell: reload. Laptop: aws configure"; CK_SKIP="AWS credentials"; fi
  if gate "Lab initialized here"; then
    if [ -f "$SETTINGS" ] && [ -f "$SECRETS" ]; then row PASS "Lab initialized here" "$(tildify "$STATE")"
    else row FAIL "Lab initialized here" "no settings or secrets" "./aws/aap-pqc-lab.sh init"; CK_SKIP="init"; fi
  fi
  if gate "Lab key on this machine"; then
    if [ -f "$KEY_FILE" ] && ssh-keygen -y -f "$KEY_FILE" >/dev/null 2>&1; then row PASS "Lab key on this machine" "$(tildify "$KEY_FILE")"
    else row FAIL "Lab key on this machine" "missing or damaged" "copy it back, or: clean, then up"; CK_SKIP="the lab key"; fi
  fi
  if gate "CloudFormation stack"; then
    status="$(stack_status)"
    case "$status" in
      CREATE_COMPLETE|UPDATE_COMPLETE) row PASS "CloudFormation stack" "$STACK $status" ;;
      *_IN_PROGRESS) row FAIL "CloudFormation stack" "$status" "wait, then check again"; CK_SKIP="the stack" ;;
      "") row FAIL "CloudFormation stack" "not found" "./aws/aap-pqc-lab.sh up"; CK_SKIP="the stack" ;;
      *) row FAIL "CloudFormation stack" "$status" "./aws/aap-pqc-lab.sh up (or clean, then up)"; CK_SKIP="the stack" ;;
    esac
  fi
  if gate "Instances running"; then
    ids="$(instance_ids)"; want="$(printf '%s' "$ids" | wc -w | tr -d ' ')"
    # shellcheck disable=SC2086
    states="$(awsr ec2 describe-instances --instance-ids $ids --query 'Reservations[].Instances[].State.Name' --output text 2>/dev/null | tr '\t' ' ' || true)"
    n="$(printf '%s' "$states" | tr ' ' '\n' | grep -c '^running$' || true)"
    if [ "$n" = "$want" ]; then row PASS "Instances running" "$n of $want$([ "$want" = 5 ] && printf ' (no green FIPS image yet)')"
    else row FAIL "Instances running" "$n of $want running ($states)" "./aws/aap-pqc-lab.sh start"; CK_SKIP="running instances"; fi
  fi
  if gate "Security group allows this shell"; then
    admin_cidr
    if [ "$(stack_param AdminCidr)" = "$ADMIN_CIDR" ]; then row PASS "Security group allows this shell" "$ADMIN_CIDR"
    else row FAIL "Security group allows this shell" "rule is $(stack_param AdminCidr), you are $ADMIN_CIDR" "./aws/aap-pqc-lab.sh start (updates it)"; CK_SKIP="the security group"; fi
  fi
  if gate "SSH to the AAP host"; then
    write_ssh_config
    if sshc -o BatchMode=yes pqc-aap true 2>/dev/null; then row PASS "SSH to the AAP host" "aap@$(stack_out AapPublicIp)"
    else row FAIL "SSH to the AAP host" "refused or timed out" "./aws/aap-pqc-lab.sh status"; CK_SKIP="SSH"; fi
  fi
  if gate "First boot (Linux hosts)"; then
    out=""
    for h in pqc-aap-ec2 pqc-tools pqc-rhel10; do sshc -o BatchMode=yes "$h" 'test -f /var/lib/aap-pqc-ready' 2>/dev/null || out="$out ${h#pqc-}"; done
    [ -n "${GREEN_AMI:-}" ] && { sshc -o BatchMode=yes pqc-fips 'test -f /var/lib/aap-pqc-ready' 2>/dev/null || out="$out fips"; }
    if [ -z "$out" ]; then row PASS "First boot (Linux hosts)" "aap, tools, rhel10${GREEN_AMI:+, fips-piv}"
    else row FAIL "First boot (Linux hosts)" "not finished:$out" "./aws/aap-pqc-lab.sh up"; fi
  fi
  if gate "Windows WinRM from the AAP host"; then
    out="$(sshc pqc-aap-ec2 "curl -ks -o /dev/null -w '%{http_code}' --max-time 10 https://$WIN_IP:5986/wsman" 2>/dev/null || true)"
    case "$out" in 401|405) row PASS "Windows WinRM from the AAP host" "https://$WIN_IP:5986 (HTTP $out)" ;;
      *) row FAIL "Windows WinRM from the AAP host" "HTTP ${out:-none}" "wait 10 min after first boot; RDP in and check C:\\ProgramData\\aap-pqc" ;; esac
  fi
  if bigip_deployed && gate "BIG-IP iControl REST from the AAP host"; then
    out="$(bigip_code "admin:${BIGIP_PASSWORD:-}")"
    case "$out" in 200) row PASS "BIG-IP iControl REST from the AAP host" "https://$BIGIP_IP:8443 (admin, HTTP 200)" ;;
      *) row FAIL "BIG-IP iControl REST from the AAP host" "HTTP ${out:-none}" "./aws/aap-pqc-lab.sh up (sets the admin password); EC2 > aap-pqc-bigip > Get system log" ;; esac
  fi
  if gate "AAP 2.7 installed"; then
    out="$(sshc pqc-aap 'pqc/aap-install.sh status 2>/dev/null | head -1' 2>/dev/null || true)"
    if [ "$out" = DONE ]; then row PASS "AAP 2.7 installed" "containerized, growth topology"
    else row FAIL "AAP 2.7 installed" "${out:-unknown}" "./aws/aap-pqc-lab.sh up"; CK_SKIP="AAP"; fi
  fi
  if gate "AAP UI reachable from here"; then
    aap="$(stack_out AapPublicIp)"
    if curl -ksf --max-time 15 -o /dev/null "https://$aap/api/gateway/v1/ping/"; then row PASS "AAP UI reachable from here" "https://$aap/"
    else row FAIL "AAP UI reachable from here" "https://$aap/ does not answer" "./aws/aap-pqc-lab.sh ssh, then: podman ps"; fi
  fi
  if gate "Job container network"; then
    if sshc pqc-aap "grep -qE '^DEFAULT_CONTAINER_RUN_OPTIONS[^#]*slirp4netns' ~/aap/controller/etc/settings.py" 2>/dev/null; then
      row FAIL "Job container network" "controller settings still use slirp4netns (podman 6 refuses it)" "./aws/aap-pqc-lab.sh up"; CK_SKIP="the job container network"
    else row PASS "Job container network" "pasta"; fi
  fi
  if gate "AAP subscription"; then
    out="$(aap_subscription)"
    if [ -n "$out" ]; then row PASS "AAP subscription" "$out"
    else row FAIL "AAP subscription" "none yet" "activate it in the AAP UI (./aws/aap-pqc-lab.sh up prints how)"; CK_SKIP="the AAP subscription"; fi
  fi
  if gate "AAP configuration (as code)"; then
    out="$(sshc pqc-aap ". ~/pqc/install.env; for k in workflow_job_templates job_templates; do curl -ks -u admin:\$AAP_ADMIN_PASSWORD \"https://aap.pqc.lab/api/controller/v2/\$k/?name__startswith=PQC\" | jq -r .count; done | paste -sd/ -" 2>/dev/null || true)"
    if [ "$out" = "5/28" ]; then row PASS "AAP configuration (as code)" "5 workflows, 28 job templates"
    else row FAIL "AAP configuration (as code)" "found ${out:-nothing} (want 5/28)" "./aws/aap-pqc-lab.sh casc"; fi
  fi
  if gate "Last reachability job"; then
    out="$(sshc pqc-aap ". ~/pqc/install.env; curl -ks -u admin:\$AAP_ADMIN_PASSWORD 'https://aap.pqc.lab/api/controller/v2/jobs/?name=PQC%20%7C%20Lab%20%7C%200%20Reachability&order_by=-id&page_size=1' | jq -r '.results[0] | \"\(.status) \(.finished)\"'" 2>/dev/null || true)"
    case "$out" in successful*) row PASS "Last reachability job" "$out" ;;
      "null null"|"") row WARN "Last reachability job" "never run" "./aws/aap-pqc-lab.sh run reach" ;;
      *) row FAIL "Last reachability job" "$out" "./aws/aap-pqc-lab.sh run reach, then open the job in the AAP UI" ;; esac
  fi
  if gate "Reports site"; then
    tools="$(stack_out ToolsPublicIp)"
    out="$(curl -ks -o /dev/null -w '%{http_code}' --max-time 15 "https://$tools/reports/" || true)"
    if [ "$out" = 200 ]; then row PASS "Reports site" "https://$tools/reports/"
    else row FAIL "Reports site" "HTTP ${out:-none}" "./aws/aap-pqc-lab.sh run bootstrap"; fi
  fi
  if [ -z "${BROWSER_IP:-}" ]; then row WARN "Browser access from your laptop" "not set" "./aws/aap-pqc-lab.sh myip <laptop IP>"; fi
  echo
  if [ "$CK_FAILS" -eq 0 ]; then printf '  %sRESULT: READY%s\n' "$G$B" "$O"; return 0; fi
  printf '  %sRESULT: NOT READY%s  (%d failed)  fix first: %s\n' "$R$B" "$O" "$CK_FAILS" "${CK_FIX:-see above}"; return 1
}

cmd_check() {
  need_tools
  # shellcheck disable=SC1090
  [ -f "$SETTINGS" ] && . "$SETTINGS"
  # shellcheck disable=SC1090
  [ -f "$SECRETS" ] && . "$SECRETS"
  run_checks
}

# --- clean: remove everything the lab created, then prove it -------------------------
lab_q() {
  local out
  if out="$(awsr "$@" --output text 2>/dev/null)"; then printf '%s\n' "$out" | tr '\t' '\n' | sed '/^$/d;/^None$/d'
  else echo __ERROR__; fi
}
lab_stacks() { lab_q cloudformation describe-stacks --query "Stacks[?StackName=='$STACK' || Tags[?Key=='Project' && Value=='$PROJECT_TAG']].StackName" | sort -u; }
lab_instances() {
  lab_q ec2 describe-instances --filters "Name=tag:Project,Values=$PROJECT_TAG" \
    "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" --query 'Reservations[].Instances[].InstanceId'
}
lab_keypairs() { lab_q ec2 describe-key-pairs --query "KeyPairs[?starts_with(KeyName, '$STACK') || Tags[?Key=='Project' && Value=='$PROJECT_TAG']].KeyName"; }
lab_amis() { lab_q ec2 describe-images --owners self --filters "Name=tag:Project,Values=$PROJECT_TAG" --query 'Images[].ImageId'; }
lab_snapshots() { lab_q ec2 describe-snapshots --owner-ids self --filters "Name=tag:Project,Values=$PROJECT_TAG" --query 'Snapshots[].SnapshotId'; }
lab_tagged() { lab_q ec2 "$1" --filters "Name=tag:Project,Values=$PROJECT_TAG" --query "$2"; }

cmd_clean() {
  need_tools; whoami_aws
  local stacks instances keys amis snaps st k a s answer failed=0
  stacks="$(lab_stacks)"; instances="$(lab_instances)"; keys="$(lab_keypairs)"; amis="$(lab_amis)"
  case "$stacks$instances$keys$amis" in *__ERROR__*) die "could not list the lab's resources in $REGION. Nothing was deleted." ;; esac
  snaps=""
  if [ -n "$amis" ]; then
    # shellcheck disable=SC2086
    snaps="$(awsr ec2 describe-images --image-ids $amis --query 'Images[].BlockDeviceMappings[].Ebs.SnapshotId' --output text | tr '\t' '\n' | sed '/^None$/d;/^$/d')"
  fi
  say "Lab resources in $REGION:"
  [ -n "$stacks" ]    && printf '%s\n' "$stacks"    | sed 's/^/      stack:          /'
  [ -n "$instances" ] && printf '%s\n' "$instances" | sed 's/^/      instance:       /'
  [ -n "$keys" ]      && printf '%s\n' "$keys"      | sed 's/^/      key pair:       /'
  [ -n "$amis" ]      && printf '%s\n' "$amis"      | sed 's/^/      green AMI copy: /'
  [ -d "$STATE" ]     && printf '      local:          %s (lab key, settings, passwords)\n' "$(tildify "$STATE")"
  if [ -z "$stacks$instances$keys$amis" ] && [ ! -d "$STATE" ]; then ok "nothing to delete"
  else
    if [ "${PQC_ASSUME_YES:-0}" != 1 ]; then
      printf '\n  This permanently deletes everything listed above (VMs, disks, network, keys, the copied green image).\n'
      printf '  Your Image Builder image and the setup files in your home folder are not touched.\n  Type %sclean%s to confirm: ' "$B" "$O"
      read -r answer; [ "$answer" = clean ] || die "not confirmed; nothing deleted"
    fi
    for st in $stacks; do
      say "Deleting stack $st (3-6 minutes)..."
      awsr cloudformation delete-stack --stack-name "$st"
      if awsr cloudformation wait stack-delete-complete --stack-name "$st" 2>/dev/null; then ok "stack $st deleted"
      else
        warn "stack $st did not delete cleanly; retrying once"
        awsr cloudformation delete-stack --stack-name "$st"
        if awsr cloudformation wait stack-delete-complete --stack-name "$st" 2>/dev/null; then ok "stack $st deleted"
        else warn "stack $st still not deleted; see CloudFormation console > $st > Events"; failed=1; fi
      fi
    done
    instances="$(lab_instances | grep -v __ERROR__ || true)"
    if [ -n "$instances" ]; then
      # shellcheck disable=SC2086
      awsr ec2 terminate-instances --instance-ids $instances >/dev/null
      # shellcheck disable=SC2086
      awsr ec2 wait instance-terminated --instance-ids $instances && ok "terminated: ${instances//$'\n'/ }"
    fi
    for k in $keys; do
      if awsr ec2 delete-key-pair --key-name "$k" >/dev/null 2>&1; then ok "key pair $k deleted"; else warn "could not delete key pair $k"; fi
    done
    for a in $amis; do
      if awsr ec2 deregister-image --image-id "$a" >/dev/null 2>&1; then ok "green AMI copy $a deregistered"; else warn "could not deregister $a"; fi
    done
    for s in $snaps; do
      if awsr ec2 delete-snapshot --snapshot-id "$s" >/dev/null 2>&1; then ok "snapshot $s deleted"; else warn "could not delete snapshot $s"; fi
    done
    if [ -d "$STATE" ]; then rm -rf "$STATE" && ok "removed $(tildify "$STATE")"; fi
    rmdir "$STATE_ROOT" 2>/dev/null || true
  fi
  printf '\n  %sClean check%s  region %s\n' "$B" "$O" "$REGION"
  CK_FAILS=0; CK_SKIP=""; CK_FIX=""
  vrow() {
    case "$2" in
      "") row PASS "$1" ;;
      *__ERROR__*) row FAIL "$1" "could not query AWS" "check your AWS permissions, then run clean again" ;;
      *) row FAIL "$1" "${2//$'\n'/ }" "$3" ;;
    esac
  }
  vrow "No lab stacks"          "$(lab_stacks)"    "run clean again; if it repeats: CloudFormation console > Events"
  vrow "No lab VMs"             "$(lab_instances)" "run clean again"
  vrow "No lab disks"           "$(lab_tagged describe-volumes 'Volumes[].VolumeId')" "EC2 console > Volumes"
  vrow "No lab network (VPC)"   "$(lab_tagged describe-vpcs 'Vpcs[].VpcId')" "VPC console > Your VPCs"
  vrow "No lab Elastic IPs"     "$(lab_tagged describe-addresses 'Addresses[].PublicIp')" "EC2 console > Elastic IPs"
  vrow "No lab key pairs"       "$(lab_keypairs)" "EC2 console > Key pairs"
  vrow "No lab AMI copies"      "$(lab_amis)" "EC2 console > AMIs"
  vrow "No lab snapshots"       "$(lab_snapshots)" "EC2 console > Snapshots"
  vrow "No local lab files"     "$([ -d "$STATE" ] && echo "$STATE")" "rm -rf $(tildify "$STATE")"
  echo
  if [ "$CK_FAILS" -eq 0 ] && [ "$failed" -eq 0 ]; then
    printf '  %sRESULT: CLEAN%s  nothing from the lab is left in %s.\n' "$G$B" "$O" "$REGION"; return 0
  fi
  printf '  %sRESULT: NOT CLEAN%s  see the FAIL lines above.\n' "$R$B" "$O"; return 1
}

usage() { awk 'NR == 1 { next } /^# -+$/ { if (++n == 2) exit; next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; }

case "${1:-}" in
  init)      cmd_init ;;
  plan)      cmd_plan ;;
  up)        cmd_up ;;
  green-ami) shift; cmd_green_ami "${1:-}" ;;
  check)     cmd_check ;;
  urls)      need_tools; stack_live || die "no lab ($STACK) in $REGION"; cmd_urls ;;
  secrets)   cmd_secrets ;;
  run)       shift; cmd_run "$@" ;;
  casc)      cmd_casc ;;
  myip)      shift; cmd_myip "${1:-}" ;;
  ssh)       shift; cmd_ssh "${1:-aap}" ;;
  status)    cmd_status ;;
  stop)      cmd_stop ;;
  start)     cmd_start ;;
  clean|down) cmd_clean ;;
  -h|--help|help|"") usage ;;
  *) usage; exit 1 ;;
esac
