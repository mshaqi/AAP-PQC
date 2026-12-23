#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# aap-install.sh - runs ON the AAP host as user "aap" (aap-pqc-lab.sh copies it there).
# Installs Ansible Automation Platform 2.7 with the containerized installer, growth
# (all-in-one) topology, from the online setup tarball and the subscription manifest.
#
#   ~/pqc/install.env      REGISTRY_USERNAME, REGISTRY_PASSWORD, AAP_ADMIN_PASSWORD, AAP_DB_PASSWORD
#   ~/pqc/setup.tar.gz     ansible-automation-platform-containerized-setup-2.7-*.tar.gz
#   ~/pqc/manifest.zip     subscription manifest (optional: without it, activate AAP in its UI after the install)
#
#   prepare   write and validate the installer inventory (fast, no changes to the host)
#   install   prepare, then run the installer (25-40 minutes); log: ~/pqc/install.log
#   start     clear the last result and run "install" in the background (survives the SSH session)
#   status    RUNNING / DONE / FAILED / NOT-STARTED  (+ last lines of the log)
#   fix-job-network   the installer writes DEFAULT_CONTAINER_RUN_OPTIONS = ["--network", "slirp4netns:...", ...]
#             into ~/aap/controller/etc/settings.py; podman 6 (RHEL 10.3) has no slirp4netns, so no job container
#             starts. Replace that pair with --network pasta, keep the other options, restart the controller.
#             Prints UNCHANGED or RESTARTED. A file setting wins over the API, so this cannot be done through it.
# ---------------------------------------------------------------------------
set -euo pipefail
W="$HOME/pqc"
ENVF="$W/install.env"
LOG="$W/install.log"
RC="$W/install.rc"
FQDN=aap.pqc.lab

die() { echo "ERROR: $*" >&2; exit 1; }

load_env() {
  [ -f "$ENVF" ] || die "$ENVF is missing"
  # shellcheck disable=SC1090
  . "$ENVF"
  local v
  for v in REGISTRY_USERNAME REGISTRY_PASSWORD AAP_ADMIN_PASSWORD AAP_DB_PASSWORD; do
    [ -n "${!v:-}" ] || die "$v is not set in $ENVF"
  done
}

setup_dir() {
  local d
  d="$(find "$W" -maxdepth 1 -type d -name 'ansible-automation-platform-containerized-setup-*' | sort | tail -1)"
  if [ -z "$d" ]; then
    [ -f "$W/setup.tar.gz" ] || die "$W/setup.tar.gz is missing"
    tar xzf "$W/setup.tar.gz" -C "$W"
    d="$(find "$W" -maxdepth 1 -type d -name 'ansible-automation-platform-containerized-setup-*' | sort | tail -1)"
  fi
  [ -n "$d" ] && [ -f "$d/inventory-growth" ] || die "the setup tarball has no inventory-growth file (is it the AAP 2.7 containerized setup?)"
  printf '%s' "$d"
}

prepare() {
  load_env
  local d inv lic=""
  [ -f "$W/manifest.zip" ] && lic="$W/manifest.zip"
  d="$(setup_dir)"; inv="$d/inventory-pqc"
  # Start from the inventory Red Hat ships for the growth topology, so every variable it needs is there.
  sed -e "s/aap\.example\.org/$FQDN/g" \
      -e "s/^\([a-z0-9_]*_admin_password\)=<set your own>/\1=$AAP_ADMIN_PASSWORD/" \
      -e "s/^\([a-z0-9_]*password\)=<set your own>/\1=$AAP_DB_PASSWORD/" \
      -e '/^registry_username=/d' -e '/^registry_password=/d' -e '/^controller_license_file=/d' \
      -e '/^ansible_connection=/d' -e '/^hub_seed_collections=/d' -e '/^redis_mode=/d' \
      "$d/inventory-growth" > "$inv.tmp"
  grep -q '^\[all:vars\]' "$inv.tmp" || printf '\n[all:vars]\n' >> "$inv.tmp"
  awk -v ru="$REGISTRY_USERNAME" -v rp="$REGISTRY_PASSWORD" -v lic="$lic" '
    { print }
    /^\[all:vars\]/ {
      print "ansible_connection=local"
      print "registry_username=\x27" ru "\x27"
      print "registry_password=\x27" rp "\x27"
      if (lic != "") print "controller_license_file=" lic
      print "hub_seed_collections=false"
      print "redis_mode=standalone"
    }' "$inv.tmp" > "$inv"
  rm -f "$inv.tmp"; chmod 600 "$inv"
  if grep -n '<[^>]*>' "$inv" | grep -v '^[0-9]*:#' >/dev/null; then
    grep -n '<[^>]*>' "$inv" | grep -v '^[0-9]*:#' >&2
    die "the inventory still has placeholders (lines above); the installer format changed - set them in $inv"
  fi
  local g
  for g in automationgateway automationcontroller automationhub automationeda database; do
    grep -q "^\[$g\]" "$inv" || die "inventory has no [$g] group"
  done
  ansible-inventory -i "$inv" --list >/dev/null 2>&1 || die "ansible-inventory cannot parse $inv"
  echo "inventory ready: $inv"
}

install() {
  prepare
  local d; d="$(setup_dir)"
  rm -f "$RC"
  echo "AAP 2.7 install started $(date -Is)" > "$LOG"
  # Logged in so the installer (and later the CaC run) can pull images from registry.redhat.io
  printf '%s' "$REGISTRY_PASSWORD" | podman login --username "$REGISTRY_USERNAME" --password-stdin registry.redhat.io >>"$LOG" 2>&1 \
    || { echo 1 > "$RC"; die "registry.redhat.io login failed - check the registry service account"; }
  local rc=0
  ( cd "$d" && ANSIBLE_FORCE_COLOR=0 ansible-playbook -i inventory-pqc ansible.containerized_installer.install >>"$LOG" 2>&1 ) || rc=$?
  echo "$rc" > "$RC"
  echo "AAP 2.7 install finished $(date -Is) rc=$rc" >> "$LOG"
  return "$rc"
}

start() {
  prepare >/dev/null
  rm -f "$RC"
  echo "AAP 2.7 install queued $(date -Is)" > "$LOG"
  setsid nohup "$0" install >/dev/null 2>&1 < /dev/null &
  echo "started"
}

status() {
  if [ -f "$RC" ]; then
    if [ "$(cat "$RC")" = 0 ]; then echo DONE; else echo FAILED; tail -n 30 "$LOG"; fi
  elif [ -f "$LOG" ]; then echo RUNNING; tail -n 1 "$LOG" | cut -c1-160
  else echo NOT-STARTED; fi
}

SLIRP_RE='^DEFAULT_CONTAINER_RUN_OPTIONS[^#]*slirp4netns'  # the setting itself, not a comment

fix_job_network() {
  local f="$HOME/aap/controller/etc/settings.py" r u seen
  [ -f "$f" ] || die "$f is missing (is AAP installed?)"
  grep -qE "$SLIRP_RE" "$f" || { echo UNCHANGED; return 0; }
  [ -f "$f.pqc-orig" ] || cp -p "$f" "$f.pqc-orig"
  r="$(python3 - "$f" <<'PY'
import ast, json, re, sys
p = sys.argv[1]
src = open(p).read()
m = re.search(r"^DEFAULT_CONTAINER_RUN_OPTIONS\s*=\s*(\[.*?\])[ \t]*(#.*)?$", src, re.M)
if not m:
    sys.exit("no DEFAULT_CONTAINER_RUN_OPTIONS line with slirp4netns that this script understands")
opts, new, i = ast.literal_eval(m.group(1)), [], 0
while i < len(opts):
    if opts[i] == "--network" and i + 1 < len(opts) and opts[i + 1].startswith("slirp4netns"):
        new += ["--network", "pasta"]  # explicit: a containers.conf default cannot bring slirp4netns back
        i += 2
        continue
    if opts[i].startswith("--network=slirp4netns"):
        new += ["--network", "pasta"]
        i += 1
        continue
    new.append(opts[i])
    i += 1
line = "DEFAULT_CONTAINER_RUN_OPTIONS = %s  # aap-pqc-lab: podman 6 dropped that network mode; pasta instead" % json.dumps(new)
with open(p, "r+") as fh:  # rewrite in place: the file is bind-mounted into the controller containers
    fh.seek(0)
    fh.write(src[:m.start()] + line + src[m.end():])
    fh.truncate()
print(json.dumps(new))
PY
)" || die "could not change $f"
  echo "job container options now: $r"
  for u in automation-controller-task automation-controller-web; do
    systemctl --user restart "$u.service" 2>/dev/null || podman restart "$u" >/dev/null || die "could not restart $u"
  done
  for _ in $(seq 1 60); do  # the restarted task container must see the new file
    if seen="$(podman exec automation-controller-task cat /etc/tower/settings.py 2>/dev/null)" && ! grep -qE "$SLIRP_RE" <<<"$seen"; then
      echo RESTARTED; return 0
    fi
    sleep 5
  done
  die "automation-controller-task still sees slirp4netns in /etc/tower/settings.py after the restart"
}

case "${1:-}" in
  prepare) prepare ;;
  fix-job-network) fix_job_network ;;
  install) install ;;
  start)   start ;;
  status)  status ;;
  *) sed -n '2,16p' "$0"; exit 1 ;;
esac
