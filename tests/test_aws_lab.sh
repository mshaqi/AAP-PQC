#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2329  # variables and helpers are used inside check's eval strings
# Tests aws/aap-pqc-lab.sh end to end against a fake AWS account, fake SSH hosts and a fake AAP
# (tests/aws-fakes). The real remote scripts (aws/remote/aap-install.sh, aap-casc.sh) run inside the
# fake hosts. Nothing reaches AWS or the network. About a minute.
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
FAKES="$REPO/tests/aws-fakes"
ROOT="$(mktemp -d)"; trap 'rm -rf "$ROOT"' EXIT
export SIM="$ROOT/sim" HOME="$ROOT/home" PATH="$FAKES/bin:$PATH"
unset AWS_REGION AWS_DEFAULT_REGION AWS_PROFILE PQC_STACK PQC_ADMIN_CIDR PQC_STATE_DIR PQC_ASSUME_YES PQC_GIT_URL 2>/dev/null || true
FAILS=0
check() { if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; FAILS=$((FAILS + 1)); fi; }
ST="$HOME/.aap-pqc-lab/aap-pqc-lab-us-east-1"

world() {  # fresh fake account and hosts, a clone of the repo, the two files the user uploads
  cd / || exit 2
  rm -rf "$SIM" "$HOME"; mkdir -p "$SIM" "$HOME"
  for m in aap tools rhel10 fips bigip; do
    mkdir -p "$SIM/hosts/$m"; touch "$SIM/hosts/$m/ready"
    echo "Red Hat Enterprise Linux release 10.3 (Coughlan)" > "$SIM/hosts/$m/redhat-release"
  done
  echo 1 > "$SIM/hosts/fips/fips_enabled"
  ( cd "$REPO" && tar cf - --exclude ./.git --exclude ./tests/out . ) | { mkdir -p "$HOME/AAP-PQC"; tar xf - -C "$HOME/AAP-PQC"; }
  local d="$ROOT/setup/ansible-automation-platform-containerized-setup-2.7-1"
  mkdir -p "$d" && cp "$FAKES/files/inventory-growth" "$d/"
  tar czf "$HOME/ansible-automation-platform-containerized-setup-2.7-1.tar.gz" -C "$ROOT/setup" .
  python3 -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('consumer_export.zip','x'); z.writestr('signature','s'); z.close()" "$HOME/manifest_aap.zip"
  cd "$HOME/AAP-PQC" || exit 2
}
lab() { timeout 300 ./aws/aap-pqc-lab.sh "$@" 2>&1; }
init() { printf 'n\n' | PQC_REGISTRY_USERNAME='11009103|aap-pqc' PQC_REGISTRY_PASSWORD='eyJhbGciOi.payload_sig-x' PQC_BROWSER_IP="${1:-198.18.7.7}" lab init; }
aws_state() { python3 -c "import json,sys;s=json.load(open('$SIM/aws.json'));print(eval(sys.argv[1]))" "$1"; }
remote() { python3 -c "import json,sys;s=json.load(open('$SIM/remote.json'));print(eval(sys.argv[1]))" "$1"; }

echo "[lab] init"
world
out="$(lab up)"
check "up before init says: run init"                        'grep -q "not initialized here. Run: ./aws/aap-pqc-lab.sh init" <<<"$out"'
out="$(init)"
check "init finds the uploaded setup tarball and manifest"   'grep -q "setup: ~/ansible-automation-platform-containerized-setup-2.7-1.tar.gz" <<<"$out" && grep -q "manifest: ~/manifest_aap.zip" <<<"$out"'
check "init checks the registry service account"             'grep -q "registry.redhat.io accepts the service account" <<<"$out"'
check "settings and secrets are mode 600"                    '[ "$(stat -c %a "$ST/settings.env")" = 600 ] && [ "$(stat -c %a "$ST/secrets.env")" = 600 ]'
check "registry user with | is stored shell-safe"            '( . "$ST/settings.env"; [ "$REGISTRY_USERNAME" = "11009103|aap-pqc" ] )'
check "generated passwords: 22 chars, upper+lower+digit"     '( . "$ST/secrets.env"; [ ${#WINDOWS_PASSWORD} = 22 ] && [[ $BIGIP_PASSWORD =~ [A-Z] && $BIGIP_PASSWORD =~ [a-z] && $BIGIP_PASSWORD =~ [0-9] ]] )'
out="$(BAD_REGISTRY=1 PQC_REGISTRY_USERNAME=x PQC_REGISTRY_PASSWORD=y bash -c 'rm -f "'"$ST"'/settings.env"; printf "n\n" | ./aws/aap-pqc-lab.sh init' 2>&1)"
check "a wrong registry token is refused at init"            'grep -q "refused the service account (HTTP 401)" <<<"$out"'
init >/dev/null

echo "[lab] guard rails before building"
out="$(PRIVATE_REPO=1 lab up)"
check "a private/unpushed repo stops the build early"        'grep -q "AAP cannot read https://github.com/mshaqi/AAP-PQC.git" <<<"$out" && ! grep -q "cloudformation deploy" "$SIM/aws.log"'
out="$(NOT_SUBSCRIBED=1 lab up)"
check "F5 Marketplace subscription missing: clear fix"       'grep -q "cannot launch any F5 BIG-IP pay-as-you-go image yet" <<<"$out" && grep -q "F5 BIG-IP Virtual Edition - BEST (PAYG, 25Mbps)" <<<"$out" && grep -q "only counts in the account it was granted to (111122223333 here)" <<<"$out" && grep -q "PQC_SKIP_BIGIP=1" <<<"$out" && ! grep -q "cloudformation deploy" "$SIM/aws.log"'

out="$(DRYRUN_DENIED=1 lab plan)"
check "launches not allowed: names the machine and the reason" 'grep -q "this account cannot launch every lab machine" <<<"$out" && grep -q "AAP-host: r6i.xlarge refused" <<<"$out" && ! grep -q "stopped at line" <<<"$out"'
out="$(SCP_DENY_TYPE=r6i.xlarge lab plan)"
check "instance type blocked by policy: says which, how to change" 'grep -q "AAP-host: r6i.xlarge refused: .*explicit deny in a service control policy" <<<"$out" && grep -q "PQC_AAP_TYPE=" <<<"$out"'
out="$(SCP_DENY_TYPE=r6i.xlarge PQC_AAP_TYPE=m6i.2xlarge lab plan)"
check "PQC_AAP_TYPE picks another type, plan completes"     'grep -q "instance types allowed: AAP m6i.2xlarge" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(SCP_DENY_TYPE=m5.xlarge lab plan)"
check "BIG-IP type blocked: tries the next type"             'grep -q "F5 Marketplace subscription active (instance type m6i.xlarge)" <<<"$out"'
out="$(NO_DEFAULT_VPC=1 lab plan)"
check "no default VPC: test launches use a subnet"           'grep -q "F5 Marketplace subscription active (instance type m5.xlarge)" <<<"$out" && grep -q "plan complete" <<<"$out" && grep -q "subnet-id subnet-other1" "$SIM/aws.log"'
out="$(NOT_SUBSCRIBED=1 PQC_SKIP_BIGIP=1 lab plan)"
check "PQC_SKIP_BIGIP=1: plan completes without the BIG-IP"  'grep -q "building without the F5 BIG-IP" <<<"$out" && grep -q "F5 BIG-IP   skipped" <<<"$out" && grep -q "the lab needs 12" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(PQC_BIGIP_AMI=ami-f5good2110 lab plan)"
check "PQC_BIGIP_AMI not subscribed: subscription message"   'grep -q "cannot launch any F5 BIG-IP pay-as-you-go image yet" <<<"$out"'
out="$(RHEL_GA_ONLY=1 lab plan)"
check "RHEL 10.3 release (_HVM_GA) image found, beta skipped" 'grep -q "RHEL AMI: ami-rhel103ga  RHEL-10.3.0_HVM_GA-" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(NO_RHEL103=1 lab plan)"
check "no RHEL 10.3 in the region: says so and what exists"  'grep -q "no RHEL 10.3 pay-as-you-go AMI in us-east-1 (newest RHEL 10 here: RHEL-10.2.0_HVM-" <<<"$out"'
check "never a silent stop: every failure names its line"    '! grep -q "stopped at line" <<<"$out"'
out="$(LOW_QUOTA=1 lab plan)"
check "vCPU quota too low: stops with the fix"                'grep -q "Request increase (ask for 32)" <<<"$out"'
out="$(lab plan)"
check "plan: picks AMIs, checks quota, creates nothing"       'grep -q "plan complete: nothing was created" <<<"$out" && grep -q "F5 BIG-IP   ami-f5best2110 on m5.xlarge" <<<"$out" && grep -q "vCPU quota: 32 (the lab needs 16" <<<"$out" && ! grep -q "cloudformation deploy\|import-key-pair" "$SIM/aws.log"'

echo "[lab] build"
out="$(lab up)"
check "up ends READY"                                        'grep -q "RESULT: READY" <<<"$out" && ! grep -q "stopped at line" <<<"$out"'
check "RHEL 10.3 pay-as-you-go AMI (no beta)"                'grep -q "RHEL AMI: ami-rhel103 " <<<"$out"'
check "newest subscribed BIG-IP 17.5.1+ (skips Best Plus, Good, 17.1, BYOL)" 'grep -q "F5 BIG-IP AMI: ami-f5best2110 " <<<"$out" && [ "$(aws_state "s[\"stacks\"][\"aap-pqc-lab\"][\"params\"][\"BigIpAmiId\"]")" = ami-f5best2110 ] && [ "$(aws_state "s[\"stacks\"][\"aap-pqc-lab\"][\"params\"][\"BigIpInstanceType\"]")" = m5.xlarge ]'
check "BIG-IP image search: pay-as-you-go names only"        'grep -q "Name=name,Values=F5 BIGIP-\*PAYG\*" "$SIM/aws.log"'
check "registry test uses the Red Hat token endpoint"        'grep -q "sso.redhat.com/auth/realms/rhcc/protocol/redhat-docker-v2/auth" "$SIM/curl.log"'
check "no openssl needed on CloudShell"                      '! grep -q "openssl" aws/aap-pqc-lab.sh'
check "Windows Server 2025 from the SSM public parameter"    'grep -q "Windows AMI: ami-win2025" <<<"$out"'
check "lab key is RSA 3072, mode 600, imported (not created)" '[ "$(stat -c %a "$ST/lab-key.pem")" = 600 ] && ssh-keygen -lf "$ST/lab-key.pem.pub" | grep -q "^3072 .*(RSA)" && grep -q "import-key-pair" "$SIM/aws.log"'
check "browser IP passed to the stack"                       '[ "$(aws_state "s[\"stacks\"][\"aap-pqc-lab\"][\"params\"][\"BrowserCidr\"]")" = 198.18.7.7/32 ]'
check "stack tagged Project=aap-pqc-lab"                     '[ "$(aws_state "s[\"stacks\"][\"aap-pqc-lab\"][\"tags\"]")" = True ]'
check "no green image yet: says how to add it"               'grep -q "no green FIPS + PIV image yet" <<<"$out"'
check "installer got the setup, manifest and quoted secrets" '[ -f "$SIM/hosts/aap/aap/pqc/setup.tar.gz" ] && [ -f "$SIM/hosts/aap/aap/pqc/manifest.zip" ] && grep -q "^REGISTRY_USERNAME=11009103\\\\|aap-pqc$" "$SIM/hosts/aap/aap/pqc/install.env"'
inv="$(ls "$SIM"/hosts/aap/aap/pqc/ansible-automation-platform-containerized-setup-*/inventory-pqc)"
check "installer inventory: FQDN, no placeholders, manifest"  'grep -q "^aap.pqc.lab$" "$inv" && ! grep -v "^#" "$inv" | grep -q "<" && grep -q "^controller_license_file=.*/pqc/manifest.zip" "$inv"'
check "install.env and inventory are mode 600"               '[ "$(stat -c %a "$SIM/hosts/aap/aap/pqc/install.env")" = 600 ] && [ "$(stat -c %a "$inv")" = 600 ]'
check "BIG-IP admin password set over REST (instance ID), ready" 'grep -q "BIG-IP admin password set" <<<"$out" && grep -q "BIG-IP ready (config, license, provisioning)" <<<"$out" && [ "$(remote "s[\"bigip_password_via\"]")" = rest ] && ( . "$ST/secrets.env"; [ "$(remote "s[\"bigip_password\"]")" = "$BIGIP_PASSWORD" ] )'
check "CaC ran in the supported EE with the bootstrap"       'grep -q "ee-supported-rhel9" "$SIM/podman.log" && grep -q "pqc_casc_launch_bootstrap=true" "$SIM/podman.log"'
check "CaC secrets: lab key, BIG-IP password, tools IP, git" 'python3 -c "import json;s=json.load(open(\"$SIM/last-secrets.json\"));assert s[\"pqc_secret_bigip_password\"] and \"pqc_secret_ipsec_psk\" not in s and s[\"pqc_public_tools\"]==\"198.51.100.11\" and s[\"pqc_git_url\"]==\"https://github.com/mshaqi/AAP-PQC.git\" and s[\"pqc_green_deployed\"] is False"'
check "secrets.yml deleted from the AAP host after CaC"      '[ ! -e "$SIM/hosts/aap/aap/pqc/repo/casc/secrets.yml" ]'
check "secrets never logged by ssh/scp command lines"        '( . "$ST/secrets.env"; ! grep -q "$WINDOWS_PASSWORD\|$BIGIP_PASSWORD\|$AAP_ADMIN_PASSWORD" "$SIM/ssh.log" )'
check "bootstrap workflow checked and urls printed"          'grep -q "bootstrap workflow successful" <<<"$out" && grep -q "AAP 2.7 UI        https://198.51.100.10/" <<<"$out" && grep -q "Reports           https://198.51.100.11/reports/" <<<"$out"'
check "check rows: WinRM, BIG-IP, AAP, CaC, reports"         'grep -q "\[PASS\] Windows WinRM from the AAP host" <<<"$out" && grep -q "\[PASS\] BIG-IP iControl REST from the AAP host" <<<"$out" && grep -Eq "\[PASS\] AAP configuration \(as code\) +5 workflows, 28 job templates" <<<"$out" && grep -q "\[PASS\] Reports site" <<<"$out"'
out="$(lab up)"
check "second up: AAP not reinstalled, AMIs kept"           'grep -q "AAP 2.7 is already installed and answering" <<<"$out" && grep -q "keeping its AMIs" <<<"$out" && grep -q "RESULT: READY" <<<"$out"'
check "second up: BIG-IP password kept"                      'grep -q "BIG-IP admin password already set" <<<"$out"'

echo "[lab] day 2"
out="$(MYIP=198.18.0.5 lab check)"
check "check flags a new CloudShell IP"                      'grep -q "\[FAIL\] Security group allows this shell" <<<"$out"'
out="$(MYIP=198.18.0.5 lab run rhel)"
check "run follows the new IP, then launches E2E RHEL"       'grep -q "this shell.s public IP changed" <<<"$out" && grep -q "RESULT successful" <<<"$out" && grep -q "https://198.51.100.10/execution/jobs/workflow/101/output" <<<"$out"'
check "run used the workflow launch endpoint"                '[ "$(remote "s[\"launched\"][-1][\"path\"]")" = /workflow_job_templates/7/launch/ ]'
out="$(MYIP=198.18.0.5 lab run fips '{"pqc_scanner": "native"}')"
check "run passes extra vars to the launch"                  '[ "$(remote "s[\"launched\"][-1][\"data\"]")" = "{\"extra_vars\": {\"pqc_scanner\": \"native\"}}" ]'
out="$(MYIP=198.18.0.5 lab myip 198.18.9.9)"
check "myip updates the browser rule"                        '[ "$(aws_state "s[\"stacks\"][\"aap-pqc-lab\"][\"params\"][\"BrowserCidr\"]")" = 198.18.9.9/32 ]'
out="$(MYIP=198.18.0.5 lab secrets)"
check "secrets shows the AAP admin password"                 '( . "$ST/secrets.env"; grep -q "AAP admin       $AAP_ADMIN_PASSWORD" <<<"$out" )'
MYIP=198.18.0.5 lab stop >/dev/null
out="$(MYIP=198.18.0.5 lab check)"
check "stopped lab: check says start"                        'grep -q "fix first: ./aws/aap-pqc-lab.sh start" <<<"$out"'
out="$(MYIP=198.18.0.5 lab start)"
check "start brings it back"                                 'grep -q "lab running" <<<"$out" && MYIP=198.18.0.5 lab check | grep -q "RESULT: READY"'

echo "[lab] green FIPS + PIV image"
out="$(MYIP=198.18.0.5 lab green-ami ami-nope)"
check "an AMI not shared with the account is explained"      'grep -q "is not visible in us-east-1. In Image Builder, share the image" <<<"$out"'
out="$(MYIP=198.18.0.5 lab green-ami ami-green-shared)"
check "green-ami copies the shared image into the account"   'grep -q "copied: ami-copy1" <<<"$out" && grep -q "^GREEN_AMI=ami-copy1$" "$ST/settings.env"'
out="$(MYIP=198.18.0.5 lab green-ami ami-green-shared)"
check "green-ami again: reuses the copy"                     'grep -q "already copied: ami-copy1" <<<"$out"'
out="$(MYIP=198.18.0.5 lab up)"
check "up adds the FIPS + PIV host and reports FIPS mode"    'grep -q "green FIPS + PIV AMI: ami-copy1" <<<"$out" && grep -q "FIPS + PIV host: FIPS mode is on" <<<"$out" && grep -q "RESULT: READY" <<<"$out"'
check "inventory host fips-piv enabled in AAP"               'python3 -c "import json;assert json.load(open(\"$SIM/last-secrets.json\"))[\"pqc_green_deployed\"] is True"'
check "check counts 6 instances"                             'MYIP=198.18.0.5 lab check | grep -q "Instances running .*6 of 6"'

echo "[lab] without the BIG-IP, then adding it"
world; init >/dev/null
out="$(PQC_SKIP_BIGIP=1 lab up)"
check "PQC_SKIP_BIGIP=1 up: READY with 4 machines, no BIG-IP" 'grep -q "RESULT: READY" <<<"$out" && grep -q "Instances running .*4 of 4" <<<"$out" && ! grep -q "BIG-IP GUI" <<<"$out" && python3 -c "import json;assert json.load(open(\"$SIM/last-secrets.json\"))[\"pqc_bigip_deployed\"] is False"'
out="$(lab up)"
check "up again without the flag adds the BIG-IP"            'grep -q "F5 BIG-IP AMI: ami-f5best2110" <<<"$out" && grep -q "BIG-IP admin password set" <<<"$out" && grep -q "Instances running .*5 of 5" <<<"$out" && grep -q "BIG-IP GUI        https://198.51.100.20:8443/" <<<"$out" && python3 -c "import json;assert json.load(open(\"$SIM/last-secrets.json\"))[\"pqc_bigip_deployed\"] is True"'

echo "[lab] failures are explained"
world; init >/dev/null
out="$(INSTALL_FAIL=1 lab up)"
check "installer failure: log tail and how to rerun"         'grep -q "Not enough memory" <<<"$out" && grep -q "the installer is safe to rerun" <<<"$out"'
out="$(lab up)"
check "rerun after the fix completes"                        'grep -q "RESULT: READY" <<<"$out"'
world; init >/dev/null
out="$(FAKE_BIGIP_NO_IID=1 lab up)"
check "instance-ID login refused: tmsh over SSH sets it, READY" 'grep -q "BIG-IP admin password set" <<<"$out" && [ "$(remote "s[\"bigip_password_via\"]")" = ssh ] && grep -q "RESULT: READY" <<<"$out"'
world; init >/dev/null
out="$(FAKE_BIGIP_NO_IID=1 FAKE_BIGIP_NO_SSH=1 timeout 60 ./aws/aap-pqc-lab.sh up 2>&1)"
check "neither works: stops before AAP with where to look"   'grep -q "could not set the BIG-IP admin password" <<<"$out" && grep -q "Get system log" <<<"$out" && ! grep -q "RESULT: READY" <<<"$out"'
world; init >/dev/null
out="$(BOOTSTRAP_RESULT=failed lab up)"
check "bootstrap failure is reported with where to look"     'grep -q "bootstrap workflow ended .failed." <<<"$out"'

echo "[lab] clean"
world; init >/dev/null; lab up >/dev/null
MYIP=198.18.0.5 lab green-ami ami-green-shared >/dev/null
out="$(printf 'no\n' | lab clean)"
check "clean asks and keeps everything on no"                'grep -q "not confirmed; nothing deleted" <<<"$out" && [ -d "$ST" ]'
out="$(PQC_ASSUME_YES=1 lab clean)"
check "clean removes stack, key, AMI copy, snapshot, local"  'grep -q "RESULT: CLEAN" <<<"$out" && grep -q "green AMI copy ami-copy1 deregistered" <<<"$out" && grep -q "snapshot snap-copy1 deleted" <<<"$out" && [ ! -d "$ST" ]'
check "the user's setup files stay"                          '[ -f "$HOME/manifest_aap.zip" ] && [ -f "$HOME/ansible-automation-platform-containerized-setup-2.7-1.tar.gz" ]'
out="$(PQC_ASSUME_YES=1 lab clean)"
check "clean on an empty account: nothing to delete"         'grep -q "nothing to delete" <<<"$out" && grep -q "RESULT: CLEAN" <<<"$out"'

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "$FAILS TEST(S) FAILED"; fi
exit "$FAILS"
