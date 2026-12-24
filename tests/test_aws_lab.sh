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

mkman() {  # mkman <zip> aap|empty|expired|other : a manifest laid out like a console.redhat.com export
  python3 - "$@" <<'PY'
import io, json, sys, zipfile
path, kind = sys.argv[1], sys.argv[2]
ents = {
    "aap": ("Red Hat Ansible Automation Platform, Premium (100 Managed Nodes)", "MCT3695", "480", "2030-06-30T03:59:59.000+0000"),
    "expired": ("Red Hat Ansible Automation Platform, Standard (100 Managed Nodes)", "MCT3694", "480", "2024-06-30T03:59:59.000+0000"),
    "other": ("Red Hat Enterprise Linux Server, Premium", "RH00003", "69", "2030-06-30T03:59:59.000+0000"),
}
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z:
    z.writestr("export/consumer.json", json.dumps({"uuid": "c0ffee", "name": "aap-pqc"}))
    if kind in ents:
        name, sku, prod, end = ents[kind]
        z.writestr("export/entitlements/8a85f99a.json", json.dumps({
            "id": "8a85f99a", "quantity": 100, "startDate": "2024-01-01T05:00:00.000+0000", "endDate": end,
            "pool": {"productName": name, "productId": sku, "activeSubscription": True,
                     "providedProducts": [{"productId": prod, "productName": name}]}}))
with zipfile.ZipFile(path, "w") as z:
    z.writestr("consumer_export.zip", inner.getvalue()); z.writestr("signature", b"sig")
PY
}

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
  mkman "$HOME/manifest_aap.zip" aap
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
check "init names the AAP subscription in the manifest"      'grep -q "manifest: ~/manifest_aap.zip (Red Hat Ansible Automation Platform, Premium (100 Managed Nodes), quantity 100, ends 2030-06-30)" <<<"$out"'
check "init checks the registry service account"             'grep -q "registry.redhat.io accepts the service account" <<<"$out"'
check "settings and secrets are mode 600"                    '[ "$(stat -c %a "$ST/settings.env")" = 600 ] && [ "$(stat -c %a "$ST/secrets.env")" = 600 ]'
check "SonarQube password has a special character"           '( . "$ST/secrets.env"; [[ $SONAR_PASSWORD =~ [^a-zA-Z0-9] && ${#SONAR_PASSWORD} -ge 12 ]] )'
sed -i "s/^SONAR_PASSWORD=.*/SONAR_PASSWORD=PqOldPasswordNoSpecial7x/" "$ST/secrets.env"; init >/dev/null
check "a password from an older kit is upgraded, once"       'init >/dev/null; [ "$(grep -c "^SONAR_PASSWORD=PqOldPasswordNoSpecial7x-S$" "$ST/secrets.env")" = 1 ]'
check "registry user with | is stored shell-safe"            '( . "$ST/settings.env"; [ "$REGISTRY_USERNAME" = "11009103|aap-pqc" ] )'
check "generated passwords: 22 chars, upper+lower+digit"     '( . "$ST/secrets.env"; [ ${#WINDOWS_PASSWORD} = 22 ] && [[ $BIGIP_PASSWORD =~ [A-Z] && $BIGIP_PASSWORD =~ [a-z] && $BIGIP_PASSWORD =~ [0-9] ]] )'
out="$(BAD_REGISTRY=1 PQC_REGISTRY_USERNAME=x PQC_REGISTRY_PASSWORD=y bash -c 'rm -f "'"$ST"'/settings.env"; printf "n\n" | ./aws/aap-pqc-lab.sh init' 2>&1)"
check "a wrong registry token is refused at init"            'grep -q "refused the service account (HTTP 401)" <<<"$out"'
init >/dev/null

echo "[lab] guard rails before building"
cp "$HOME/manifest_aap.zip" "$ROOT/good.zip"
mkman "$HOME/manifest_aap.zip" empty; out="$(lab plan)"
check "manifest with no subscriptions: stops before building" 'grep -q "manifest_aap.zip contains no subscriptions" <<<"$out" && grep -q "management/subscription_allocations, Subscriptions tab >" <<<"$out" && grep -q "press Enter at the manifest question" <<<"$out" && grep -q "run ./aws/aap-pqc-lab.sh init" <<<"$out" && ! grep -q "cloudformation deploy" "$SIM/aws.log" && ! grep -q "stopped at line" <<<"$out"'
out="$(lab up)"
check "up refuses it too, before creating anything"          'grep -q "contains no subscriptions" <<<"$out" && ! grep -q "cloudformation deploy\\|create-key-pair" "$SIM/aws.log"'
mkman "$HOME/manifest_aap.zip" expired; out="$(lab plan)"
check "expired AAP subscription: says so"                    'grep -q "has no active Ansible Automation Platform subscription; it holds: Red Hat Ansible Automation Platform, Standard (100 Managed Nodes) (expired 2024-06-30)" <<<"$out"'
mkman "$HOME/manifest_aap.zip" other; out="$(lab plan)"
check "RHEL-only manifest: says it is not AAP"               'grep -q "Red Hat Enterprise Linux Server, Premium (not Ansible Automation Platform)" <<<"$out"'
printf 'junk' > "$HOME/manifest_aap.zip"; out="$(lab plan)"
check "a file that is not a zip: clear message"              'grep -q "is not a readable subscription manifest" <<<"$out" && ! grep -q "Traceback" <<<"$out"'
mkman "$HOME/manifest_aap.zip" empty; cp "$ROOT/good.zip" "$HOME/manifest_new.zip"
out="$(printf '%s\nn\n' "$HOME/manifest_new.zip" | PQC_REGISTRY_USERNAME='11009103|aap-pqc' PQC_REGISTRY_PASSWORD='eyJhbGciOi.payload_sig-x' PQC_BROWSER_IP=198.18.7.7 lab init)"
check "init with the empty manifest saved asks for the new one" 'grep -q "contains no subscriptions" <<<"$out" && grep -q "Fix: open it at https://access.redhat.com/management/subscription_allocations" <<<"$out" && grep -q "manifest: ~/manifest_new.zip (Red Hat Ansible" <<<"$out" && grep -q "^AAP_MANIFEST=.*manifest_new.zip" "$ST/settings.env"'
cp "$ROOT/good.zip" "$HOME/manifest_aap.zip"; PQC_AAP_MANIFEST="$HOME/manifest_aap.zip" init >/dev/null; rm -f "$HOME/manifest_new.zip"
out="$(lab plan)"
check "a good manifest passes plan"                          'grep -q "manifest: Red Hat Ansible Automation Platform, Premium" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(PRIVATE_REPO=1 lab up)"
check "a private/unpushed repo stops the build early"        'grep -q "AAP cannot read https://github.com/mshaqi/AAP-PQC.git" <<<"$out" && ! grep -q "cloudformation deploy" "$SIM/aws.log"'
out="$(NOT_SUBSCRIBED=1 lab up)"
check "F5 Marketplace subscription missing: clear fix"       'grep -q "account 111122223333 has no active F5 BIG-IP pay-as-you-go subscription (16 products tested" <<<"$out" && grep -q "F5 licenses AWS lists for this account: none" <<<"$out" && grep -q "https://aws.amazon.com/marketplace/pp/prodview-lphsy6izllsmq" <<<"$out" && ! grep -q "bring-your-own" <<<"$out" && ! grep -q "stopped at line" <<<"$out" && ! grep -q "cloudformation deploy" "$SIM/aws.log"'
out="$(NOT_SUBSCRIBED=1 F5_PRODUCTS=code-payggood25mbps lab plan)"
check "only GOOD subscribed (last in the catalog): found"    'grep -q "F5 BIG-IP   ami-f5good2110 on m5.xlarge" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(NOT_SUBSCRIBED=1 F5_PRODUCTS=code-paygbetter1gbps lab plan)"
check "only BETTER 1Gbps subscribed: found, newest release"  'grep -q "F5 BIG-IP AMI: ami-xBetter1Gbps2110 " <<<"$out" && grep -q "plan complete" <<<"$out"'
: > "$SIM/aws.log"; out="$(NOT_SUBSCRIBED=1 lab plan)"
check "one test launch per product, not per image"           '[ "$(grep -c "run-instances .*--image-id ami-\(f5\|x\)[^ ]*.*" "$SIM/aws.log")" -le 20 ]'
out="$(NOT_SUBSCRIBED=1 F5_PRODUCTS=code-byolallmodules1bootloc F5_LICENSES="F5 BIG-IP VE - ALL (BYOL, 1 Boot Location);AVAILABLE;2027-01-01T00:00:00|F5 BIG-IP Virtual Edition - BEST (PAYG, 25Mbps);AVAILABLE;2026-01-01T00:00:00" lab plan)"
check "says which F5 licenses it has: BYOL and an expired one" 'grep -q -- "- F5 BIG-IP VE - ALL (BYOL, 1 Boot Location): AVAILABLE, ends 2027-01-01" <<<"$out" && grep -q -- "- F5 BIG-IP Virtual Edition - BEST (PAYG, 25Mbps): EXPIRED, ends 2026-01-01" <<<"$out" && grep -q "bring-your-own-license image (F5 BIGIP-21.1.0" <<<"$out" && grep -q "license key from F5" <<<"$out"'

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
check "PQC_BIGIP_AMI not subscribed: subscription message"   'grep -q "no active F5 BIG-IP pay-as-you-go subscription" <<<"$out"'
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
st="$SIM/hosts/aap/aap/aap/controller/etc/settings.py"
check "installer's slirp4netns now pasta, SELinux option kept" 'grep -q "slirp4netns replaced by pasta in the controller settings" <<<"$out" && ! grep -q slirp4netns "$st" && grep -q "^DEFAULT_CONTAINER_RUN_OPTIONS = \[\"--network\", \"pasta\", \"--security-opt\", \"label=level:s0:c100,c200\"\]" "$st" && grep -q slirp4netns "$st.pqc-orig"'
check "controller task and web restarted, then answered"     '[ "$(remote "\",\".join(sorted(s[\"restarts\"]))")" = "automation-controller-task,automation-controller-web" ] && grep -q "controller answers again with the new job settings" <<<"$out"'
check "the manifest activated AAP (subscription named)"     'grep -q "AAP subscription: Red Hat Ansible Automation Platform, Premium (100 Managed Nodes)" <<<"$out"'
check "bootstrap workflow checked and urls printed"          'grep -q "bootstrap workflow successful" <<<"$out" && grep -q "AAP 2.7 UI        https://198.51.100.10/" <<<"$out" && grep -q "Reports           https://198.51.100.11/reports/" <<<"$out"'
check "check rows: WinRM, BIG-IP, AAP, CaC, reports"         'grep -q "\[PASS\] Job container network" <<<"$out" && grep -q "\[PASS\] Windows WinRM from the AAP host" <<<"$out" && grep -q "\[PASS\] BIG-IP iControl REST from the AAP host" <<<"$out" && grep -Eq "\[PASS\] AAP configuration \(as code\) +5 workflows, 28 job templates" <<<"$out" && grep -q "\[PASS\] Reports site" <<<"$out"'
out="$(lab up)"
check "second up: AAP not reinstalled, AMIs kept"           'grep -q "AAP 2.7 is already installed and answering" <<<"$out" && grep -q "keeping its AMIs" <<<"$out" && grep -q "RESULT: READY" <<<"$out"'
check "second up: BIG-IP password kept"                      'grep -q "BIG-IP admin password already set" <<<"$out"'
check "second up: job network already fixed, no restart"     'grep -q "job containers: no slirp4netns in the controller settings" <<<"$out" && [ "$(remote "len(s[\"restarts\"])")" = 2 ]'

echo "[lab] day 2"
out="$(MYIP=198.18.0.5 lab check)"
check "check flags a new CloudShell IP"                      'grep -q "\[FAIL\] Security group allows this shell" <<<"$out"'
out="$(MYIP=198.18.0.5 lab run rhel)"
check "run follows the new IP, then launches E2E RHEL"       'grep -q "this shell.s public IP changed" <<<"$out" && grep -q "RESULT successful" <<<"$out" && grep -q "https://198.51.100.10/execution/jobs/workflow/101/output" <<<"$out"'
check "run sends the survey's default answers"               '[ "$(remote "json.loads(s[\"launched\"][-1][\"data\"])[\"extra_vars\"]")" = "{'"'pqc_org_name': 'Agency', 'pqc_scanner': 'all'"'}" ]'
check "run used the workflow launch endpoint"                '[ "$(remote "s[\"launched\"][-1][\"path\"]")" = /workflow_job_templates/7/launch/ ]'
out="$(MYIP=198.18.0.5 lab run fips '{"pqc_scanner": "native"}')"
check "run: your answers replace the defaults"               '[ "$(remote "json.loads(s[\"launched\"][-1][\"data\"])[\"extra_vars\"]")" = "{'"'pqc_org_name': 'Agency', 'pqc_scanner': 'native'"'}" ]'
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
out="$(LOW_QUOTA=1 lab plan)"
check "adding it to a running lab: vCPU quota checked first" 'grep -q "adding the F5 BIG-IP to the running lab" <<<"$out" && grep -q "the lab needs 16" <<<"$out" && grep -q "Request increase" <<<"$out"'
out="$(PQC_BIGIP_AMI=ami-f5best1752 lab plan)"
check "PQC_BIGIP_AMI also counts on a running lab"           'grep -q "F5 BIG-IP   ami-f5best1752 on m5.xlarge" <<<"$out" && grep -q "plan complete" <<<"$out"'
out="$(DEPLOY_FAIL=1 lab up)"
check "a refused BIG-IP launch shows AWS's reason"           'grep -q "BigIpInstance.*simulated failure" <<<"$out" && grep -q "already running is unchanged" <<<"$out" && ! grep -q "RESULT: READY" <<<"$out"'
mv "$HOME/manifest_aap.zip" "$ROOT/kept.zip"
out="$(lab up)"
check "a running lab does not need the manifest file again"  'grep -q "RESULT: READY" <<<"$out" && ! grep -q "cannot activate AAP" <<<"$out"'
mv "$ROOT/kept.zip" "$HOME/manifest_aap.zip"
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
out="$(CASC_FAIL=1 lab up)"
check "a configuration error is shown in full, with the log"  'grep -q "fatal: \[localhost\]: FAILED!" <<<"$out" && grep -q "msg: |-" <<<"$out" && grep -q "username. is undefined" <<<"$out" && grep -q "less ~/pqc/casc.log" <<<"$out" && [ -f "$SIM/hosts/aap/aap/pqc/casc.log" ]'
out="$(lab casc)"
check "casc after the fix completes"                         'grep -q "AAP configured: 5 workflows" <<<"$out"'
world; init >/dev/null
out="$(BOOTSTRAP_RESULT=failed lab up)"
check "bootstrap failure is reported with where to look"     'grep -q "bootstrap workflow ended .failed." <<<"$out" && grep -q "failed job: PQC | Lab | 1 Setup tools (id 77)" <<<"$out" && grep -A2 "SonarQube accepted the password" <<<"$out" | grep -q "msg: refused"'

echo "[lab] no manifest: activate AAP in its own subscription screen"
world; rm -f "$HOME/manifest_aap.zip"
out="$(printf '\nn\n' | PQC_REGISTRY_USERNAME='11009103|aap-pqc' PQC_REGISTRY_PASSWORD='eyJhbGciOi.payload_sig-x' PQC_BROWSER_IP=198.18.7.7 lab init)"
check "init: Enter at the manifest question means no manifest" 'grep -q "no manifest: you activate AAP with your Red Hat login" <<<"$out" && grep -q "^AAP_MANIFEST=none$" "$ST/settings.env" && ! grep -q "not found" <<<"$out"'
out="$(lab plan)"
check "plan: activation comes after the install"             'grep -q "no manifest: after the install you activate AAP" <<<"$out" && grep -q "plan complete" <<<"$out"'
world; init >/dev/null
out="$(PQC_SKIP_BIGIP=1 INSTALL_FAIL=1 lab up)"
check "(a failed install left a manifest on the AAP host)"   '[ -f "$SIM/hosts/aap/aap/pqc/manifest.zip" ]'
out="$(PQC_AAP_MANIFEST=none init)"
check "PQC_AAP_MANIFEST=none init switches to no manifest"   'grep -q "^AAP_MANIFEST=none$" "$ST/settings.env"'
out="$(PQC_SKIP_BIGIP=1 lab up)"
inv="$(ls "$SIM"/hosts/aap/aap/pqc/ansible-automation-platform-containerized-setup-*/inventory-pqc)"
check "up installs without the manifest (old one removed)"   'grep -q "AAP installed" <<<"$out" && [ ! -f "$SIM/hosts/aap/aap/pqc/manifest.zip" ] && ! grep -q "^controller_license_file" "$inv"'
check "then stops and says how to activate, nothing configured" 'grep -q "ACTION NEEDED" <<<"$out" && grep -q "https://198.51.100.10/" <<<"$out" && grep -q "Service Account tab" <<<"$out" && grep -q "PQC_SKIP_BIGIP=1 ./aws/aap-pqc-lab.sh up" <<<"$out" && ! grep -q "Configuring AAP as code" <<<"$out" && ! grep -q "stopped at line" <<<"$out" && ! ( . "$ST/secrets.env"; grep -q "$AAP_ADMIN_PASSWORD" <<<"$out" )'
out="$(lab check)"
check "check shows the missing subscription"                 'grep -q "\[FAIL\] AAP subscription" <<<"$out" && grep -q "SKIP.*AAP configuration (as code)" <<<"$out"'
out="$(lab casc)"
check "casc also waits for the subscription"                 'grep -q "ACTION NEEDED" <<<"$out" && grep -q "./aws/aap-pqc-lab.sh casc" <<<"$out"'
python3 -c "import json;f='$SIM/remote.json';s=json.load(open(f));s['licensed']='Red Hat Ansible Automation Platform, Standard (100 Managed Nodes)';json.dump(s,open(f,'w'))"
out="$(PQC_SKIP_BIGIP=1 lab up)"
check "after activation, up continues and ends READY"        'grep -q "AAP 2.7 is already installed and answering" <<<"$out" && grep -q "AAP subscription: Red Hat Ansible Automation Platform, Standard" <<<"$out" && grep -q "\[PASS\] AAP subscription" <<<"$out" && grep -q "RESULT: READY" <<<"$out"'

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
