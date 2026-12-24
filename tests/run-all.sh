#!/usr/bin/env bash
# Every offline check of the repository, in the order a reviewer would want them.
#   tests/run-all.sh            (needs: pip install ansible-core ansible ansible-lint yamllint cfn-lint shellcheck-py jsonschema)
#   PQC_OPENSSL_DIR=/opt/openssl35/bin tests/run-all.sh   to include the live OpenSSL 3.5 integration test
#   PQC_CONTROLLER_COLLECTIONS=<dir> tests/run-all.sh     to run the CaC with the real ansible.controller modules (AAP 2.5+ copy)
set -u
cd "$(dirname "$0")/.." || exit 2
export ANSIBLE_COLLECTIONS_PATH="${ANSIBLE_COLLECTIONS_PATH:-$HOME/.ansible/collections}"
rc=0
step() { printf '\n=== %s\n' "$1"; shift; if "$@"; then echo "--- PASS"; else echo "--- FAIL"; rc=1; fi; }
step "yamllint"                    yamllint -s .
step "ansible-lint (production)"   ansible-lint --nocolor -q
step "syntax-check every playbook" bash -c 'for p in playbooks/[lp]*.yml casc/configure.yml; do ansible-playbook -i localhost, --syntax-check "$p" >/dev/null || { echo "$p"; exit 1; }; done'
step "cfn-lint"                    cfn-lint aws/aap-pqc-lab.yaml
step "RHEL user-data scripts"       python3 tests/check_userdata.py
step "shellcheck"                  shellcheck -e SC2016,SC2012 aws/aap-pqc-lab.sh aws/remote/*.sh tests/*.sh
step "python compile"              python3 -m py_compile playbooks/library/*.py playbooks/filter_plugins/*.py playbooks/test_plugins/*.py tools/*.py tests/*.py
step "variables used are defined"  python3 tests/check_vars.py
step "config as code"              python3 tests/test_casc.py
step "config as code, run"         python3 tests/test_casc_run.py
step "config as code, real modules" python3 tests/test_casc_real.py   # PQC_CONTROLLER_COLLECTIONS=<dir with ansible_collections/ansible/controller>
step "launch every survey (API)"   python3 tests/test_launch.py
step "parsers and expressions"     python3 tests/test_expressions.py
step "AWS build script (fake AWS)" bash tests/test_aws_lab.sh
step "integration (OpenSSL 3.5)"   python3 tests/test_integration.py
step "network end to end (BIG-IP)" python3 tests/test_network_e2e.py   # PQC_TEST_SSH=1 as root: over real SSH
exit $rc
