#!/usr/bin/env python3
"""Runs casc/configure.yml for real with ansible-playbook, the way aap-casc.sh runs it in the
execution environment, but against stand-in ansible.controller modules that record what they are
given, and a stand-in gateway that answers the ping. This catches what reading the YAML cannot:
how ansible-core templates the values on their way to the modules.

  * values that must reach AAP as literal Jinja (credential type injectors, the Windows and BIG-IP
    host variables) arrive literally, and do not fail with "'username' is undefined"
  * secrets from casc/secrets.yml reach the credentials
  * module_defaults point every module at the gateway, with certificate checks off (self-signed lab CA)
  * counts: 4 credential types, 28 job templates, 5 workflows, bootstrap launched only when asked

AAP 2.7's default execution environment runs ansible-core 2.16; run this with that version.
  python3 tests/test_casc_run.py
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FAILS = []
MODULES = ["credential_type", "credential", "organization", "execution_environment", "settings", "project", "inventory",
           "host", "group", "job_template", "workflow_job_template", "workflow_launch"]
MODULE_SRC = '''#!/usr/bin/python
# WANT_JSON
import json, os, sys
args = json.load(open(sys.argv[1]))
args = {k: v for k, v in args.items() if not k.startswith("_ansible")}
with open(os.environ["PQC_CASC_RECORD"], "a") as fh:
    fh.write(json.dumps({"module": "%s", "args": args}) + "\\n")
print(json.dumps({"changed": True, "id": 1, "status": "successful"}))
'''


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


class Gateway(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server API)
        body = b'{"version": "2.7", "pong": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def fake_collection(root):
    d = os.path.join(root, "ansible_collections", "ansible", "controller")
    os.makedirs(os.path.join(d, "plugins", "modules"))
    os.makedirs(os.path.join(d, "meta"))
    with open(os.path.join(d, "MANIFEST.json"), "w") as fh:
        json.dump({"collection_info": {"namespace": "ansible", "name": "controller", "version": "4.7.0"}}, fh)
    with open(os.path.join(d, "meta", "runtime.yml"), "w") as fh:
        fh.write("requires_ansible: '>=2.15'\naction_groups:\n  controller:\n" + "".join("    - %s\n" % m for m in MODULES))
    for m in MODULES:
        with open(os.path.join(d, "plugins", "modules", m + ".py"), "w") as fh:
            fh.write(MODULE_SRC % m)


def write_secrets(tmp, green, bigip):
    """casc/secrets.yml as aap-pqc-lab.sh writes it (the python inside secrets_yaml()), and the values in it."""
    secrets = {
        "pqc_secret_ssh_key": "-----BEGIN RSA PRIVATE KEY-----\nTESTKEY\n-----END RSA PRIVATE KEY-----\n",
        "pqc_secret_windows_password": "Pq{{win}}%pw'\"7x",  # braces and quotes must arrive unchanged
        "pqc_secret_bigip_password": "PqBigip12345678901237x",
        "pqc_secret_sonar_password": "Pq{% raw %}Sonar7x",
        "pqc_secret_registry_username": "11009103|aap-pqc",
        "pqc_secret_registry_password": "eyJ.token",
        "pqc_git_url": "https://github.com/mshaqi/AAP-PQC.git", "pqc_git_branch": "main",
        "pqc_public_tools": "198.51.100.11", "pqc_green_deployed": green, "pqc_bigip_deployed": bigip,
    }
    # secrets.yml written by the real code: the python inside secrets_yaml() in aws/aap-pqc-lab.sh
    src = open(os.path.join(REPO, "aws/aap-pqc-lab.sh")).read()
    body = src[src.index("secrets_yaml() {"):]
    body = body[body.index("<<'PY'\n") + 7:]
    body = body[:body.index("\nPY\n")]
    senv = dict(os.environ, KEY=secrets["pqc_secret_ssh_key"], WINDOWS_PASSWORD=secrets["pqc_secret_windows_password"],
                BIGIP_PASSWORD=secrets["pqc_secret_bigip_password"], SONAR_PASSWORD=secrets["pqc_secret_sonar_password"],
                REGISTRY_USERNAME=secrets["pqc_secret_registry_username"], REGISTRY_PASSWORD=secrets["pqc_secret_registry_password"],
                GIT_URL=secrets["pqc_git_url"], GIT_BRANCH="main", TOOLS="198.51.100.11",
                GREEN="true" if green else "", BIGIP="true" if bigip else "")
    sf = os.path.join(tmp, "secrets-%s-%s.yml" % (green, bigip))
    with open(sf, "w") as fh:
        fh.write(subprocess.run([sys.executable, "-c", body], env=senv, capture_output=True, text=True, check=True).stdout)
    return sf, secrets


def run(tmp, port, bootstrap, green, bigip):
    record = os.path.join(tmp, "record-%s-%s-%s.jsonl" % (bootstrap, green, bigip))
    sf, secrets = write_secrets(tmp, green, bigip)
    env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=os.path.join(tmp, "colls"), PQC_CASC_RECORD=record,
               AAP_HOSTNAME="http://127.0.0.1:%d" % port, AAP_USERNAME="admin", AAP_PASSWORD="PqAdmin1234567890123x",
               ANSIBLE_FORCE_COLOR="0", ANSIBLE_STDOUT_CALLBACK="default", ANSIBLE_CALLBACK_RESULT_FORMAT="yaml",
               ANSIBLE_CONFIG=os.path.join(tmp, "none.cfg"), ANSIBLE_LOCALHOST_WARNING="0", ANSIBLE_INVENTORY_UNPARSED_WARNING="0")
    p = subprocess.run(["ansible-playbook", "casc/configure.yml", "-e", "@" + sf, "-e",
                        "pqc_casc_launch_bootstrap=%s" % str(bootstrap).lower()],
                       cwd=REPO, env=env, capture_output=True, text=True, timeout=300)
    recs = []
    if os.path.exists(record):
        recs = [json.loads(line) for line in open(record)]
    return p, recs, secrets


def main():
    ver = subprocess.run(["ansible", "--version"], capture_output=True, text=True).stdout.split("\n")[0]
    print("[casc run] %s, stand-in ansible.controller modules" % ver)
    tmp = tempfile.mkdtemp()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        fake_collection(os.path.join(tmp, "colls"))
        p, recs, sec = run(tmp, srv.server_address[1], bootstrap=True, green=False, bigip=True)
        ok = p.returncode == 0
        check(ok, "configure.yml runs to the end (rc %d)" % p.returncode)
        if not ok:
            out = p.stdout + p.stderr
            i = out.find("fatal:")
            print("\n".join("       " + line for line in out[max(0, i):].splitlines()[:25]))
        by = {}
        for r in recs:
            by.setdefault(r["module"], []).append(r["args"])

        ct = {a["name"]: a for a in by.get("credential_type", [])}
        check(len(ct) == 4, "4 credential types (got %d)" % len(ct))
        win = ct.get("PQC Lab - Windows", {}).get("injectors", {}).get("env", {})
        check(win == {"PQC_WIN_USER": "{{ username }}", "PQC_WIN_PASSWORD": "{{ password }}"},
              "Windows credential type injects literal {{ username }} / {{ password }}: %s" % win)
        big = ct.get("PQC Lab - BIG-IP API", {}).get("injectors", {}).get("env", {})
        check(big.get("PQC_BIGIP_PASSWORD") == "{{ password }}", "BIG-IP credential type injectors stay literal")
        tpa = ct.get("PQC Lab - Trusted Profile Analyzer", {}).get("injectors", {}).get("env", {})
        check(tpa.get("PQC_TPA_API_URL") == "{{ api_url | default('') }}", "TPA injectors keep their filters literally")
        check(all(isinstance(a.get("inputs"), dict) and a["inputs"].get("fields") for a in ct.values()),
              "credential type inputs arrive as structures, not strings")

        cr = {a["name"]: a for a in by.get("credential", [])}
        check(cr.get("PQC Lab - Windows", {}).get("inputs", {}).get("password") == sec["pqc_secret_windows_password"],
              "Windows password reaches its credential unchanged (braces and quotes included)")
        check(cr.get("PQC Lab - BIG-IP API", {}).get("inputs", {}).get("password") == sec["pqc_secret_bigip_password"],
              "BIG-IP password reaches its credential")
        check(cr.get("PQC Lab - Lab Secrets", {}).get("inputs", {}).get("sonar_admin_password") == sec["pqc_secret_sonar_password"],
              "SonarQube password reaches its credential ({% raw %} inside stays literal)")
        check(cr.get("PQC Lab - Linux SSH", {}).get("inputs", {}).get("ssh_key_data") == sec["pqc_secret_ssh_key"],
              "lab SSH key reaches the machine credential")

        hosts = {a["name"]: a for a in by.get("host", [])}
        wv = hosts.get("win2025", {}).get("variables", {})
        check(wv.get("ansible_user") == "{{ lookup('ansible.builtin.env', 'PQC_WIN_USER') }}"
              and wv.get("ansible_password") == "{{ lookup('ansible.builtin.env', 'PQC_WIN_PASSWORD') }}",
              "win2025 host vars keep the env lookups for AAP to resolve at run time")
        bv = hosts.get("bigip", {}).get("variables", {})
        check(bv.get("ansible_python_interpreter") == "{{ ansible_playbook_python }}", "bigip host keeps {{ ansible_playbook_python }}")
        check(hosts.get("tools-server", {}).get("variables", {}).get("pqc_public_address") == "198.51.100.11",
              "tools-server gets its public address from secrets.yml")
        check(hosts.get("fips-piv", {}).get("enabled") is False and hosts.get("bigip", {}).get("enabled") is True,
              "enabled follows pqc_green_deployed / pqc_bigip_deployed")

        allmods = [a for v in by.values() for a in v]
        check(all(a.get("controller_host") == "http://127.0.0.1:%d" % srv.server_address[1] and a.get("validate_certs") is False
                  and a.get("controller_username") == "admin" for a in allmods),
              "module_defaults: every module gets the gateway URL, admin, validate_certs false")
        proj = by.get("project", [{}])[0]
        check(proj.get("scm_url") == "https://github.com/mshaqi/AAP-PQC.git", "project syncs the git URL from secrets.yml")
        check(len(by.get("job_template", [])) == 28, "28 job templates (got %d)" % len(by.get("job_template", [])))
        check(len(by.get("workflow_job_template", [])) == 5, "5 workflows (got %d)" % len(by.get("workflow_job_template", [])))
        jt = by.get("job_template", [])
        check(all(isinstance(a.get("survey_spec", {}), dict) for a in jt), "survey specs arrive as structures")
        check(all(isinstance(a.get("extra_vars"), dict) for a in jt), "extra_vars arrive as structures")
        check(len(by.get("workflow_launch", [])) == 1, "bootstrap launched when asked")
        check(not by.get("settings"), "no controller setting changed through the API (settings.py would override it)")

        p2, recs2, _ = run(tmp, srv.server_address[1], bootstrap=False, green=True, bigip=False)
        h2 = {r["args"]["name"]: r["args"] for r in recs2 if r["module"] == "host"}
        check(p2.returncode == 0 and not any(r["module"] == "workflow_launch" for r in recs2),
              "without bootstrap: runs, launches nothing")
        check(h2.get("fips-piv", {}).get("enabled") is True and h2.get("bigip", {}).get("enabled") is False,
              "green image on, BIG-IP off: host flags follow")
    finally:
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print("ALL CHECKS PASSED" if not FAILS else "%d CHECK(S) FAILED" % len(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
