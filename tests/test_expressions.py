#!/usr/bin/env python3
"""Runs the set_fact chains of the task files that parse device output, with Ansible's own
templating engine and this repository's filter/test plugins, against realistic command and API
output. This is where quoting, regex escaping and type conversion mistakes show up.

  python3 tests/test_expressions.py
"""
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PB = os.path.join(REPO, "playbooks")
FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def setup_ansible():
    from ansible.plugins.loader import filter_loader, init_plugin_loader, test_loader
    init_plugin_loader([])
    filter_loader.add_directory(os.path.join(PB, "filter_plugins"))
    test_loader.add_directory(os.path.join(PB, "test_plugins"))


def run_set_facts(task_file, variables, only=None):
    """Evaluate every set_fact task of task_file in order (others are skipped), like Ansible would."""
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar
    tasks = yaml.safe_load(open(os.path.join(PB, task_file)))
    v = dict(variables)
    for t in tasks:
        body = t.get("ansible.builtin.set_fact") or t.get("set_fact")
        if body is None or (only and not any(o in t.get("name", "") for o in only)):
            continue
        tm = Templar(loader=DataLoader(), variables=v)
        if "when" in t and not tm.template("{{ %s }}" % t["when"]):
            continue
        for k, val in body.items():
            v[k] = tm.template(val)
            tm = Templar(loader=DataLoader(), variables=v)
    return v


def base_vars():
    gv = yaml.safe_load(open(os.path.join(PB, "group_vars", "all.yml")))
    gv.update({"inventory_hostname": "bigip", "groups": {"tools": ["tools-server"], "f5_bigip": ["bigip"], "bigip_backends": ["rhel10"]},
               "hostvars": {"tools-server": {"ansible_host": "10.50.1.11", "pqc_public_address": "203.0.113.20"},
                            "rhel10": {"ansible_host": "10.50.1.12"}},
               "ansible_host": "10.50.1.20"})
    return gv


def main():
    setup_ansible()

    print("[bigip] tasks/network/bigip_facts.yml (iControl REST answers, BIG-IP 17.5.1.2)")

    def uri(key, status, body):
        return {"item": {"key": key}, "status": status, "json": body, "changed": False}

    def stats(path, entries):
        return {"kind": "tm:sys:%s:stats" % path, "entries": {"https://localhost/mgmt/tm/sys/%s/0" % path:
                {"nestedStats": {"entries": {k: {"description": v} for k, v in entries.items()}}}}}

    def bigip_raw(version="17.5.1.2", dh="X25519MLKEM768:P256:X25519:P384", ready="yes", tmopts=("dont-insert-empty-fragments",), up=True):
        if not up:
            return {"results": [{"item": {"key": k}, "failed": True, "status": -1,
                                 "msg": "Status code was -1 and not [200, 404]: Request failed: <urlopen error [Errno 111] Connection refused>"}
                                for k in ("version", "ready", "rule", "group", "clientssl", "serverssl", "virtual", "fips")]}
        prof = {"defaultsFrom": "/Common/clientssl", "cipherGroup": "/Common/pqc_group", "ciphers": "none", "tmOptions": list(tmopts),
                "cert": "/Common/default.crt", "certKeyChain": [{"name": "default", "cert": "/Common/default.crt", "key": "/Common/default.key"}]}
        return {"results": [
            uri("version", 200, stats("version", {"Build": "0.0.5", "Edition": "Point Release 2", "Product": "BIG-IP",
                                                  "Title": "Main Package", "Version": version})),
            uri("ready", 200, stats("ready", {"configReady": "yes", "licenseReady": ready, "provisionReady": "yes"})),
            uri("rule", 200, {"kind": "tm:ltm:cipher:rule:rulestate", "name": "pqc_rule", "fullPath": "/Common/pqc_rule",
                              "cipher": "DEFAULT", "dhGroups": dh, "signatureAlgorithms": "DEFAULT"}),
            uri("group", 200, {"name": "pqc_group", "allow": [{"name": "/Common/pqc_rule"}]}),
            uri("clientssl", 200, dict(prof, name="pqc_clientssl")),
            uri("serverssl", 200, dict(prof, name="pqc_serverssl", defaultsFrom="/Common/serverssl")),
            uri("virtual", 200, {"name": "pqc_vs", "destination": "/Common/0.0.0.0:443", "mask": "any", "pool": "/Common/pqc_pool"}),
            uri("fips", 404, {"code": 404, "message": "01020036:3: The requested db variable (security.fips140.compliance) was not found."}),
        ]}

    v = run_set_facts("tasks/network/bigip_facts.yml", dict(base_vars(), pqc_bigip_raw=bigip_raw()))
    b = v["pqc_bigip"]
    check(b["version"] == "17.5.1.2" and b["build"] == "0.0.5" and b["product"] == "BIG-IP", "version: %s %s build %s" % (b["product"], b["version"], b["build"]))
    check(b["ready_ok"] in (True, "True") and b["ready"] == {"config": "yes", "license": "yes", "provision": "yes"}, "sys ready: %s" % b["ready"])
    check(b["rule"]["dh_groups"] == "X25519MLKEM768:P256:X25519:P384" and b["clientssl"]["tls13"] in (True, "True")
          and b["serverssl"]["tls13"] in (True, "True"), "cipher rule and TLS 1.3 on both profiles")
    check(b["fips"] in (False, "False") and b["clientssl"]["cert"] == "/Common/default.crt", "FIPS db variable missing -> off; default certificate seen")
    b2 = run_set_facts("tasks/network/bigip_facts.yml", dict(base_vars(), pqc_bigip_raw=bigip_raw(ready="no", tmopts=("dont-insert-empty-fragments", "no-tlsv1.3"))))["pqc_bigip"]
    check(b2["ready_ok"] in (False, "False") and b2["clientssl"]["tls13"] in (False, "False"), "licensing not done and no-tlsv1.3 are both seen")
    b3 = run_set_facts("tasks/network/bigip_facts.yml", dict(base_vars(), pqc_bigip_raw=bigip_raw(up=False)))["pqc_bigip"]
    check(b3["version"] == "?" and b3["ready_ok"] in (False, "False") and b3["reachable"] in (False, "False"), "BIG-IP unreachable -> version ?, not ready")

    print("[bigip] tasks/network/preflight.yml")

    def facts(**kw):   # preflight includes bigip_facts.yml; run that first, like Ansible would
        return run_set_facts("tasks/network/bigip_facts.yml", dict(base_vars(), pqc_bigip_raw=bigip_raw(**kw)))["pqc_bigip"]
    pf = run_set_facts("tasks/network/preflight.yml", dict(base_vars(), pqc_bigip=facts(), pqc_pf_backend={"stdout": "200"}, pqc_pf_through={"stdout": "200"}))
    rows = {r["check"]: r["status"] for r in pf["pqc_preflight"]}
    check(all(x == "PASS" for x in rows.values()) and len(rows) == 5, "17.5.1.2 ready, app answers: %s" % rows)
    check("NIST-curve hybrids need 21.1" in pf["pqc_preflight"][1]["detail"], "17.5.1.2 detail says NIST hybrids need 21.1")
    old = run_set_facts("tasks/network/preflight.yml", dict(base_vars(), pqc_bigip=facts(version="17.1.3"), pqc_pf_backend={"stdout": "000"}, pqc_pf_through={"stdout": "000"}))
    st = [r["status"] for r in old["pqc_preflight"]]
    check(st[1] == "FAIL" and st[3] == "FAIL" and st[4] == "WARN", "17.1.3 and a dead app server fail: %s" % st)
    new = run_set_facts("tasks/network/preflight.yml", dict(base_vars(), pqc_bigip=facts(version="21.1.0"), pqc_pf_backend={"stdout": "200"}, pqc_pf_through={"stdout": "200"}))
    check("also NIST-curve hybrids" in new["pqc_preflight"][1]["detail"], "21.1.0 detail: also NIST-curve hybrids")

    print("[bigip] tasks/network/backend_facts.yml (nginx $ssl_curve on the app server)")
    for raw, want, hyb in (("0x11ec", "X25519MLKEM768", True), ("X25519MLKEM768", "X25519MLKEM768", True), ("0x11eb", "SecP256r1MLKEM768", True),
                           ("x25519", "X25519", False), ("prime256v1", "secp256r1", False)):
        line = 'line=2026-12-23T01:02:03+00:00 10.50.1.20 TLSv1.3 TLS_AES_256_GCM_SHA384 curve=%s "GET / HTTP/1.1" 200' % raw
        o = run_set_facts("tasks/network/backend_facts.yml", dict(base_vars(), pqc_bigip_http={"stdout": "200 0"},
                          pqc_bigip_backend_raw={"stdout_lines": ["policy=DEFAULT", line]}))["pqc_bigip_backend_obs"]
        check(o["group"] == want and o["hybrid"] in (hyb, str(hyb)) and o["protocol"] == "TLSv1.3" and o["http_status"] == "200",
              "curve=%s -> %s (hybrid %s)" % (raw, o["group"], o["hybrid"]))
    o = run_set_facts("tasks/network/backend_facts.yml", dict(base_vars(), pqc_bigip_http={"stdout": ""},
                      pqc_bigip_backend_raw={"stdout_lines": ["policy=DEFAULT:NO-PQ", "line="]}))["pqc_bigip_backend_obs"]
    check(o["group"] == "" and o["http_status"] == "" and o["backend_policy"] == "DEFAULT:NO-PQ", "no request logged -> nothing claimed")

    print("[bigip] tasks/network/remediate.yml (what BIG-IP accepted)")
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar
    rem = yaml.safe_load(open(os.path.join(PB, "tasks/network/remediate.yml")))
    blk = next(t for t in rem if t.get("block"))["block"]
    dbg = next(t for t in blk if t["name"].endswith("what BIG-IP accepted"))["ansible.builtin.debug"]["msg"]
    acc = next(t for t in rem if t["name"].endswith("save the plan"))["vars"]["ev_data"]["accepted"]
    gv = base_vars()
    res = {"results": [{"item": gv["pqc_bigip_dh_after"][0], "status": 200}, {"item": gv["pqc_bigip_dh_after"][1], "status": 400},
                       {"item": gv["pqc_bigip_dh_after"][2], "status": 400}]}
    tm = Templar(loader=DataLoader(), variables=dict(gv, pqc_bigip_dh=res))
    check(tm.template(acc) == ["X25519MLKEM768:P256:X25519:P384"], "17.5.1: only the X25519 hybrid string is accepted")
    check(tm.template(dbg)[0] == "X25519MLKEM768:P256:X25519:P384 -> HTTP 200", "debug line: %s" % tm.template(dbg)[0])
    res21 = {"results": [dict(r, status=200) for r in res["results"]]}
    tm = Templar(loader=DataLoader(), variables=dict(gv, pqc_bigip_dh=res21))
    check(tm.template(acc)[-1] == "X25519MLKEM768:P256rMLKEM768:P384rMLKEM1024:P256:X25519:P384", "21.1: the NIST-curve string is the last accepted")
    check(all(x.split(":")[0] == "X25519MLKEM768" and x.endswith("P256:X25519:P384") for x in gv["pqc_bigip_dh_after"])
          and "MLKEM" not in gv["pqc_bigip_dh_before"].upper() and "DEFAULT" not in gv["pqc_bigip_dh_before"],
          "hybrid first after remediation, classical kept after it; explicit classical groups before (no DEFAULT)")
    ready404 = dict(bigip_raw())
    ready404["results"] = [r if r["item"]["key"] != "ready" else uri("ready", 404, {"code": 404}) for r in ready404["results"]]
    b4 = run_set_facts("tasks/network/bigip_facts.yml", dict(base_vars(), pqc_bigip_raw=ready404))["pqc_bigip"]
    check(b4["ready_ok"] in (True, "True") and "not available" in str(b4["ready"]), "a release without sys/ready does not block")

    print("[piv] tasks/fips/piv_verify.yml (ssh -I pkcs11 login, password refusal)")
    reg = {"pqc_piv_login": {"rc": 0, "stdout": "PIV-LOGIN-OK\npivadmin", "stdout_lines": ["PIV-LOGIN-OK", "pivadmin"],
                             "stderr": "debug1: kex: algorithm: mlkem768nistp256-sha256\ndebug1: Authenticated to 10.50.1.13",
                             "stderr_lines": ["debug1: kex: algorithm: mlkem768nistp256-sha256", "debug1: Authenticated to 10.50.1.13 ([10.50.1.13]:22) using \"publickey\"."]},
           "pqc_piv_pw": {"rc": 255, "stderr": "pivadmin@10.50.1.13: Permission denied (publickey).",
                          "stderr_lines": ["pivadmin@10.50.1.13: Permission denied (publickey)."]},
           "pqc_piv_as": {"rc": 0, "stdout": "Profile ID: sssd\nEnabled features:\n- with-smartcard\n- with-smartcard-required",
                          "stdout_lines": ["Profile ID: sssd", "Enabled features:", "- with-smartcard", "- with-smartcard-required"]},
           "pqc_address": "10.50.1.13"}
    piv = run_set_facts("tasks/fips/piv_verify.yml", dict(base_vars(), **reg))["pqc_piv"]
    check(piv["token_login_ok"] in (True, "True") and "mlkem768nistp256-sha256" in piv["token_login_detail"],
          "token login: %s" % piv["token_login_detail"])
    check(piv["password_refused"] in (True, "True") and piv["smartcard_required"] in (True, "True"), "password refused, smart card required")
    reg_bad = dict(reg, pqc_piv_pw={"rc": 255, "stderr": "Permission denied (publickey,password).", "stderr_lines": ["Permission denied (publickey,password)."]})
    piv = run_set_facts("tasks/fips/piv_verify.yml", dict(base_vars(), **reg_bad))["pqc_piv"]
    check(piv["password_refused"] in (False, "False"), "a server still offering 'password' is NOT counted as PIV-enforced")

    print("[preflight] tasks/rhel/preflight.yml parser")
    out = ["openssl=3.5.4", "mlkem=6", "mldsa=3", "sshkex=3", "policy=DEFAULT:NO-PQ", "fips=0", "nginx=yes", "libreswan=5.4.2"]
    v = run_set_facts("tasks/rhel/preflight.yml", dict(base_vars(), pqc_pf={"stdout_lines": out},
                                                       ansible_facts={"distribution_version": "10.3"}), only=["parse"])
    check(v["pqc_pf_kv"]["policy"] == "DEFAULT:NO-PQ" and v["pqc_pf_kv"]["libreswan"] == "5.4.2",
          "key=value parsing keeps values with ':' -> %s" % v["pqc_pf_kv"]["policy"])

    print("[vars] group_vars expressions")
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar
    gv = base_vars()
    gv.update({"inventory_hostname": "rhel10", "ansible_host": "10.50.1.12",
               "ansible_facts": {"fqdn": "rhel10.pqc.lab", "hostname": "rhel10", "default_ipv4": {"address": "10.50.1.12"}}})
    tm = Templar(loader=DataLoader(), variables=gv)
    san = tm.template(gv["pqc_san"])
    check(san == "DNS:rhel10,IP:10.50.1.12,DNS:rhel10.pqc.lab", "pqc_san = %s" % san)
    check(tm.template(gv["pqc_run_key"]) == "adhoc", "pqc_run_key outside a workflow = adhoc")
    tm = Templar(loader=DataLoader(), variables=dict(gv, awx_workflow_job_id=88))
    check(tm.template(gv["pqc_run_key"]) == "wf88" and tm.template(gv["pqc_run_dir"]).endswith("/runs/wf88/rhel"), "inside workflow 88: wf88")
    check(tm.template(gv["pqc_reports_url"]) == "https://203.0.113.20/reports", "reports URL uses the tools host's public IP")

    print("[tools] lab_10_setup_tools.yml: which Sonar cryptography jar is installed")
    plays = yaml.safe_load(open(os.path.join(PB, "lab_10_setup_tools.yml")))
    t = next(t for p in plays for t in p.get("tasks", []) if t.get("name") == "Plugin download URL")
    expr = t["ansible.builtin.set_fact"]["pqc_sonar_jar_url"]
    u = "https://github.com/cbomkit/sonar-cryptography/releases/download/1.8.0/"
    def pick(names):
        rel = {"json": {"tag_name": "1.8.0", "assets": [{"name": n, "browser_download_url": u + n} for n in names]}}
        return Templar(loader=DataLoader(), variables=dict(gv, pqc_sonar_rel=rel)).template(expr)
    many = ["sonar-cryptography-lib-1.8.0.jar", "sonar-cryptography-plugin-1.8.0-cpp.jar", "sonar-cryptography-plugin-1.8.0-sources.jar",
            "sonar-cryptography-plugin-1.8.0-javadoc.jar", "sonar-cryptography-plugin-1.8.0-go.jar", "sonar-cryptography-plugin-1.8.0.jar",
            "sonar-cryptography-plugin-1.8.0.jar.sha256", "cbom-example.json"]
    check(pick(many) == u + "sonar-cryptography-plugin-1.8.0.jar", "15-asset release: the default plugin jar, not lib/cpp/go/sources")
    check(pick(["sonar-cryptography-plugin-1.8.0-go.jar", "sonar-cryptography-plugin-1.8.0-cpp.jar"]) == u + "sonar-cryptography-plugin-1.8.0-go.jar",
          "no default jar: a non-C++ plugin build")
    check(pick(["sonar-cryptography-lib-1.8.0.jar", "notes.txt"]) == "", "no plugin jar at all: empty, so the assert stops with the asset list")

    print("\n%s" % ("ALL CHECKS PASSED" if not FAILS else "%d FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(PB, "filter_plugins"))
    sys.exit(main())
