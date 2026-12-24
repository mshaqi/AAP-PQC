#!/usr/bin/env python3
"""The whole network platform, end to end, with the real playbooks against a stand-in BIG-IP (mock_bigip.py):
reachability, before state (twice), preflight, discover, scan, remediate, verify, report, reset, and the failures a
new BIG-IP can show (wrong password, license not ready, release too old).
Needs OpenSSL 3.5 (PQC_OPENSSL_DIR). PQC_TEST_SSH=1 (root, sshd and sudo installed) reaches the tools and RHEL
hosts over real SSH as ec2-user, like AAP does; otherwise they are local connections."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_integration as T   # noqa: E402

REPO, PB, check = T.REPO, T.PB, T.check
SSH = os.environ.get("PQC_TEST_SSH") == "1"
PASSWORD = "Aa1" + "x" * 16 + "$'\"%"      # characters that break careless quoting
ADDR = {"tools-server": "127.0.0.11", "rhel10": "127.0.0.12", "bigip": "127.0.0.20"}


def aap_inventory(work):
    """The inventory AAP builds from casc/vars/20_project_inventory.yml, without Windows and the green image."""
    yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))
    doc = yaml.safe_load(open(os.path.join(REPO, "casc", "vars", "20_project_inventory.yml")))
    hosts, groups = {}, {}
    for h in doc["controller_hosts"]:
        if h["name"] not in ADDR:
            continue
        v = dict(h["variables"], ansible_host=ADDR[h["name"]])
        if "pqc_public_address" in v:
            v["pqc_public_address"] = "127.0.0.11"
        if v["ansible_connection"] == "ssh":
            if SSH:
                v.update(ansible_ssh_private_key_file=work + "/id", ansible_port=2222, ansible_python_interpreter="/usr/bin/python3")
            else:
                v.update(ansible_connection="local", ansible_python_interpreter=sys.executable)
        hosts[h["name"]] = v
    for g in doc["controller_groups"]:
        groups[g["name"]] = {"hosts": {n: {} for n in g["hosts"] if n in hosts}}
    inv = os.path.join(work, "inventory")
    os.makedirs(inv)
    os.symlink(os.path.join(PB, "group_vars"), os.path.join(inv, "group_vars"))
    yaml.safe_dump({"all": {"hosts": hosts, "children": groups, "vars": doc["controller_inventories"][0]["variables"]}}, open(os.path.join(inv, "hosts.yml"), "w"))
    return inv


def script(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, 0o755)


def main():
    odir, over = T.find_openssl()
    if not odir:
        print("SKIPPED: needs OpenSSL 3.5 (set PQC_OPENSSL_DIR)")
        return 0
    ossl = os.path.join(odir, "openssl")
    work = tempfile.mkdtemp(prefix="aap-pqc-net-")
    os.chmod(work, 0o755)
    sys.stdout.reconfigure(line_buffering=True)
    print("[0] %s, hosts over %s, work %s" % (over, "SSH" if SSH else "local connections", work))
    procs = []
    bindir = "/usr/local/bin" if SSH else work + "/bin"
    os.makedirs(bindir, exist_ok=True)
    ports = {k: T.free_port() for k in ("mgmt", "vip", "inner", "app")}
    if SSH:
        ports.update(mgmt=8443, vip=443)
    env = dict(os.environ, PATH=bindir + ":" + odir + ":" + os.path.dirname(sys.executable) + ":" + os.environ.get("PATH", ""),
               ANSIBLE_CONFIG=os.path.join(REPO, "ansible.cfg"), ANSIBLE_HOST_KEY_CHECKING="False", ANSIBLE_LOCALHOST_WARNING="False",
               ANSIBLE_DEPRECATION_WARNINGS="False", ANSIBLE_NOCOLOR="1", PQC_BIGIP_USER="admin", PQC_BIGIP_PASSWORD=PASSWORD)
    for k in [k for k in env if k.lower() in ("http_proxy", "https_proxy", "all_proxy")]:
        del env[k]   # everything here is on this machine
    # what the RHEL hosts have and this machine does not: the policy tool, podman + CBOMkit-theia, OpenSSL 3.5 as "openssl"
    policy, log = work + "/policy", work + "/pqc-tls.log"
    open(policy, "w").write("DEFAULT:NO-PQ\n")
    open(log, "w").close()
    script(bindir + "/update-crypto-policies", "#!/bin/sh\ncat %s\n" % policy)
    script(bindir + "/podman", "#!/bin/sh\nfor f in \"${3%%:*}\"/x; do :; done\necho '{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,"
                               "\"components\":[{\"type\":\"cryptographic-asset\",\"name\":\"bigip-vip\",\"cryptoProperties\":{\"assetType\":\"certificate\"}}]}'\n")
    if SSH:
        script(bindir + "/openssl", "#!/bin/sh\nexec %s \"$@\"\n" % ossl)
    extra = work + "/extra.yml"
    ext = {"pqc_store": work + "/srv/pqc", "pqc_www_dir": work + "/www/reports", "pqc_tls_log": log, "pqc_bigip_backend_port": ports["app"],
           "pqc_bigip_vip_port": ports["vip"], "pqc_bigip_mgmt_port": ports["mgmt"], "pqc_org_name": "Agency"}
    yaml.safe_dump(ext, open(extra, "w"))
    for name, addr in (("bigip", ADDR["bigip"]), ("app", ADDR["rhel10"])):
        subprocess.run([ossl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=localhost.localdomain", "-addext",
                        "subjectAltName=IP:" + addr, "-keyout", "%s/%s.key" % (work, name), "-out", "%s/%s.crt" % (work, name)], check=True, capture_output=True)
    inv = aap_inventory(work)

    def play(name, run, **more):
        args = ["-i", inv, "-e", "@" + extra, "-e", json.dumps(dict(more, awx_workflow_job_id=run)), os.path.join(PB, name + ".yml")]
        rc, out = T.ansible(env, *args)
        open("%s/%s-%s.log" % (work, run, name), "w").write(out)
        return rc, out

    app = {"p": None}

    def app_server(pol):
        """The rhel10 app server under a crypto policy (what PQC | E2E | RHEL changes)."""
        open(policy, "w").write(pol + "\n")
        if app["p"]:
            app["p"].kill()
            app["p"].wait()
        groups = "X25519:secp256r1:secp384r1" if "NO-PQ" in pol else "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1"
        app["p"] = subprocess.Popen([ossl, "s_server", "-accept", "%s:%d" % (ADDR["rhel10"], ports["app"]), "-www", "-quiet", "-cert", work + "/app.crt",
                                     "-key", work + "/app.key", "-groups", groups], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(app["p"])
        time.sleep(0.5)

    big = {"p": None}
    journal = work + "/journal"

    def bigip(version, *flags, password=PASSWORD):
        if big["p"]:
            big["p"].terminate()
            big["p"].wait()
            subprocess.run(["pkill", "-f", "s_server -accept 127.0.0.1:%d" % ports["inner"]], check=False)
            time.sleep(0.5)
        open(journal, "w").close()
        big["p"] = subprocess.Popen([sys.executable, os.path.join(HERE, "mock_bigip.py"), "--version", version, "--address", ADDR["bigip"], "--cert",
                                     work + "/bigip.crt", "--key", work + "/bigip.key", "--openssl", ossl, "--backend", "%s:%d" % (ADDR["rhel10"], ports["app"]),
                                     "--backend-log", log, "--password", password, "--journal", journal, "--mgmt-port", str(ports["mgmt"]),
                                     "--vip-port", str(ports["vip"]), "--inner-port", str(ports["inner"])] + list(flags))
        procs.append(big["p"])
        for _ in range(50):
            time.sleep(0.1)
            if subprocess.run(["curl", "-ks", "-o", "/dev/null", "--noproxy", "*", "https://%s:%d/" % (ADDR["bigip"], ports["mgmt"])], check=False).returncode == 0:
                break

    def tail(out):
        m = re.search(r"^(fatal|failed|ERROR).*", out, re.M | re.S)
        return "\n" + (m.group(0)[:2500] if m else out[-1500:])

    def e2e(run, **more):
        """PQC | E2E | Network, node by node; returns {phase: rc} and stops where the workflow would."""
        res = {}
        rc, out = play("lab_90_reset", run, pqc_prepare="network", **more)   # the workflow's first node
        check(rc == 0, "run %s starts with the reset node: %s" % (run, (re.search(r"(NOTHING TO RESET|RESET): [^\"'\n]*", out) or [tail(out)])[0]))
        for ph in ("pqc_10_preflight", "pqc_20_discover", "pqc_30_scan", "pqc_40_remediate", "pqc_50_verify", "pqc_60_report"):
            rc, out = play(ph, run, pqc_platform="network", pqc_scanner="cbomkit", **more)
            res[ph] = rc
            check(rc == 0, "run %s %s (rc %d)%s" % (run, ph, rc, "" if rc == 0 else tail(out)))
            if rc and ph != "pqc_50_verify":
                break
        return res

    def ev(run, name):
        p = "%s/srv/pqc/runs/wf%s/network/bigip/%s.json" % (work, run, name)
        return json.load(open(p)) if os.path.exists(p) else {}

    def proofs(run):
        return {p["id"]: p["result"] for p in ev(run, "proofs") or []}

    try:
        if SSH:
            procs.append(start_sshd(work))
        app_server("DEFAULT:NO-PQ")

        print("\n[1] BIG-IP 17.5.1.2, app server not remediated yet")
        bigip("17.5.1.2")
        rc, out = play("lab_00_reachability", 1)
        check(rc == 0 and "BIG-IP 17.5.1.2" in out, "reachability: AAP reaches the BIG-IP over iControl REST%s" % ("" if rc == 0 else tail(out)))
        rc, out = play("lab_20_prepare_targets", 1, pqc_prepare="network")
        check(rc == 0, "before state on a factory-fresh BIG-IP%s" % ("" if rc == 0 else tail(out)))
        refused = [ln for ln in open(journal) if re.search(r" (4|5)\d\d ", ln) and " 404 " not in ln]
        check(not refused, "BIG-IP accepted every request of the before state%s" % ("" if not refused else ": %s" % refused))
        rc, out = play("lab_90_reset", 1, pqc_prepare="network")
        check(rc == 0, "reset runs on top of it%s" % ("" if rc == 0 else tail(out)))
        e2e(11)
        b, a, p = ev(11, "before.summary"), ev(11, "after.summary"), proofs(11)
        check(b.get("score") == 50 and ev(11, "remediate").get("accepted") == ["X25519MLKEM768:P256:X25519:P384"],
              "before %s%%; 17.5.1 takes X25519MLKEM768 and refuses the newer names" % b.get("score"))
        check(p.get("vip-pq-kex") == "pass" and p.get("vip-default") == "pass" and p.get("vip-legacy") == "pass" and p.get("traffic") == "pass"
              and p.get("vip-nist-hybrid") == "warn" and p.get("server-side") == "warn", "proofs: %s" % p)
        check(a.get("score") == 83, "after %s%%: only the hop to the unremediated app server is left" % a.get("score"))

        print("\n[2] The same BIG-IP after PQC | E2E | RHEL (app server policy DEFAULT)")
        app_server("DEFAULT")
        rc, out = play("lab_90_reset", 1, pqc_prepare="network")
        check(rc == 0 and ev(11, "before.summary"), "reset for the next audience%s" % ("" if rc == 0 else tail(out)))
        e2e(12)
        b, a, p = ev(12, "before.summary"), ev(12, "after.summary"), proofs(12)
        check(b.get("score") == 50 and a.get("score") == 100, "before %s%%, after %s%%" % (b.get("score"), a.get("score")))
        e2e(13)
        b, a = ev(13, "before.summary"), ev(13, "after.summary")
        check(b.get("score") == 50 and a.get("score") == 100, "the same workflow a second time: before %s%%, after %s%% again" % (b.get("score"), a.get("score")))
        e2e(14, pqc_start_fresh="false")
        b, a = ev(14, "before.summary"), ev(14, "after.summary")
        check(b.get("score") == 100 and a.get("score") == 100, "a third time, keeping the machine as it is: before %s%%, after %s%%" % (b.get("score"), a.get("score")))

        def writes():
            return sum(1 for ln in open(journal) if not ln.startswith("GET"))

        n = writes()
        rc, out = play("lab_90_reset", 15, pqc_prepare="network", pqc_lab_inventory=False)
        check(rc == 0 and writes() == n and "not marked as the lab" in out, "on an inventory that is not the lab, a workflow never resets a machine")
        rc, out = play("lab_90_reset", 15, pqc_prepare="windows")
        check(rc == 0 and writes() == n, "resetting another platform leaves the BIG-IP alone")
        rc, out = play("lab_90_reset", "", pqc_prepare="network", pqc_lab_inventory=False)
        check(rc == 0 and writes() > n, "the reset job launched alone always resets")
        check(p.get("server-side") == "pass", "the app server's log proves the hybrid server side")
        page = "%s/www/reports/wf12/network/index.html" % work
        html = open(page).read() if os.path.exists(page) else ""
        check(all(t in html for t in (">50<small>", ">100<small>", "BIG-IP to the app server", "FIPS 140-3", ">Fixed<")) and "Undefined" not in html,
              "report page: 50%% to 100%%, both hops, FIPS section (%d bytes)" % len(html))

        print("\n[2b] A virtual server from an older kit: address translation off, no request reaches the app (seen live)")
        rest = ["curl", "-ks", "--noproxy", "*", "-u", "admin:" + PASSWORD, "-H", "Content-Type: application/json", "-X", "PATCH", "-d",
                '{"translateAddress": "disabled", "translatePort": "disabled"}', "https://%s:%d/mgmt/tm/ltm/virtual/~Common~pqc_vs" % (ADDR["bigip"], ports["mgmt"])]
        subprocess.run(rest, check=True, capture_output=True)
        e2e(16, pqc_start_fresh="false")
        b, a, pf = ev(16, "before.summary"), ev(16, "after.summary"), {x["check"]: x["status"] for x in ev(16, "preflight") or []}
        traffic = next((c for c in b.get("checks", []) if c["id"] == "traffic"), {})
        check(pf.get("Requests reach the app through the BIG-IP") == "WARN" and traffic.get("detail") == "HTTP 000 (address translation is off)",
              "preflight warns and the report says why: %s" % traffic.get("detail"))
        check(a.get("score") == 100 and proofs(16).get("traffic") == "pass", "remediate repairs it without a reset: after %s%%" % a.get("score"))
        subprocess.run(rest, check=True, capture_output=True)
        e2e(17)
        check(ev(17, "before.summary").get("score") == 50 and ev(17, "after.summary").get("score") == 100, "with the reset: 50% to 100%")

        print("\n[3] BIG-IP 21.1.0: NIST-curve hybrids too; check mode changes nothing")
        bigip("21.1.0.4")
        rc, out = play("lab_20_prepare_targets", 1, pqc_prepare="network")
        check(rc == 0, "before state%s" % ("" if rc == 0 else tail(out)))
        n = writes()
        e2e(20, pqc_remediation_mode="check")
        page = "%s/www/reports/wf20/network/index.html" % work
        check(writes() == n and ev(20, "remediate").get("accepted") == []
              and ev(20, "after.summary").get("score") == ev(20, "before.summary").get("score")
              and os.path.exists(page) and "nothing was changed" in open(page).read(), "check mode: the plan and a report, nothing written to the BIG-IP")
        e2e(21)
        b, a, p = ev(21, "before.summary"), ev(21, "after.summary"), proofs(21)
        check(b.get("score") == 50 and ev(21, "remediate").get("accepted", [])[-1:] == ["X25519MLKEM768:P256MLKEM768:P384MLKEM1024:P256:X25519:P384"],
              "before %s%%; the cipher rule ends up like the live 21.1.0.4" % b.get("score"))
        check(a.get("score") == 100 and p.get("vip-nist-hybrid") == "pass", "after %s%%, FIPS-style clients get a NIST-curve hybrid: %s" % (a.get("score"), p.get("vip-nist-hybrid")))

        print("\n[4] What a new BIG-IP can get wrong")
        bigip("17.5.1.2", "--not-ready")
        rc, out = play("lab_20_prepare_targets", 1, pqc_prepare="network")
        check(rc != 0 and "BIG-IP not ready" in out, "license still running: says so and stops")
        rc, out = play("pqc_10_preflight", 31, pqc_platform="network")
        check(rc != 0 and "BIG-IP ready (config, license, provisioning)" in out, "preflight shows the same")
        bigip("17.1.3.1")
        rc, out = play("pqc_10_preflight", 32, pqc_platform="network")
        check(rc != 0 and "TMOS supports hybrid ML-KEM" in out, "17.1: preflight stops the workflow")
        bigip("17.5.1.2", password="another-password")
        rc, out = play("lab_00_reachability", 33)
        check(rc != 0 and "PQC Lab - BIG-IP API credential" in out, "wrong password: reachability names the credential")
        leaks = [f for f in os.listdir(work) if f.endswith(".log") and PASSWORD in open(os.path.join(work, f), errors="replace").read()]
        check(not leaks, "the BIG-IP password never shows in job output%s" % ("" if not leaks else ": %s" % leaks))
    finally:
        for p in procs:
            p.terminate()
        subprocess.run(["pkill", "-f", "s_server -accept 127.0.0.1:%d" % ports["inner"]], check=False)
        if SSH:
            for f in ("update-crypto-policies", "podman", "openssl"):
                os.remove(os.path.join(bindir, f))
    print("\n%s  (%d failures)  work: %s" % ("ALL TESTS PASSED" if not T.FAILS else "TESTS FAILED", len(T.FAILS), work))
    if not T.FAILS and not os.environ.get("PQC_TEST_KEEP"):
        shutil.rmtree(work, ignore_errors=True)
    return 1 if T.FAILS else 0


def start_sshd(work):
    subprocess.run("id ec2-user >/dev/null 2>&1 || useradd -m ec2-user; echo 'ec2-user ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ec2-user;"
                   "mkdir -p /run/sshd ~ec2-user/.ssh; ssh-keygen -q -t rsa -b 3072 -N '' -f %s/id; ssh-keygen -q -t ed25519 -N '' -f %s/hostkey;"
                   "cp %s/id.pub ~ec2-user/.ssh/authorized_keys; chown -R ec2-user ~ec2-user/.ssh; chmod 700 ~ec2-user/.ssh" % (work, work, work), shell=True, check=True)
    return subprocess.Popen(["/usr/sbin/sshd", "-D", "-p", "2222", "-h", work + "/hostkey", "-o", "StrictModes=no", "-o", "PidFile=none"])


if __name__ == "__main__":
    sys.exit(main())
