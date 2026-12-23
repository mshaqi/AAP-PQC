#!/usr/bin/env python3
"""Integration test on one machine with OpenSSL 3.5 (no AWS, no AAP):

  1. the lab PKI and certificate tasks (tasks/common/pki.yml, issue_cert.yml) run for real
  2. OpenSSL 3.5 servers stand in for each platform, before and after remediation:
       RHEL before (classical), RHEL after (ML-DSA + RSA dual identity, hybrid ML-KEM),
       FIPS host after (ECDSA P-384, NIST-curve hybrids only), Windows before/after (Schannel groups),
       F5 BIG-IP virtual server before/after (17.5.1: X25519MLKEM768; 21.1: + NIST-curve hybrids), management HTTPS
  3. the real TLS probe module runs the lab's probe sets (group_vars) against them
  4. the assessment, CBOM, FIPS 140-3 and proof filters judge the results
  5. every CBOM validates against the official CycloneDX 1.6 JSON schema
  6. playbooks/pqc_60_report.yml runs for all four platforms: merged CBOMs (native + CBOMkit-theia +
     Sonar cryptography), ML-DSA-87 signed evidence pack, HTML reports and the run index

  python3 tests/test_integration.py [--keep DIR]    (needs OpenSSL 3.5: PQC_OPENSSL or /opt/openssl35/bin)
"""
import argparse
import copy
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PB = os.path.join(REPO, "playbooks")
sys.path.insert(0, os.path.join(PB, "library"))
sys.path.insert(0, os.path.join(PB, "filter_plugins"))
sys.path.insert(0, HERE)

import fixtures as F                # noqa: E402
import pqc as flt                   # noqa: E402
import pqc_tls_probe as tls_mod     # noqa: E402
import pqc_ssh_probe as ssh_mod     # noqa: E402
import platform_fixtures as P       # noqa: E402

FAILS = []
OPENSSL_DIRS = [os.environ.get("PQC_OPENSSL_DIR", ""), "/opt/openssl35/bin", "/usr/bin"]


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def find_openssl():
    for d in OPENSSL_DIRS:
        exe = os.path.join(d, "openssl") if d else ""
        if exe and os.path.exists(exe):
            out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout
            if out.startswith("OpenSSL 3.") and int(out.split()[1].split(".")[1]) >= 5:
                return d, out.strip()
    return None, None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def templar(variables):
    from ansible.parsing.dataloader import DataLoader
    from ansible.template import Templar
    return Templar(loader=DataLoader(), variables=variables)


def ansible(env, *args):
    proc = subprocess.run(["ansible-playbook"] + list(args), capture_output=True, text=True, env=env, cwd=REPO)
    return proc.returncode, proc.stdout + proc.stderr


def schema_validator():
    import jsonschema
    from referencing import Registry, Resource
    sdir = os.path.join(HERE, "schemas")
    registry = Registry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
        res = Resource.from_contents(json.load(open(os.path.join(sdir, name))))
        registry = registry.with_resource(name, res)
        registry = registry.with_resource("http://cyclonedx.org/schema/" + name, res)
    schema = json.load(open(os.path.join(sdir, "bom-1.6.schema.json")))
    return jsonschema.Draft7Validator(schema, registry=registry)


def schema_errors(validator, doc):
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path), e.message[:160]) for e in validator.iter_errors(doc)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", default=None, help="keep the work folder here")
    args = ap.parse_args()
    odir, over = find_openssl()
    if not odir:
        print("SKIPPED: needs OpenSSL 3.5 (set PQC_OPENSSL_DIR)")
        return 0
    print("[0] using %s (%s)" % (over, odir))
    work = args.keep or tempfile.mkdtemp(prefix="aap-pqc-it-")
    if args.keep:
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
    ossl = os.path.join(odir, "openssl")
    env = dict(os.environ, PATH=odir + ":" + os.path.dirname(sys.executable) + ":" + os.environ.get("PATH", ""),
               ANSIBLE_CONFIG=os.path.join(REPO, "ansible.cfg"), ANSIBLE_HOST_KEY_CHECKING="False",
               ANSIBLE_LOCALHOST_WARNING="False", ANSIBLE_DEPRECATION_WARNINGS="False", ANSIBLE_NOCOLOR="1")
    ext = {"pqc_store": work + "/srv/pqc", "pqc_www_dir": work + "/www/reports", "awx_workflow_job_id": 4242,
           "pqc_cert_dir": work + "/etc/{{ inventory_hostname }}/pki/nginx",
           "pqc_key_dir": work + "/etc/{{ inventory_hostname }}/pki/nginx/private"}
    inv_dir = os.path.join(work, "inventory")
    os.makedirs(inv_dir)
    os.symlink(os.path.join(PB, "group_vars"), os.path.join(inv_dir, "group_vars"))
    local = {"ansible_connection": "local", "ansible_host": "127.0.0.1", "ansible_python_interpreter": sys.executable}
    inv = {"all": {"children": {
        "tools": {"hosts": {"tools-server": dict(local, pqc_public_address="127.0.0.1")}},
        "rhel_targets": {"hosts": {"rhel10": dict(local)}},
        "fips_piv": {"hosts": {"fips-piv": dict(local)}},
        "windows": {"hosts": {"win2025": dict(local)}},
        "f5_bigip": {"hosts": {"bigip": dict(local)}},
        "bigip_backends": {"hosts": {"rhel10": {}}}}}}
    yaml.safe_dump(inv, open(os.path.join(inv_dir, "hosts.yml"), "w"))
    extra = os.path.join(work, "extra.yml")
    yaml.safe_dump(ext, open(extra, "w"))

    print("\n[1] Lab PKI and certificate issuance (the real task files)")
    # run it from playbooks/ like the job templates do, so template and file lookups resolve the same way
    it_pb = os.path.join(PB, "_it_pki.yml")
    shutil.copy(os.path.join(HERE, "integration", "pki.yml"), it_pb)
    try:
        rc, out = ansible(env, "-i", inv_dir, "-e", "@" + extra, it_pb)
    finally:
        os.remove(it_pb)
    check(rc == 0, "pki.yml + issue_cert.yml ran (rc %d)%s" % (rc, "" if rc == 0 else "\n" + out[-3000:]))
    if rc:
        return finish(work, args)
    pki = work + "/srv/pqc/pki"
    cert = lambda h, n: (work + "/etc/%s/pki/nginx/%s-%s.crt" % (h, h, n), work + "/etc/%s/pki/nginx/private/%s-%s.key" % (h, h, n))
    for d, alg in (("legacy-ca", "rsaEncryption"), ("pqc-ca", "ML-DSA-87"), ("fips-ca", "id-ecPublicKey")):
        txt = subprocess.run([ossl, "x509", "-in", "%s/%s/ca.crt" % (pki, d), "-noout", "-text"], capture_output=True, text=True).stdout
        check(alg in txt and "CA:TRUE" in txt, "%s is a CA with %s" % (d, alg))
    for h, n, alg in (("rhel10", "rsa", "rsaEncryption"), ("rhel10", "mldsa", "ML-DSA-65"), ("fips-piv", "ecdsa", "id-ecPublicKey")):
        txt = subprocess.run([ossl, "x509", "-in", cert(h, n)[0], "-noout", "-text"], capture_output=True, text=True).stdout
        check(alg in txt and "IP Address:127.0.0.1" in txt and "DNS:%s" % h in txt, "%s %s leaf: %s, SAN has the probe address" % (h, n, alg))
        v = subprocess.run([ossl, "verify", "-CAfile", pki + "/trust-bundle.pem", cert(h, n)[0]], capture_output=True, text=True)
        check(v.returncode == 0, "%s %s leaf chains to the trust bundle" % (h, n))
    check(oct(os.stat(cert("rhel10", "mldsa")[1]).st_mode & 0o777) == "0o600", "private keys are mode 600")

    print("\n[2] OpenSSL 3.5 servers for each platform")
    servers = {
        "rhel-before": ["-cert", cert("rhel10", "rsa")[0], "-key", cert("rhel10", "rsa")[1], "-groups", "X25519:secp256r1:secp384r1"],
        "rhel-after": ["-cert", cert("rhel10", "mldsa")[0], "-key", cert("rhel10", "mldsa")[1],
                       "-dcert", cert("rhel10", "rsa")[0], "-dkey", cert("rhel10", "rsa")[1],
                       "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1"],
        "fips-before": ["-cert", cert("fips-piv", "rsa")[0], "-key", cert("fips-piv", "rsa")[1], "-groups", "secp256r1:secp384r1"],
        "fips-after": ["-cert", cert("fips-piv", "ecdsa")[0], "-key", cert("fips-piv", "ecdsa")[1],
                       "-dcert", cert("fips-piv", "rsa")[0], "-dkey", cert("fips-piv", "rsa")[1],
                       "-groups", "SecP256r1MLKEM768:SecP384r1MLKEM1024:secp256r1:secp384r1"],
        "win-before": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1], "-groups", "X25519:secp256r1:secp384r1"],
        "win-after": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1],
                      "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1"],
        # BIG-IP virtual server (RSA default certificate). DEFAULT dh-groups prefer P-256; after remediation the
        # cipher rule puts the hybrid groups first (17.5.1: X25519MLKEM768 only; 21.1: + NIST-curve hybrids).
        "bigip-before": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1], "-groups", "secp256r1:X25519:secp384r1"],
        "bigip-1751": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1],
                       "-groups", "X25519MLKEM768:secp256r1:X25519:secp384r1"],
        "bigip-2110": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1],
                       "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:secp256r1:X25519:secp384r1"],
        "bigip-mgmt": ["-cert", cert("win2025", "rsa")[0], "-key", cert("win2025", "rsa")[1], "-groups", "X25519:secp256r1"],
    }
    procs, ports = [], {}
    try:
        for name, opts in servers.items():
            ports[name] = free_port()
            procs.append(subprocess.Popen([ossl, "s_server", "-accept", "127.0.0.1:%d" % ports[name], "-www", "-quiet"] + opts,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        check(all(wait_port(p) for p in ports.values()), "%d TLS servers listening" % len(ports))

        gv = yaml.safe_load(open(os.path.join(PB, "group_vars", "all.yml")))
        gv.update({"pqc_pki_dir": pki, "inventory_hostname": "rhel10", "groups": {"tools": ["tools-server"]},
                   "hostvars": {"tools-server": {"ansible_host": "127.0.0.1"}}, "ansible_host": "127.0.0.1"})
        tm = templar(gv)
        probes = {k: tm.template(gv[k]) for k in ("pqc_discovery_probes", "pqc_verify_probes", "pqc_verify_probes_fips",
                                                    "pqc_verify_probes_windows", "pqc_verify_probes_network")}
        probes["mgmt"] = [{"name": "default-client"}]

        def run(port_name, probe_set, strict_name="127.0.0.1"):
            return {"changed": False, "endpoints": tls_mod.run_probes({
                "host": "127.0.0.1", "ports": [ports[port_name]], "probes": probes[probe_set],
                "verify_name": strict_name, "timeout": 8, "openssl": ossl})}

        def by(reg, name):
            return next(p for p in reg["endpoints"][0]["probes"] if p["name"] == name)

        print("\n[3] Real probes and the lab's judgement")
        r_before = run("rhel-before", "pqc_discovery_probes")
        r_after_d = run("rhel-after", "pqc_discovery_probes")
        r_after_v = run("rhel-after", "pqc_verify_probes")
        f_before_v = run("fips-before", "pqc_verify_probes_fips")
        f_after_v = run("fips-after", "pqc_verify_probes_fips")
        w_before_v = run("win-before", "pqc_verify_probes_windows")
        w_after_v = run("win-after", "pqc_verify_probes_windows")
        n_before = run("bigip-before", "pqc_verify_probes_network")
        n_1751 = run("bigip-1751", "pqc_verify_probes_network")
        n_2110 = run("bigip-2110", "pqc_verify_probes_network")
        n_mgmt = run("bigip-mgmt", "mgmt")
        check(by(r_before, "default")["group"] == "X25519" and not by(r_before, "pq-kex")["handshake"],
              "RHEL before: default client X25519, hybrid-only client refused")
        check(by(r_after_v, "pq-client")["group"] == "X25519MLKEM768" and by(r_after_v, "pq-client")["peer_signature_type"] == "mldsa65"
              and by(r_after_v, "pq-client")["verify_code"] == 0,
              "RHEL after: PQ client gets X25519MLKEM768 + ML-DSA-65, chain and IP verified -> %s/%s/%s" % (
                  by(r_after_v, "pq-client")["group"], by(r_after_v, "pq-client")["peer_signature_type"], by(r_after_v, "pq-client")["verify_code"]))
        leg = by(r_after_v, "legacy-client")
        check(leg["handshake"] and leg["verify_code"] == 0 and "rsa" in str(leg["peer_signature_type"]).lower(),
              "RHEL after: legacy client still served the RSA identity (dual certificate) -> %s / %s" % (leg["peer_signature_type"], leg["group"]))
        check(by(f_after_v, "pq-client")["group"] in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024")
              and not by(f_after_v, "x25519-hybrid-client")["handshake"],
              "FIPS after: NIST hybrid negotiated (%s), X25519MLKEM768-only client refused" % by(f_after_v, "pq-client")["group"])
        check(by(w_after_v, "x25519-hybrid-client")["group"] == "X25519MLKEM768" and by(w_after_v, "legacy-client")["handshake"],
              "Windows after: X25519MLKEM768 for browser-style clients, legacy clients still connect")

        meta = lambda h, ph, extra=None: dict({"host": h, "address": "127.0.0.1", "phase": ph, "run_id": "wf4242",
                                               "generated_at": "2026-12-22T15:00:00Z", "profile": "nist", "role": "target",
                                               "identity_ports": [ports["rhel-after"]], "platform": None}, **(extra or {}))
        # RHEL scans (emulated host, see platform_fixtures)
        s_b, s_a = P.rhel_scan("before"), P.rhel_scan("after")
        ssh_b = P.ssh_reg("127.0.0.1", "curve25519-sha256", False)
        ssh_a = P.ssh_reg("127.0.0.1", "mlkem768x25519-sha256", True)
        sum_b = flt.pqc_assess(s_b, r_before, ssh_b, meta("rhel10", "before", {"platform": "rhel"}))
        sum_a = flt.pqc_assess(s_a, r_after_d, ssh_a, meta("rhel10", "after", {"platform": "rhel"}))
        check(sum_b["score"] < sum_a["score"] == 100, "RHEL score %s%% -> %s%%" % (sum_b["score"], sum_a["score"]))
        pr = {p["id"]: p["result"] for p in flt.pqc_proofs(r_after_v, ssh_a, s_a, meta("rhel10", "after"))}
        check(pr.get("tls-pq-kex") == "pass" and pr.get("tls-pq-auth") == "pass" and pr.get("tls-legacy") == "pass" and pr.get("ssh-kex") == "pass",
              "RHEL proofs: %s" % pr)

        fips_raw = P.fips_raw(True)
        cmvp = yaml.safe_load(open(os.path.join(PB, "vars", "fips_cmvp.yml")))["pqc_fips_cmvp"]
        panel = flt.pqc_fips_panel(fips_raw, cmvp, "rhel-10")
        check(panel["mode"] and panel["policy_is_fips"] and panel["provider"] and not panel["validated"],
              "FIPS panel: mode on, FIPS policy, provider '%s', CMVP status '%s' (not claimed as validated)" % (
                  (panel["provider"] or {}).get("name"), panel["cmvp_status"]))
        panel9 = flt.pqc_fips_panel(fips_raw, cmvp, "rhel-9")
        check(panel9["validated"] and panel9["cmvp_cert"], "RHEL 9 entry: Active CMVP certificate #%s" % panel9["cmvp_cert"])
        ssh_multi = {"RHEL 10.3 admin client": P.ssh_multi("mlkem768nistp256-sha256"), "AAP execution environment": P.ssh_multi("ecdh-sha2-nistp256")}
        fp = flt.pqc_fips_proofs(f_after_v, ssh_multi, P.piv_ok(), panel, meta("fips-piv", "after"))
        fr = {p["id"]: p["result"] for p in fp}
        check(fr["fips-mode"] == "pass" and fr["fips-tls-hybrid"] == "pass" and fr["fips-x25519-refused"] == "pass"
              and fr["fips-validation"] == "info", "FIPS proofs: %s" % {k: v for k, v in fr.items() if k.startswith("fips-")})
        ssh_res = {k: v for k, v in fr.items() if k.startswith("fips-ssh-")}
        check([ssh_res[k] for k in sorted(ssh_res)] == ["warn", "pass"] and any("AAP" in k for k in ssh_res),
              "FIPS SSH: admin client hybrid pass; EE without NIST hybrids is a warning, not a failure")
        check(fr.get("piv-token-login") == "pass" and fr.get("piv-password-refused") == "pass", "PIV proofs: token login, password refused")
        fb = {p["id"]: p["result"] for p in flt.pqc_fips_proofs(f_before_v, {}, {}, panel, meta("fips-piv", "before"))}
        check(fb["fips-tls-hybrid"] == "fail", "FIPS before: hybrid proof fails")

        win_b, win_a = P.win_discovery("before"), P.win_discovery("after")
        wm = lambda ph: meta("win2025", ph, {"platform": "windows", "min_ubr": gv["pqc_windows_min_ubr"]})
        wsum_b = flt.pqc_win_assess(win_b, w_before_v, wm("before"))
        wsum_a = flt.pqc_win_assess(win_a, w_after_v, wm("after"))
        check(wsum_b["score"] < wsum_a["score"] == 100, "Windows score %s%% -> %s%%" % (wsum_b["score"], wsum_a["score"]))
        one = P.win_discovery("after")  # what the lab's Windows Server 2025 returned: six names in one string
        one["schannel"]["curves_enabled"] = one["schannel"]["hybrid_enabled"] = [" ".join(one["schannel"]["curves_enabled"])]
        w1 = flt.pqc_win_assess(one, w_after_v, wm("after"))
        check(w1["score"] == 100 and w1["windows"]["first_curve"] == "X25519_MLKEM768" and len(w1["windows"]["hybrid_enabled"]) == 3,
              "Windows groups returned as one string: still read as names, score %s%%" % w1["score"])
        wr = {p["id"]: p["result"] for p in flt.pqc_win_proofs(w_after_v, win_a, wm("after"))}
        check(wr == {"tls-pq-kex": "pass", "tls-x25519-hybrid": "pass", "tls-legacy": "pass", "tls-pq-auth": "info"}, "Windows proofs: %s" % wr)
        wrb = {p["id"]: p["result"] for p in flt.pqc_win_proofs(w_before_v, win_b, wm("before"))}
        check(wrb["tls-pq-kex"] == "fail" and wrb["tls-legacy"] == "pass", "Windows before: PQ fails, legacy passes")
        old = P.win_discovery("before")
        old["os"]["ubr"] = 32000
        check(next(c for c in flt.pqc_win_assess(old, w_before_v, wm("before"))["checks"] if c["id"] == "win_update")["result"] == "fail",
              "Windows build older than KB5099536 is flagged")

        nm = lambda ph: meta("bigip", ph, {"platform": "network", "vip_port": ports["bigip-1751"], "backend": "rhel10",
                                           "min_version": "17.5.1", "nist_hybrid_version": "21.1", "tls12_bug_fixed": ["17.5.1.8", "21.0.0"]})
        bf_b, bf_a, bf_21 = P.bigip_facts("before"), P.bigip_facts("after"), P.bigip_facts("after", "21.1.0")
        be_b, be_a = P.bigip_backend("before"), P.bigip_backend("after")
        check(not by(n_before, "pq-client")["handshake"] and by(n_before, "default-client")["group"] in ("X25519", "secp256r1")
              and by(n_before, "legacy-client")["handshake"], "BIG-IP before: hybrid-only client refused, default %s, legacy ok"
              % by(n_before, "default-client")["group"])
        check(by(n_1751, "pq-client")["group"] == "X25519MLKEM768" and by(n_1751, "default-client")["group"] == "X25519MLKEM768"
              and by(n_1751, "nist-hybrid-client")["group"] == "secp256r1",
              "BIG-IP 17.5.1 after: X25519MLKEM768 for browsers and RHEL 10.3 clients, FIPS-style client falls back to %s"
              % by(n_1751, "nist-hybrid-client")["group"])
        check(by(n_2110, "nist-hybrid-client")["group"] == "SecP256r1MLKEM768", "BIG-IP 21.1 after: FIPS-style client gets SecP256r1MLKEM768")
        nsum_b = flt.pqc_net_assess(bf_b, be_b, n_before, nm("before"), n_mgmt)
        nsum_a = flt.pqc_net_assess(bf_a, be_a, n_1751, nm("after"), n_mgmt)
        check(nsum_b["score"] < nsum_a["score"] == 100, "Network score %s%% -> %s%%" % (nsum_b["score"], nsum_a["score"]))
        fnd = " ".join(f["issue"] for f in nsum_a["findings"])
        check("NIST-curve" in fnd and "2064505" in fnd and "classical identity" in fnd,
              "17.5.1.2 findings: FIPS clients need 21.1, F5 bug 2064505 (TLS 1.2), RSA identity")
        nr = {p["id"]: p["result"] for p in flt.pqc_net_proofs(n_1751, bf_a, be_a, nm("after"))}
        check(nr == {"vip-pq-kex": "pass", "vip-default": "pass", "vip-nist-hybrid": "warn", "vip-legacy": "pass",
                     "server-side": "pass", "traffic": "pass"}, "Network proofs after (17.5.1): %s" % nr)
        nr21 = {p["id"]: p["result"] for p in flt.pqc_net_proofs(n_2110, bf_21, be_a, nm("after"))}
        check(set(nr21.values()) == {"pass"}, "Network proofs after (21.1): %s" % nr21)
        nrb = {p["id"]: p["result"] for p in flt.pqc_net_proofs(n_before, bf_b, be_b, nm("before"))}
        check(nrb["vip-pq-kex"] == "fail" and nrb["vip-legacy"] == "pass" and nrb["server-side"] == "warn" and nrb["traffic"] == "pass",
              "Network before: PQ proof fails, legacy and traffic pass, classical server side is a warning")
        half = flt.pqc_net_assess(bf_a, be_b, n_1751, nm("after"), n_mgmt)
        check(next(c for c in half["checks"] if c["id"] == "server_side")["result"] == "fail"
              and any("app server's policy is DEFAULT:NO-PQ" in f["issue"] for f in half["findings"]),
              "app server not remediated: client side PQ, server side flagged with the app server's policy")
        check(not flt._known_tls12_bug("17.5.1.8", None) and not flt._known_tls12_bug("21.1.0", None) and flt._known_tls12_bug("17.5.1.2", None),
              "F5 bug 2064505 range: 17.5.1.2 affected, 17.5.1.8 and 21.1.0 fixed")

        print("\n[4] CBOMs: CycloneDX 1.6 schema, FIPS 140-3 annotation, external scanners")
        val = schema_validator()
        boms = {
            "rhel before": flt.pqc_cbom(s_b, r_before, ssh_b, meta("rhel10", "before", {"platform": "rhel"})),
            "rhel after": flt.pqc_cbom(s_a, r_after_d, ssh_a, meta("rhel10", "after", {"platform": "rhel"})),
            "fips after": flt.pqc_cbom_fips(flt.pqc_cbom(P.rhel_scan("after", fips=True), f_after_v, ssh_a, meta("fips-piv", "after")), panel),
            "windows after": flt.pqc_cbom_fips(flt.pqc_win_cbom(win_a, w_after_v, wm("after")), {"mode": False, "cmvp_status": "see Microsoft"}),
            "network after": flt.pqc_cbom_fips(flt.pqc_net_cbom(bf_a, be_a, n_1751, nm("after"), n_mgmt), {"mode": False}),
        }
        ext_cbk, ext_sonar = P.cbomkit_theia_bom(), P.sonar_bom()
        check(not schema_errors(val, ext_cbk) and not schema_errors(val, ext_sonar), "the sample external scanner CBOMs are valid CycloneDX 1.6")
        boms["rhel merged"] = flt.pqc_merge_cbom(boms["rhel after"], [{"source": "cbomkit-theia", "bom": ext_cbk},
                                                                       {"source": "sonar-cryptography", "bom": ext_sonar}])
        for name, bom in boms.items():
            errs = schema_errors(val, bom)
            check(not errs, "%-14s valid CycloneDX 1.6 (%d components)%s" % (name, len(bom.get("components", [])), "" if not errs else " " + "; ".join(errs[:3])))
        levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"]["certificationLevel"][0]
                  for c in boms["fips after"]["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"}
        check(levels and set(levels.values()) == {"none"},
              "FIPS CBOM never claims fips140-3 while the RHEL 10 module is not yet CMVP-validated (%d algorithms: none)" % len(levels))
        b9 = flt.pqc_cbom_fips(boms["rhel after"], panel9)
        l9 = {c["name"]: c["cryptoProperties"]["algorithmProperties"]["certificationLevel"][0]
              for c in b9["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"}
        pq_levels = {k: v for k, v in l9.items() if "ML" in k.upper()}
        check(l9.get("AES-256-GCM", l9.get("secp256r1")) == "fips140-3-l1" and pq_levels and set(pq_levels.values()) == {"none"},
              "with RHEL 9's Active certificate: classical approved algorithms fips140-3-l1, every ML-KEM/ML-DSA/hybrid 'none' -> %s"
              % dict(list(pq_levels.items())[:4]))
        merged = boms["rhel merged"]
        srcs = sorted({p["value"] for c in merged["components"] for p in c.get("properties", []) if p["name"].endswith(":source")})
        check(srcs == ["aap-native", "cbomkit-theia", "sonar-cryptography"], "merged CBOM keeps every source: %s" % srcs)
        refs = [c["bom-ref"] for c in merged["components"]]
        check(len(refs) == len(set(refs)), "merged CBOM bom-refs are unique (%d)" % len(refs))
        stats = flt.pqc_external_stats(ext_sonar, "sonar-cryptography")
        check(stats["components"] == len(ext_sonar["components"]) and stats["by_type"].get("algorithm"), "external stats: %s" % stats["by_type"])

        print("\n[5] Report playbook for all four platforms (tools host = this machine)")
        panel_off = flt.pqc_fips_panel(P.fips_raw(False), cmvp, "rhel-10")
        win_panel = flt.pqc_fips_panel({"fips_enabled": "0", "policy": "Windows FIPS policy off"}, cmvp, "windows-2025")
        net_panel = flt.pqc_fips_panel({"fips_enabled": "0", "policy": "FIPS 140 compliance off"}, cmvp, "bigip")
        f_ssh_b, f_ssh_a, f_ee = P.ssh_multi("ecdh-sha2-nistp256"), ssh_multi["RHEL 10.3 admin client"], ssh_multi["AAP execution environment"]
        run_dir = work + "/srv/pqc/runs/wf4242"
        docs = {
            "rhel": {"rhel10": {"preflight": P.preflight("rhel10"), "before.summary": P.with_views(sum_b, panel_off, ssh_b),
                                "before.cbom": boms["rhel before"],
                                "scan.summary": P.scan_summary("rhel10", r_after_d, ext_cbk, ext_sonar),
                                "scan.cbomkit.cbom": ext_cbk, "scan.sonar.cbom": ext_sonar,
                                "remediate": {"mode": "apply"}, "after.summary": P.with_views(sum_a, panel_off, ssh_a),
                                "after.cbom": boms["rhel after"],
                                "proofs": flt.pqc_proofs(r_after_v, ssh_a, s_a, meta("rhel10", "after"))}},
            "fips": {"fips-piv": {"preflight": P.preflight("fips-piv"),
                                  "before.summary": P.with_views(flt.pqc_assess(P.rhel_scan("before", fips=True), f_before_v, f_ssh_b, meta("fips-piv", "before")), panel, f_ssh_b),
                                  "after.summary": P.with_views(flt.pqc_assess(P.rhel_scan("after", fips=True), f_after_v, f_ssh_a, meta("fips-piv", "after")), panel, f_ssh_a, f_ee),
                                  "after.cbom": boms["fips after"], "proofs": fp}},
            "windows": {"win2025": {"preflight": P.preflight("win2025"), "before.summary": dict(wsum_b, fips_panel=win_panel),
                                    "after.summary": dict(wsum_a, fips_panel=win_panel), "after.cbom": boms["windows after"],
                                    "proofs": flt.pqc_win_proofs(w_after_v, win_a, wm("after"))}},
            "network": {"bigip": {"preflight": P.preflight("bigip"), "before.summary": dict(nsum_b, fips_panel=net_panel), "after.summary": dict(nsum_a, fips_panel=net_panel),
                                  "after.cbom": boms["network after"], "proofs": flt.pqc_net_proofs(n_1751, bf_a, be_a, nm("after"))}},
        }
        for (plat, host), (tb, ta) in {("rhel", "rhel10"): (r_before, r_after_v), ("fips", "fips-piv"): (f_before_v, f_after_v),
                                       ("windows", "win2025"): (w_before_v, w_after_v), ("network", "bigip"): (n_before, n_1751)}.items():
            docs[plat][host].update({"before.raw": {"tls": tb}, "after.raw": {"tls": ta}})
        for plat, hosts in docs.items():
            for host, items in hosts.items():
                d = os.path.join(run_dir, plat, host)
                os.makedirs(d, exist_ok=True)
                for k, v in items.items():
                    json.dump(v, open(os.path.join(d, k + ".json"), "w"), indent=1)
        for plat in docs:
            rc, out = ansible(env, "-i", inv_dir, "-e", "@" + extra, "-e", "pqc_platform=" + plat, "-e", "pqc_scanner=all",
                              os.path.join(PB, "pqc_60_report.yml"))
            check(rc == 0, "pqc_60_report.yml pqc_platform=%s (rc %d)%s" % (plat, rc, "" if rc == 0 else "\n" + out[-2500:]))
            outd = work + "/www/reports/wf4242/" + plat
            html = open(outd + "/index.html").read() if os.path.exists(outd + "/index.html") else ""
            bad = [t for t in ("{{", "Undefined", "AnsibleUndefined", ">None<", "Traceback") if t in html]
            check(len(html) > 3000 and not bad, "%s report: %d bytes, no template leftovers %s" % (plat, len(html), bad))
            want = {"rhel": ["DEFAULT:NO-PQ", "Not in FIPS mode", "ML-DSA-65", "curve25519-sha256", "mlkem768x25519-sha256"],
                    "fips": ["FIPS mode is on", "Works in FIPS mode", "SecP256r1MLKEM768", "expected in FIPS mode", "Login with the PIV token"],
                    "windows": ["FIPS mode is off", "Microsoft lists no ML-KEM group", "X25519_MLKEM768"],
                    "network": ["Outside the FIPS module", "1 high-risk finding", "BIG-IP to the app server"]}[plat]
            miss = [t for t in ["<h2>Before and after</h2>", "<h2>What each client gets</h2>", "<h2>FIPS 140-3</h2>", ">Fixed<"] + want if t not in html]
            check(not miss and "NULL" not in outside_pre(html), "%s report shows before, after and FIPS 140-3%s" % (plat, "" if not miss else ": missing %s" % miss))
            meta_j = json.load(open(outd + "/meta.json")) if os.path.exists(outd + "/meta.json") else {}
            check(meta_j.get("run") == "wf4242" and meta_j.get("platform") == plat and meta_j.get("after") == 100,
                  "%s meta.json: run wf4242, after score %s" % (plat, meta_j.get("after")))
            sig = subprocess.run([ossl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", outd + "/evidence/signing.pub.pem",
                                  "-in", outd + "/evidence/MANIFEST.sha256", "-sigfile", outd + "/evidence/MANIFEST.sha256.sig"],
                                 capture_output=True, text=True)
            check(sig.returncode == 0 and "Verified Successfully" in sig.stdout, "%s evidence pack: ML-DSA-87 signature verifies (an auditor's check)" % plat)
            sums = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=outd + "/evidence", capture_output=True, text=True)
            check(sums.returncode == 0, "%s evidence pack: every file matches MANIFEST.sha256" % plat)
            for f in glob.glob(outd + "/*.cdx.json"):
                errs = schema_errors(val, json.load(open(f)))
                check(not errs, "%s %s valid CycloneDX 1.6%s" % (plat, os.path.basename(f), "" if not errs else " " + "; ".join(errs[:2])))
            if plat == "rhel":
                check(os.path.exists(outd + "/rhel10.cbom.merged.cdx.json") and "cbomkit-theia" in open(outd + "/rhel10.cbom.merged.cdx.json").read(),
                      "rhel: merged CBOM published next to the report")
        idx = open(work + "/www/reports/index.html").read() if os.path.exists(work + "/www/reports/index.html") else ""
        check(all(("wf4242/%s/" % p) in idx for p in docs), "reports index links all four platform reports")
        partial_reports(flt, docs)
        # tamper check: change one evidence byte, the manifest must catch it
        target = glob.glob(work + "/www/reports/wf4242/rhel/evidence/rhel10/after.summary.json")[0]
        open(target, "a").write(" ")
        sums = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=work + "/www/reports/wf4242/rhel/evidence", capture_output=True, text=True)
        check(sums.returncode != 0, "a modified evidence file is detected by the signed manifest")
    finally:
        for p in procs:
            p.terminate()
    return finish(work, args)


def outside_pre(html):
    """The page without its raw evidence blocks (OpenSSL's own output may say <NULL> there)."""
    return re.sub(r"<pre>.*?</pre>", "", html, flags=re.S)


def partial_reports(flt, docs):
    """The page with evidence missing: discover only, a run without raw probes or FIPS data, a failed check, check mode."""
    import jinja2
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(PB, "templates")), undefined=jinja2.StrictUndefined, trim_blocks=True)
    tpl = env.get_template("report.html.j2")
    meta = {"title": "t", "org": "o", "platform": "rhel", "platform_label": "l", "run": "r", "profile": "nist", "scanner": "all",
            "kit": "k", "generated_at": "2026-12-23T00:00:00Z", "evidence": {}}

    def page(**kw):
        host = dict({"name": "h", "before": None, "after": None, "current": None, "proofs": [], "preflight": None, "remediate": None, "scan": None,
                     "cbom_stats": {}, "fips": None, "files": [], "before_tls": {}, "after_tls": {}}, **kw)
        host["current"] = host["after"] or host["before"]
        return tpl.render(model=flt.pqc_platform_model([host], meta))

    for plat, hosts in docs.items():
        d = next(iter(hosts.values()))
        b, a, tb, ta = d["before.summary"], d["after.summary"], d["before.raw"]["tls"], d["after.raw"]["tls"]
        bare = lambda x: {k: v for k, v in x.items() if k not in ("fips_panel", "ssh_views", "windows", "bigip")}  # noqa: E731
        worse = dict(a, checks=[dict(c, result="fail") for c in a["checks"]], score=0)
        pages = {"discover only": page(before=b, before_tls=tb), "nothing yet": page(), "after only": page(after=a, after_tls=ta, proofs=d["proofs"]),
                 "no raw or FIPS data": page(before=bare(b), after=bare(a)), "check mode": page(before=b, after=b, remediate={"mode": "check"}),
                 "still failing": page(before=b, after=worse, before_tls=tb, after_tls=ta)}
        want = {"discover only": "nothing has been remediated yet", "nothing yet": "Inventory only", "after only": "<span>After</span>",
                "no raw or FIPS data": "Before and after", "check mode": "nothing was changed", "still failing": "still open after remediation"}
        bad = [k for k, h in pages.items() if want[k] not in h or ">None<" in h or "NULL" in outside_pre(h)]
        check(not bad, "%s report with partial evidence: %s%s" % (plat, ", ".join(pages), "" if not bad else "; wrong: %s" % bad))


def finish(work, args):
    print("\n%s  (%d failure%s)  work: %s" % ("ALL TESTS PASSED" if not FAILS else "TESTS FAILED", len(FAILS), "" if len(FAILS) == 1 else "s", work))
    if not args.keep and not FAILS:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
