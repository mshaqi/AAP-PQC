# -*- coding: utf-8 -*-
"""Inputs for the offline and integration tests, in the exact shapes the playbooks hand the filters:

  rhel_scan()       pqc_host_scan run against an emulated RHEL 10.3 host (commands answered below)
  ssh_reg()/...     pqc_ssh_probe results parsed from real OpenSSH 9.9 -v output
  win_discovery()   what files/windows/pqc_win_discover.ps1 returns ($Ansible.Result)
  bigip_facts()     tasks/network/bigip_facts.yml's pqc_bigip (BIG-IP iControl REST answers, normalized)
  bigip_backend()   tasks/network/backend_facts.yml's view of the app server (nginx $ssl_curve)
  cbomkit_theia_bom()/sonar_bom()  CycloneDX 1.6 output in the shape those scanners write
Values are illustrative lab data, not captured from a customer system.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "playbooks", "library"))
import fixtures as F            # noqa: E402
import pqc_host_scan as scan_mod  # noqa: E402
import pqc_ssh_probe as ssh_mod   # noqa: E402

SSH_Q_103 = F.SSH_Q_99 + "mlkem768nistp256-sha256\nmlkem1024nistp384-sha384\n"
POL_FIPS = F.POL_PQ.replace("DEFAULT:PQ", "FIPS")
PROVIDERS_FIPS = """Providers:
  default
    name: OpenSSL Default Provider
    version: 3.5.4
    status: active
  fips
    name: Red Hat Enterprise Linux 10 - OpenSSL FIPS Provider
    version: 3.5.4-8bd8f8d2ee3e4f6a
    status: active
"""
PROVIDERS_DEFAULT = """Providers:
  default
    name: OpenSSL Default Provider
    version: 3.5.4
    status: active
"""
FIPS_KEMS = "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ fips\n  { 1.2.840.10045.2.1, EC, id-ecPublicKey } @ fips\n"


class Host(object):
    def __init__(self, policy, pol_text, fips="0", kex=F.KEX_CLASSICAL):
        self.policy, self.fips, self.kex = policy, fips, kex
        self.files = {"/etc/os-release": F.OS_RELEASE["rhel103"], "/proc/sys/crypto/fips_enabled": fips,
                      "/etc/crypto-policies/state/CURRENT.pol": pol_text,
                      "/etc/crypto-policies/back-ends/opensslcnf.config":
                          "Groups = *X25519MLKEM768:*SecP256r1MLKEM768:X25519\n" if "MLKEM" in pol_text else "Groups = X25519:secp256r1\n"}

    def run(self, cmd, data=None, timeout=30):
        c = " ".join(cmd)
        table = {
            "update-crypto-policies --show": self.policy + "\n",
            "openssl version": "OpenSSL 3.5.4 30 Sep 2025\n",
            "openssl list -kem-algorithms": F.KEM_35,
            "openssl list -signature-algorithms": F.SIG_35,
            "ssh -Q kex": SSH_Q_103,
            "sshd -T": F.SSHD_T.format(kex=self.kex),
            "ss -Htlnp": F.SS_APP,
            "openssl list -providers": PROVIDERS_FIPS if self.fips == "1" else PROVIDERS_DEFAULT,
            "openssl list -kem-algorithms -propquery fips=yes": FIPS_KEMS if self.fips == "1" else "",
        }
        if c in table:
            return 0, table[c], ""
        if c == "ssh -V":
            return 0, "", "OpenSSH_9.9p1, OpenSSL 3.5.4 30 Sep 2025\n"
        if cmd[:2] == ["ssh-keygen", "-lf"]:
            typ = cmd[2].split("ssh_host_")[1].split("_key")[0]
            return 0, "%d SHA256:fake%s root@rhel10 (%s)\n" % ({"rsa": 3072, "ecdsa": 256, "ed25519": 256}[typ], typ, typ.upper()), ""
        if cmd[:2] == ["rpm", "-qf"]:
            return 0, "nginx-core|1.26.3-1.el10.x86_64", ""
        if c == "nginx -T":
            return 127, "", "No such file or directory"
        if cmd[:3] == ["rpm", "-q", "--qf"] and "openssl-fips-provider" in cmd:
            return 0, "openssl-fips-provider-3.5.4-1.el10\nopenssl-libs-3.5.4-2.el10\n", ""
        if cmd[:2] == ["rpm", "-q"] and "--whatrequires" in cmd:
            cap = cmd[cmd.index("--whatrequires") + 1]
            lib = [k for k, caps in scan_mod.LIB_CAPABILITIES.items() if cap in caps][0]
            return 0, "".join("%s|(none)|1.0|1.el10|x86_64|Red Hat, Inc.\n" % n for n in F.CONSUMERS[lib]), ""
        if cmd[:3] == ["rpm", "-q", "gpg-pubkey"]:
            return 0, F.GPG_KEYS["rhel103"], ""
        if cmd[:2] == ["rpm", "-q"]:
            have = {p[0]: p for p in F.PROVIDERS["rhel103"]}
            return 1, "".join(("%s|%s|%s|%s|%s|Red Hat, Inc.\n" % have[n]) if n in have else "package %s is not installed\n" % n
                              for n in cmd[4:]), ""
        if c.startswith("lsblk"):
            return 0, "nvme0n1\nnvme0n1p1 xfs\n", ""
        return 127, "", "unknown command in test: %s" % c

    def read(self, path, limit=0):
        return self.files.get(path)

    def glob(self, pattern):
        if pattern.endswith("modules/*.pmod") and pattern.startswith("/usr/share"):
            return ["/usr/share/crypto-policies/policies/modules/%s.pmod" % m for m in
                    ("AD-SUPPORT", "NO-CAMELLIA", "NO-ENFORCE-EMS", "NO-PQ", "OSPP", "PQ", "TEST-PQ")]
        if pattern.endswith("policies/*.pol") and pattern.startswith("/usr/share"):
            return ["/usr/share/crypto-policies/policies/%s.pol" % p for p in ("DEFAULT", "FIPS", "FUTURE", "LEGACY")]
        if pattern == "/etc/ssh/ssh_host_*_key.pub":
            return ["/etc/ssh/ssh_host_%s_key.pub" % t for t in ("ecdsa", "ed25519", "rsa")]
        return []


def rhel_scan(phase, fips=False):
    if fips:
        host = Host("FIPS:NO-PQ" if phase == "before" else "FIPS", F.POL_CLASSICAL if phase == "before" else POL_FIPS, fips="1",
                    kex=F.KEX_CLASSICAL if phase == "before" else "mlkem768nistp256-sha256,mlkem1024nistp384-sha384," + F.KEX_CLASSICAL)
    else:
        host = Host("DEFAULT:NO-PQ" if phase == "before" else "DEFAULT", F.POL_CLASSICAL if phase == "before" else F.POL_PQ,
                    kex=F.KEX_CLASSICAL if phase == "before" else F.KEX_PQ)
    scan_mod._run, scan_mod._read, scan_mod._glob = host.run, host.read, host.glob
    real = os.readlink
    os.readlink = lambda p: "/usr/sbin/nginx" if p.startswith("/proc/") else real(p)
    try:
        return scan_mod.run_scan({"cert_paths": ["/nonexistent"], "sbom_scope": "crypto",
                                  "probe_skip_ports": [22, 25, 53, 80, 111], "max_cert_files": 50})
    finally:
        os.readlink = real


def ssh_reg(host, default_kex, server_pq):
    d = ssh_mod.parse_ssh_debug(F.SSH_DEBUG.format(host=host, kex=default_kex))
    p = ssh_mod.parse_ssh_debug(F.SSH_DEBUG.format(host=host, kex="mlkem768x25519-sha256") if server_pq else F.SSH_NOMATCH.format(host=host))
    return {"host": host, "port": 22, "default": d, "pq_only": p, "server_accepts_pq": bool(server_pq),
            "negotiated_pq": bool(d.get("pq")), "candidates": {"mlkem768x25519-sha256": bool(server_pq)},
            "client_version": "OpenSSH_9.9p1, OpenSSL 3.5.4 30 Sep 2025"}


def ssh_multi(kex):
    r = ssh_reg("127.0.0.1", kex, False)
    r["candidates"] = {"mlkem768x25519-sha256": False, "mlkem768nistp256-sha256": True, "mlkem1024nistp384-sha384": True}
    return r


def fips_raw(on):
    return {"fips_enabled": "1" if on else "0", "policy": "FIPS" if on else "DEFAULT",
            "providers": PROVIDERS_FIPS if on else PROVIDERS_DEFAULT, "fips_algorithms": FIPS_KEMS if on else "",
            "module_pkg": "openssl-fips-provider-3.5.4-1.el10, openssl-libs-3.5.4-2.el10"}


def piv_ok():
    return {"token_login_ok": "True", "token_login_detail": "logged in as pivadmin, kex mlkem768nistp256-sha256",
            "password_refused": "True", "password_detail": "pivadmin@10.50.1.13: Permission denied (publickey).",
            "smartcard_required": "True", "authselect": "Profile ID: sssd Enabled features: - with-smartcard - with-smartcard-required",
            "evidence": ["ssh -I /usr/lib64/pkcs11/libsofthsm2.so pivadmin@10.50.1.13"]}


def win_discovery(phase):
    after = phase == "after"
    curves = (["X25519_MLKEM768", "SecP256r1_MLKEM768", "SecP384r1_MLKEM1024"] if after else []) + ["curve25519", "NistP256", "NistP384"]
    return {
        "os": {"caption": "Microsoft Windows Server 2025 Datacenter", "version": "10.0.26100", "build": 26100, "ubr": 33421,
               "hostname": "EC2AMAZ-PQC", "display": "24H2"},
        "schannel": {"curves_enabled": curves, "hybrid_enabled": [c for c in curves if "MLKEM" in c], "tls13_server_enabled": True},
        "cipher_suites": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
        "cng": {"ML-KEM": True, "ML-DSA": True}, "fips_policy": False,
        "certs": [{"subject": "CN=win2025.pqc.lab", "issuer": "CN=win2025.pqc.lab", "thumbprint": "AB" * 20, "key_alg": "RSA",
                   "key_bits": 2048, "sig_alg": "sha256RSA", "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-12-01T00:00:00Z",
                   "sha256": "CD" * 32}],
        "iis": {"installed": True, "https_bindings": [{"binding": "*:443:", "thumbprint": "AB" * 20}]},
    }


def bigip_facts(phase, version="17.5.1.2"):
    after = phase == "after"
    dh = "P256:X25519:P384"
    if after:
        dh = ("X25519MLKEM768:P256rMLKEM768:P384rMLKEM1024:P256:X25519:P384" if version.startswith("21.")
              else "X25519MLKEM768:P256:X25519:P384")
    prof = lambda n: {"name": n, "exists": True, "cipher_group": "/Common/pqc_group", "ciphers": "none",
                      "options": ["dont-insert-empty-fragments"], "tls13": True, "cert": "/Common/default.crt", "parent": "/Common/clientssl"}
    return {"product": "BIG-IP", "version": version, "build": "0.0.5", "edition": "Point Release 2", "reachable": True,
            "ready": {"config": "yes", "license": "yes", "provision": "yes"}, "ready_ok": True,
            "rule": {"name": "pqc_rule", "exists": True, "dh_groups": dh, "cipher": "DEFAULT", "signature_algorithms": "DEFAULT"},
            "clientssl": prof("pqc_clientssl"), "serverssl": prof("pqc_serverssl"),
            "virtual": {"name": "pqc_vs", "exists": True, "destination": "/Common/0.0.0.0:443", "pool": "/Common/pqc_pool"},
            "fips": False}


def bigip_backend(phase, backend_policy=None):
    """The app server's log line for the BIG-IP's server-side connection (after: rhel10 remediated too)."""
    after = phase == "after"
    curve = "0x11ec" if after else "x25519"
    line = '2026-12-23T01:02:03+00:00 10.50.1.20 TLSv1.3 TLS_AES_256_GCM_SHA384 curve=%s "GET / HTTP/1.1" 200' % curve
    return {"backend": "rhel10", "http_status": "200", "log_line": line, "group": "X25519MLKEM768" if after else "X25519",
            "group_raw": curve, "protocol": "TLSv1.3", "backend_policy": backend_policy or ("DEFAULT" if after else "DEFAULT:NO-PQ"),
            "hybrid": after}


def preflight(host):
    return [{"host": host, "check": "Reachable from AAP", "status": "PASS", "detail": "ok", "fix": ""},
            {"host": host, "check": "PQC capable release", "status": "PASS", "detail": "ok", "fix": ""}]


def _cert(ref, name, sig, key, loc):
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "certificate",
                                 "certificateProperties": {"subjectName": name, "issuerName": "CN=Agency Legacy Issuing CA",
                                                           "notValidBefore": "2026-12-01T00:00:00Z", "notValidAfter": "2027-03-01T00:00:00Z",
                                                           "signatureAlgorithmRef": sig, "subjectPublicKeyRef": key,
                                                           "certificateFormat": "X.509", "certificateExtension": "crt"}},
            "evidence": {"occurrences": [{"location": loc}]}}


def cbomkit_theia_bom():
    """Shape of `cbomkit-theia dir /scan` output: certificates, their keys and signature algorithms."""
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
        "metadata": {"timestamp": "2026-12-22T15:00:00Z",
                     "tools": {"components": [{"type": "application", "name": "cbomkit-theia", "version": "0.9"}]}},
        "components": [
            _cert("cert-1", "CN=rhel10", "alg-sha256rsa", "key-rsa2048", "etc/pki/nginx/rhel10-rsa.crt"),
            {"type": "cryptographic-asset", "bom-ref": "key-rsa2048", "name": "RSA-2048",
             "cryptoProperties": {"assetType": "related-crypto-material",
                                  "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "alg-rsa", "size": 2048}}},
            {"type": "cryptographic-asset", "bom-ref": "alg-rsa", "name": "RSA-2048",
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "2048",
                                                                                     "cryptoFunctions": ["encapsulate", "decapsulate"]},
                                  "oid": "1.2.840.113549.1.1.1"}},
            {"type": "cryptographic-asset", "bom-ref": "alg-sha256rsa", "name": "SHA256withRSA",
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "cryptoFunctions": ["sign", "verify"]},
                                  "oid": "1.2.840.113549.1.1.11"}},
            {"type": "cryptographic-asset", "bom-ref": "proto-tls", "name": "TLS",
             "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
             "evidence": {"occurrences": [{"location": "etc/nginx/conf.d/pqc-demo.conf"}]}},
        ],
        "dependencies": [{"ref": "cert-1", "dependsOn": ["key-rsa2048", "alg-sha256rsa"]}],
    }


def sonar_bom():
    """Shape of the Sonar cryptography plugin's cbom.json for the demo app (python + java)."""
    occ = lambda f, line: {"occurrences": [{"location": f, "line": line}]}
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:9b6a1c58-2f53-4c1b-9d77-1fdc9e7f1a33", "version": 1,
        "metadata": {"timestamp": "2026-12-22T15:00:00Z",
                     "tools": {"components": [{"type": "application", "name": "sonar-cryptography-plugin", "version": "2.1.0"}]}},
        "components": [
            {"type": "cryptographic-asset", "bom-ref": "s-rsa", "name": "RSA-2048", "evidence": occ("python/payments.py", 13),
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"},
                                  "oid": "1.2.840.113549.1.1.1"}},
            {"type": "cryptographic-asset", "bom-ref": "s-ecdh", "name": "ECDH", "evidence": occ("python/payments.py", 22),
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree", "curve": "secp256r1"}}},
            {"type": "cryptographic-asset", "bom-ref": "s-aesgcm", "name": "AES-256-GCM", "evidence": occ("java/src/main/java/lab/pqc/Payments.java", 40),
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae", "mode": "gcm", "parameterSetIdentifier": "256"}}},
            {"type": "cryptographic-asset", "bom-ref": "s-sha256rsa", "name": "SHA256withRSA", "evidence": occ("java/src/main/java/lab/pqc/Payments.java", 29),
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
            {"type": "cryptographic-asset", "bom-ref": "s-pbkdf2", "name": "PBKDF2-SHA256", "evidence": occ("python/payments.py", 34),
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kdf"}}},
        ],
        "dependencies": [],
    }


def with_views(summary, panel, ssh, ee=None):
    """What tasks/rhel/inventory.yml adds to the RHEL/FIPS summaries."""
    out = dict(summary)
    out.update({"fips_panel": panel,
                "ssh_views": {"RHEL 10.3 admin client": {"kex": ssh["default"].get("kex"), "client": ssh.get("client_version", "")},
                              "AAP execution environment": {"kex": (ee or ssh)["default"].get("kex"), "client": "OpenSSH_8.7p1",
                                                            "client_pq_kex": []}},
                "ssh_candidates": ssh.get("candidates", {})})
    return out


def scan_summary(host, tls, cbk=None, sonar=None):
    """What pqc_30_scan.yml saves as scan.summary."""
    import pqc as flt
    probes = [p for ep in tls["endpoints"] for p in ep["probes"] if p.get("handshake")]
    return {"host": host, "scanner": "all", "native_tls_profiles": [p["name"] for p in probes],
            "native_groups": sorted({p["group"] for p in probes}),
            "cbomkit": flt.pqc_external_stats(cbk, "cbomkit-theia") if cbk else None, "cbomkit_note": "ok" if cbk else "not selected",
            "sonar": flt.pqc_external_stats(sonar, "sonar-cryptography") if sonar else None, "sonar_note": "ok" if sonar else "not selected"}
