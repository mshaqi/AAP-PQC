# -*- coding: utf-8 -*-
#
# AAP-PQC :: filter plugins (extends the rhel-pqc-proof-demo filters)
# Turns raw scan/probe data into (1) a scored PQC assessment, (2) a CycloneDX 1.6
# CBOM that links crypto assets to the RPM packages that implement them (SBOM),
# (3) proof results and (4) the evidence report model. Pure Python, no I/O.
#
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import datetime
import hashlib
import re
import uuid

KIT_NAME = "AAP-PQC"
KIT_VERSION = "2.0.0"
NS = "pqc-lab"  # CycloneDX property namespace used by this kit

HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024"}
PURE_PQ_GROUPS = {"MLKEM512", "MLKEM768", "MLKEM1024"}
PQ_SSH_KEX = {"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
NONSTD_PQ_SSH_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

# name -> (primitive, parameterSetIdentifier, curve, classical bits, NIST quantum level or None, family)
ALGS = {
    # TLS groups / key establishment
    "X25519": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "X448": ("key-agree", None, "Curve448", 224, 0, "ECDH"),
    "secp256r1": ("key-agree", None, "secp256r1", 128, 0, "ECDH"),
    "secp384r1": ("key-agree", None, "secp384r1", 192, 0, "ECDH"),
    "secp521r1": ("key-agree", None, "secp521r1", 256, 0, "ECDH"),
    "ffdhe2048": ("key-agree", "2048", None, 112, 0, "FFDH"),
    "ffdhe3072": ("key-agree", "3072", None, 128, 0, "FFDH"),
    "X25519MLKEM768": ("kem", "768", None, 128, 3, "ML-KEM hybrid"),
    "SecP256r1MLKEM768": ("kem", "768", "secp256r1", 128, 3, "ML-KEM hybrid"),
    "SecP384r1MLKEM1024": ("kem", "1024", "secp384r1", 192, 5, "ML-KEM hybrid"),
    "X448MLKEM1024": ("kem", "1024", None, 224, 5, "ML-KEM hybrid"),
    "ML-KEM-512": ("kem", "512", None, 128, 1, "ML-KEM"),
    "ML-KEM-768": ("kem", "768", None, 192, 3, "ML-KEM"),
    "ML-KEM-1024": ("kem", "1024", None, 256, 5, "ML-KEM"),
    # SSH key exchange
    "mlkem768x25519-sha256": ("kem", "768", None, 128, 3, "ML-KEM hybrid"),
    "mlkem768nistp256-sha256": ("kem", "768", "secp256r1", 128, 3, "ML-KEM hybrid"),
    "mlkem1024nistp384-sha384": ("kem", "1024", "secp384r1", 192, 5, "ML-KEM hybrid"),
    "sntrup761x25519-sha512": ("kem", "761", None, 128, None, "NTRU Prime hybrid"),
    "sntrup761x25519-sha512@openssh.com": ("kem", "761", None, 128, None, "NTRU Prime hybrid"),
    "curve25519-sha256": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "curve25519-sha256@libssh.org": ("key-agree", None, "Curve25519", 128, 0, "ECDH"),
    "ecdh-sha2-nistp256": ("key-agree", None, "secp256r1", 128, 0, "ECDH"),
    "ecdh-sha2-nistp384": ("key-agree", None, "secp384r1", 192, 0, "ECDH"),
    "ecdh-sha2-nistp521": ("key-agree", None, "secp521r1", 256, 0, "ECDH"),
    "diffie-hellman-group14-sha256": ("key-agree", "2048", None, 112, 0, "FFDH"),
    "diffie-hellman-group16-sha512": ("key-agree", "4096", None, 150, 0, "FFDH"),
    "diffie-hellman-group18-sha512": ("key-agree", "8192", None, 192, 0, "FFDH"),
    "diffie-hellman-group-exchange-sha256": ("key-agree", None, None, 112, 0, "FFDH"),
    # signatures
    "ML-DSA-44": ("signature", "44", None, 128, 2, "ML-DSA"),
    "ML-DSA-65": ("signature", "65", None, 192, 3, "ML-DSA"),
    "ML-DSA-87": ("signature", "87", None, 256, 5, "ML-DSA"),
    "ML-DSA-87+Ed448": ("signature", "87", None, 256, 5, "ML-DSA hybrid"),
    "Ed25519": ("signature", None, "Curve25519", 128, 0, "EdDSA"),
    "Ed448": ("signature", None, "Curve448", 224, 0, "EdDSA"),
    # symmetric / hash
    "AES-128-GCM": ("ae", "128", None, 128, 1, "AES"),
    "AES-256-GCM": ("ae", "256", None, 256, 5, "AES"),
    "AES-128-CCM": ("ae", "128", None, 128, 1, "AES"),
    "AES-256-XTS": ("block-cipher", "256", None, 256, 5, "AES"),
    "CHACHA20-POLY1305": ("ae", "256", None, 256, None, "ChaCha20"),
    "SHA-256": ("hash", "256", None, 128, 2, "SHA-2"),
    "SHA-384": ("hash", "384", None, 192, 4, "SHA-2"),
}
RSA_LEVELS = {1024: 80, 2048: 112, 3072: 128, 4096: 150, 7680: 192, 8192: 200, 15360: 256}
EC_LEVELS = {"P-256": 128, "P-384": 192, "P-521": 256}
TLS13_SUITES = {
    "TLS_AES_256_GCM_SHA384": (["AES-256-GCM", "SHA-384"], ["0x13", "0x02"]),
    "TLS_AES_128_GCM_SHA256": (["AES-128-GCM", "SHA-256"], ["0x13", "0x01"]),
    "TLS_CHACHA20_POLY1305_SHA256": (["CHACHA20-POLY1305", "SHA-256"], ["0x13", "0x03"]),
    "TLS_AES_128_CCM_SHA256": (["AES-128-CCM", "SHA-256"], ["0x13", "0x04"]),
}
CNSA2_OK = {"ML-KEM-1024", "SecP384r1MLKEM1024", "mlkem1024nistp384-sha384", "ML-DSA-87",
            "ML-DSA-87+Ed448", "AES-256-GCM", "AES-256-XTS", "SHA-384"}
SSH_HOSTKEY_ALG = {"ssh-ed25519": "Ed25519", "ssh-ed448": "Ed448", "ecdsa-sha2-nistp256": "ECDSA-P256",
                   "ecdsa-sha2-nistp384": "ECDSA-P384", "ecdsa-sha2-nistp521": "ECDSA-P521",
                   "rsa-sha2-512": "RSA", "rsa-sha2-256": "RSA", "ssh-rsa": "RSA"}


# ---------------------------------------------------------------- helpers
def _now():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text):
    return re.sub(r"[^A-Za-z0-9._@+-]+", "-", str(text)).strip("-")


def _prop(name, value):
    return {"name": "%s:%s" % (NS, name), "value": str(value)}


def _endpoints(tls):
    if not isinstance(tls, dict) or tls.get("skipped"):
        return []
    return [e for e in (tls.get("endpoints") or []) if isinstance(e, dict)]


def _probe(endpoint, *names):
    for name in names:
        for probe in endpoint.get("probes") or []:
            if probe.get("name") == name:
                return probe
    return None


def _ssh(ssh):
    if not isinstance(ssh, dict) or ssh.get("skipped") or not ssh.get("default"):
        return None
    return ssh


def alg_status(name):
    """Classify an algorithm name for PQC readiness."""
    if not name:
        return "unknown"
    if name in HYBRID_GROUPS or name in PQ_SSH_KEX or name == "ML-DSA-87+Ed448":
        return "pq-hybrid"
    if name in NONSTD_PQ_SSH_KEX:
        return "pq-hybrid-nonstandard"
    if name.startswith("ML-KEM") or name.startswith("ML-DSA") or name in PURE_PQ_GROUPS or name.startswith("SLH-DSA"):
        return "pq"
    meta = ALGS.get(name)
    if meta:
        primitive, _, _, _, level, _ = meta
        if primitive in ("ae", "hash", "block-cipher"):
            return "quantum-safe-symmetric"
        return "quantum-vulnerable" if level == 0 else "unknown"
    if re.match(r"^(RSA|ECDSA|Ed25519|Ed448|DSA)", name):
        return "quantum-vulnerable"
    return "unknown"


def alg_threat(name):
    meta = ALGS.get(name)
    primitive = meta[0] if meta else ("signature" if re.match(r"^(RSA|ECDSA|Ed|ML-DSA|SLH)", name or "") else None)
    if primitive in ("key-agree", "kem"):
        return "harvest-now-decrypt-later"
    if primitive == "signature":
        return "quantum-forgery"
    return "n/a"


def cnsa2_param(name):
    if name in CNSA2_OK:
        return "meets"
    status = alg_status(name)
    if status in ("pq", "pq-hybrid", "pq-hybrid-nonstandard", "quantum-safe-symmetric"):
        return "below"
    if status == "quantum-vulnerable":
        return "classical"
    return "n/a"


def cert_key_name(cert):
    """'RSA' + 2048 -> 'RSA-2048'; 'ECDSA' + P-256 -> 'ECDSA-P256'; ML-DSA stays."""
    alg = cert.get("public_key_algorithm") or "unknown"
    if alg in ("RSA", "RSA-PSS"):
        return "%s-%s" % (alg, cert.get("public_key_bits") or "?")
    if alg == "ECDSA":
        return "ECDSA-%s" % (cert.get("curve") or "?").replace("-", "")
    return alg


def _dynamic_alg(name):
    """Return (primitive, param, curve, classical, quantum, family) for dynamic names like RSA-2048."""
    if name in ALGS:
        return ALGS[name]
    match = re.match(r"^(RSA|RSA-PSS)-(\d+)$", name)
    if match:
        bits = int(match.group(2))
        return ("signature", str(bits), None, RSA_LEVELS.get(bits, 112), 0, "RSA")
    match = re.match(r"^ECDSA-P(\d+)$", name)
    if match:
        curve = "P-%s" % match.group(1)
        return ("signature", None, "secp%sr1" % match.group(1), EC_LEVELS.get(curve, 128), 0, "ECDSA")
    match = re.match(r"^(RSA|ECDSA)-SHA-(\d+)$", name)
    if match:
        return ("signature", None, None, None, 0, match.group(1))
    if name == "RSA-PSS":
        return ("signature", None, None, None, 0, "RSA")
    return ("other", None, None, None, None, None)


def _peer_sig_name(peer_sig, cert):
    """Map s_client 'Peer signature type' to an algorithm asset name."""
    low = (peer_sig or "").lower()
    match = re.match(r"mldsa(44|65|87)", low)
    if match:
        return "ML-DSA-" + match.group(1)
    if cert:
        return cert_key_name(cert)
    if low.startswith("rsa"):
        return "RSA"
    if low.startswith("ecdsa"):
        return "ECDSA"
    if low == "ed25519":
        return "Ed25519"
    return peer_sig or None


# ---------------------------------------------------------------- assessment
def pqc_assess(scan, tls=None, ssh=None, meta=None):
    """Score one host. Returns a compact, report-friendly summary."""
    meta = meta or {}
    scan = scan or {}
    osi = scan.get("os") or {}
    pol = scan.get("crypto_policy") or {}
    caps = scan.get("capabilities") or {}
    host = meta.get("host") or osi.get("hostname") or "host"
    services = {s.get("port"): s for s in scan.get("services") or []}
    summary = {
        "host": host, "address": meta.get("address"), "phase": meta.get("phase"),
        "role": meta.get("role", "target"),
        "os": "%s %s" % ("RHEL" if osi.get("id") == "rhel" else (osi.get("name") or "Linux"), osi.get("version_id") or "?"),
        "os_major": osi.get("major"), "os_minor": osi.get("minor"), "fips": bool(osi.get("fips")),
        "policy": {"current": pol.get("current"), "pq_active": bool(pol.get("pq_active")),
                   "recommendation": pol.get("recommendation") or {}},
        "openssl": (scan.get("openssl") or {}).get("version"),
        "openssh": (scan.get("ssh") or {}).get("openssh_version"),
        "capabilities": caps, "endpoints": [], "findings": [], "checks": [],
        "collector_errors": scan.get("collector_errors") or [],
    }
    # ---- TLS endpoints
    for ep in _endpoints(tls):
        if not ep.get("speaks_tls"):
            continue
        default = _probe(ep, "default-client", "default")
        pqk = _probe(ep, "pq-client", "pq-kex")
        pqa = _probe(ep, "pq-client", "pq-auth")
        legacy = _probe(ep, "legacy-client", "classical")
        shown = default if default and default.get("handshake") else (legacy or pqk or {})
        # the classical identity is what legacy clients get; fall back to whatever was presented
        cert = ((legacy or {}).get("certificate") if legacy and legacy.get("handshake") else None) \
            or (shown or {}).get("certificate") or {}
        hybrid = any(p and p.get("handshake") and p.get("group") in HYBRID_GROUPS for p in (default, pqk))
        identity = bool(pqa and pqa.get("handshake") and str(pqa.get("peer_signature_type") or "").lower().startswith("mldsa"))
        pq_cert = ((pqa or {}).get("certificate") or {}) if identity else {}
        svc = services.get(ep.get("port")) or {}
        entry = {
            "port": ep.get("port"), "process": svc.get("process"), "package": svc.get("package"),
            "kex": shown.get("group"), "kex_status": alg_status(shown.get("group")),
            "protocol": shown.get("protocol"), "cipher": shown.get("cipher"),
            "hybrid_supported": hybrid, "pq_identity": identity,
            "legacy_ok": bool(legacy and legacy.get("handshake")),
            "cert": {"key": cert_key_name(cert) if cert else None, "sig": cert.get("signature_algorithm"),
                     "issuer": cert.get("issuer"), "status": alg_status(cert_key_name(cert)) if cert else "unknown"},
            "pq_cert": {"key": cert_key_name(pq_cert), "issuer": pq_cert.get("issuer"),
                        "sig": pq_cert.get("signature_algorithm")} if pq_cert else None,
        }
        summary["endpoints"].append(entry)
    # ---- SSH
    sp = _ssh(ssh)
    sshi = scan.get("ssh") or {}
    if sp:
        kex = sp["default"].get("kex")
        summary["ssh"] = {"kex": kex, "status": alg_status(kex) if kex else "unknown",
                          "server_accepts_pq": bool(sp.get("server_accepts_pq")),
                          "capable": bool(caps.get("ssh_mlkem")), "hostkey": sp["default"].get("hostkey_algorithm"),
                          "error": sp["default"].get("error")}
    else:
        summary["ssh"] = None
    # ---- checks
    checks = summary["checks"]
    rec = summary["policy"]["recommendation"]
    checks.append({"id": "policy", "label": "System-wide crypto policy enables PQC",
                   "result": "pass" if summary["policy"]["pq_active"] else "fail",
                   "detail": "%s%s" % (pol.get("current"), " (PQ algorithms active)" if summary["policy"]["pq_active"]
                                       else " (no ML-KEM/ML-DSA in CURRENT.pol)")})
    eps = summary["endpoints"]
    if eps:
        bad = [e for e in eps if not e["hybrid_supported"]]
        checks.append({"id": "tls_kex", "label": "TLS key exchange uses hybrid ML-KEM (harvest-now-decrypt-later)",
                       "result": "fail" if bad else "pass",
                       "detail": ", ".join("%s:%s %s" % (host, e["port"], e["kex"] or "?") for e in eps)})
        id_ports = meta.get("identity_ports")
        id_eps = [e for e in eps if not id_ports or e["port"] in id_ports]
        bad = [e for e in id_eps if not e["pq_identity"]]
        blocked = not caps.get("mldsa_certificates")
        if id_eps:
            checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity to PQ clients (quantum forgery)",
                           "result": "fail" if bad else "pass",
                           "detail": ("blocked: " + ("FIPS mode - ML-DSA awaits FIPS 140-3 validation" if caps.get("fips")
                                                     else "OpenSSL on this host has no ML-DSA")) if (bad and blocked)
                           else ", ".join("%s:%s %s" % (host, e["port"], (e["pq_cert"] or {}).get("key") or e["cert"]["key"] or "?") for e in id_eps)})
        else:
            checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity to PQ clients (quantum forgery)",
                           "result": "na", "detail": "no TLS service on the demo identity ports %s" % (id_ports,)})
    else:
        checks.append({"id": "tls_kex", "label": "TLS key exchange uses hybrid ML-KEM", "result": "na",
                       "detail": "no TLS service reachable from the control node"})
        checks.append({"id": "tls_identity", "label": "TLS server offers an ML-DSA identity", "result": "na",
                       "detail": "no TLS service reachable from the control node"})
    if summary["ssh"] and summary["ssh"]["kex"]:
        ok = summary["ssh"]["kex"] in PQ_SSH_KEX
        detail = summary["ssh"]["kex"]
        if not ok and not summary["ssh"]["capable"]:
            detail += " - OpenSSH on this release has no ML-KEM (RHEL 9.8+ or 10.x needed)"
        checks.append({"id": "ssh_kex", "label": "SSH (the Ansible channel) negotiates hybrid ML-KEM",
                       "result": "pass" if ok else "fail", "detail": detail})
    else:
        checks.append({"id": "ssh_kex", "label": "SSH (the Ansible channel) negotiates hybrid ML-KEM", "result": "na",
                       "detail": (summary["ssh"] or {}).get("error") or "SSH probe not run"})
    applicable = [c for c in checks if c["result"] != "na"]
    passed = [c for c in applicable if c["result"] == "pass"]
    summary["passed"], summary["applicable"] = len(passed), len(applicable)
    summary["score"] = int(round(100.0 * len(passed) / len(applicable))) if applicable else 0
    # ---- findings (what to tell the customer)
    f = summary["findings"]
    if not summary["policy"]["pq_active"]:
        f.append({"severity": "high", "area": "Policy", "asset": "crypto-policies (%s)" % pol.get("current"),
                  "issue": "Post-quantum algorithms are disabled system-wide.",
                  "fix": rec.get("reason") or "Enable PQC in the system-wide policy."})
    for e in eps:
        if not e["hybrid_supported"]:
            f.append({"severity": "high", "area": "TLS", "asset": "%s:%s (%s)" % (host, e["port"], e["process"] or "?"),
                      "issue": "Key exchange %s is quantum-vulnerable: recorded traffic can be decrypted later." % (e["kex"] or "?"),
                      "fix": "Enable hybrid ML-KEM through the crypto policy, then restart the service."})
        if not e["pq_identity"]:
            in_scope = not meta.get("identity_ports") or e["port"] in meta.get("identity_ports")
            f.append({"severity": "medium" if in_scope else "info", "area": "TLS",
                      "asset": "%s:%s certificate (%s)" % (host, e["port"], e["process"] or "?"),
                      "issue": "Only a %s certificate is offered (quantum forgery risk)." % (e["cert"]["key"] or "classical"),
                      "fix": "Issue an ML-DSA certificate from a private PQC CA and serve it alongside the classical one."
                      + ("" if in_scope else " (not part of this demo's scope)")})
    if summary["ssh"] and summary["ssh"]["kex"] and summary["ssh"]["kex"] not in PQ_SSH_KEX:
        f.append({"severity": "high", "area": "SSH", "asset": "%s:%s sshd" % (host, sshi.get("port") or 22),
                  "issue": "Automation channel key exchange %s is quantum-vulnerable." % summary["ssh"]["kex"],
                  "fix": ("The PQ subpolicy (RHEL 9.8+) or RHEL 10.1+ enables mlkem768x25519-sha256. If it is still missing "
                          "from 'sshd -T' with PQ enabled, update the crypto-policies package (RHBA-2026:18629).")
                  if summary["ssh"]["capable"]
                  else "Update to RHEL 9.8+ (OpenSSH 9.9) or RHEL 10.x for ML-KEM SSH key exchange."})
    hk = [k for k in sshi.get("host_keys") or []]
    if hk:
        f.append({"severity": "info", "area": "SSH", "asset": "SSH host keys",
                  "issue": "Host keys are classical (%s); no standardized PQ SSH signature exists yet." %
                  ", ".join(sorted(set("%s-%s" % (k["type"], k["bits"]) for k in hk))),
                  "fix": "Track IETF ML-DSA-for-SSH work; key exchange is the priority (HNDL)."})
    disk = [c for c in scan.get("certificates") or [] if alg_status(cert_key_name(c)) == "quantum-vulnerable"]
    if disk:
        f.append({"severity": "info", "area": "PKI", "asset": "%d certificate(s) on disk" % len(disk),
                  "issue": "Classical public keys found in %s." % ", ".join(sorted(set(c["path"].rsplit("/", 1)[0] for c in disk))[:3]),
                  "fix": "Plan re-issuance with ML-DSA where clients support it (NIST IR 8547: deprecated after 2030)."})
    pkgs = scan.get("packages") or {}
    pq_keys = [k for k in pkgs.get("rpm_signing_keys") or [] if k.get("post_quantum")]
    if pq_keys:
        f.append({"severity": "good", "area": "Supply chain", "asset": "RPM signing",
                  "issue": "Red Hat post-quantum release key is installed (ML-DSA-87+Ed448).", "fix": "-"})
    for vol in scan.get("luks") or []:
        f.append({"severity": "good", "area": "Data at rest", "asset": vol.get("device"),
                  "issue": "LUKS %s %s-bit: symmetric, not affected by Shor's algorithm." % (vol.get("cipher"), vol.get("key_bits")),
                  "fix": "-"})
    if any(p.get("error") == "client-unsupported" for ep in _endpoints(tls) for p in ep.get("probes") or []):
        f.insert(0, {"severity": "high", "area": "Tooling", "asset": "control node OpenSSL",
                     "issue": "The probe client does not support ML-KEM/ML-DSA, so PQ results for this host are not conclusive.",
                     "fix": "Run the demo from a RHEL 10.1+ control node (OpenSSL 3.5)."})
        summary["probe_client_limited"] = True
    consumers = pkgs.get("consumers") or {}
    summary["sbom"] = {lib: len(names) for lib, names in consumers.items()}
    summary["sbom_providers"] = ["%s-%s-%s" % (p["name"], p["version"], p["release"]) for p in pkgs.get("providers") or []]
    summary["pq_rpm_key"] = bool(pq_keys)
    return summary


# ---------------------------------------------------------------- CBOM (CycloneDX 1.6)
def _purl(pkg, distro):
    purl = "pkg:rpm/redhat/%s@%s-%s?arch=%s" % (pkg["name"], pkg["version"], pkg["release"], pkg["arch"])
    if pkg.get("epoch"):
        purl += "&epoch=%s" % pkg["epoch"]
    if distro:
        purl += "&distro=%s" % distro
    return purl


class _Bom(object):
    def __init__(self):
        self.components = []
        self.refs = {}
        self.deps = {}

    def add(self, comp):
        ref = comp["bom-ref"]
        if ref not in self.refs:
            self.refs[ref] = comp
            self.components.append(comp)
        return ref

    def dep(self, ref, depends=None, provides=None):
        entry = self.deps.setdefault(ref, {"ref": ref, "dependsOn": [], "provides": []})
        for r in depends or []:
            if r not in entry["dependsOn"] and r != ref:
                entry["dependsOn"].append(r)
        for r in provides or []:
            if r not in entry["provides"] and r != ref:
                entry["provides"].append(r)

    def algorithm(self, name, observed_by, location=None, usage="in-use", arch=None):
        if not name:
            return None
        ref = "crypto/algorithm/%s" % _slug(name)
        if ref in self.refs:
            comp = self.refs[ref]
            rank = {"capability": 0, "allowed": 1, "in-use": 2}
            for p in comp["properties"]:
                if p["name"] == "%s:usage" % NS and rank.get(usage, 2) > rank.get(p["value"], 2):
                    p["value"] = usage
            return ref
        primitive, param, curve, classical, quantum, family = _dynamic_alg(name)
        props = {"primitive": primitive}
        if param:
            props["parameterSetIdentifier"] = param
        if curve:
            props["curve"] = curve
        if classical is not None:
            props["classicalSecurityLevel"] = classical
        if quantum is not None:
            props["nistQuantumSecurityLevel"] = quantum
        props["executionEnvironment"] = "software-plain-ram"
        plat = {"x86_64": "x86_64", "aarch64": "armv8-a", "s390x": "s390x", "ppc64le": "ppc64le"}.get(arch or "")
        if plat:
            props["implementationPlatform"] = plat
        if primitive == "ae" and "GCM" in name:
            props["mode"] = "gcm"
        if primitive == "ae" and "CCM" in name:
            props["mode"] = "ccm"
        status = alg_status(name)
        comp = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [
                _prop("status", status), _prop("threat", alg_threat(name)), _prop("usage", usage),
                _prop("cnsa2-parameters", cnsa2_param(name)), _prop("observed-by", observed_by),
            ],
        }
        if family:
            comp["properties"].append(_prop("family", family))
        if status == "quantum-vulnerable":
            comp["properties"].append(_prop("nist-ir-8547", "deprecated after 2030, disallowed after 2035"))
        if location:
            comp["properties"].append(_prop("location", location))
        return self.add(comp)


def _cert_component(bom, cert, observed_by, location, arch):
    key_name = cert_key_name(cert)
    sig_name = cert.get("signature_algorithm") or "unknown"
    sig_ref = bom.algorithm(_sig_asset(sig_name, cert), observed_by, location, arch=arch)
    key_ref = bom.algorithm(key_name, observed_by, location, arch=arch)
    fp = cert.get("sha256") or hashlib.sha256((cert.get("subject", "") + cert.get("serial", "")).encode()).hexdigest()
    pk_ref = "crypto/key/%s" % fp[:24]
    if pk_ref not in bom.refs:
        pk = {"type": "cryptographic-asset", "bom-ref": pk_ref, "name": "%s public key (%s)" % (key_name, cert.get("subject")),
              "cryptoProperties": {"assetType": "related-crypto-material",
                                   "relatedCryptoMaterialProperties": {"type": "public-key", "state": "active", "algorithmRef": key_ref}},
              "properties": [_prop("status", alg_status(key_name)), _prop("threat", "quantum-forgery")]}
        if cert.get("public_key_bits"):
            pk["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] = int(cert["public_key_bits"])
        bom.add(pk)
    ref = "crypto/certificate/%s" % fp[:24]
    if ref in bom.refs:
        comp = bom.refs[ref]
        locs = [p for p in comp["properties"] if p["name"] == "%s:location" % NS]
        if locs and location not in locs[0]["value"].split("; "):
            locs[0]["value"] += "; " + location
        return ref
    cprops = {"subjectName": cert.get("subject") or "", "issuerName": cert.get("issuer") or "",
              "signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": pk_ref,
              "certificateFormat": "X.509", "certificateExtension": "pem"}
    if cert.get("not_before"):
        cprops["notValidBefore"] = cert["not_before"]
    if cert.get("not_after"):
        cprops["notValidAfter"] = cert["not_after"]
    comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": "Certificate %s (%s)" % (cert.get("subject") or fp[:12], key_name),
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cprops},
            "properties": [_prop("status", alg_status(key_name)), _prop("threat", "quantum-forgery"),
                           _prop("location", location), _prop("observed-by", observed_by),
                           _prop("is-ca", str(bool(cert.get("is_ca"))).lower())]}
    if cert.get("sha256"):
        comp["hashes"] = [{"alg": "SHA-256", "content": cert["sha256"]}]
    bom.add(comp)
    bom.dep(ref, depends=[pk_ref, sig_ref])
    return ref


def _sig_asset(sig_name, cert):
    """Name the asset for a certificate's signature algorithm (keeps ML-DSA, maps RSA-SHA-256 etc.)."""
    if sig_name.startswith("ML-DSA"):
        return sig_name
    return sig_name


def pqc_cbom(scan, tls=None, ssh=None, meta=None):
    """Build a CycloneDX 1.6 BOM: crypto assets (CBOM) + crypto-relevant RPMs (SBOM) + links."""
    meta = meta or {}
    scan = scan or {}
    osi = scan.get("os") or {}
    pol = scan.get("crypto_policy") or {}
    host = meta.get("host") or osi.get("hostname") or "host"
    arch = osi.get("arch")
    distro = "%s-%s" % (osi.get("id") or "rhel", osi.get("version_id") or "")
    bom = _Bom()
    # ---- SBOM: providers, consumers, (optionally) everything
    pkgs = scan.get("packages") or {}
    by_name = {}
    app_names = {"nginx", "nginx-core", "httpd", "openssh-server", "openssh-clients", "crypto-policies-scripts", "sequoia-sq"}
    for pkg in pkgs.get("providers") or []:
        ref = _purl(pkg, distro)
        by_name[pkg["name"]] = ref
        bom.add({"type": "application" if pkg["name"] in app_names else "library", "bom-ref": ref, "name": pkg["name"],
                 "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref,
                 "supplier": {"name": pkg.get("vendor") or "Red Hat, Inc."},
                 "properties": [_prop("role", "crypto-provider")]})
    consumers = pkgs.get("consumers") or {}
    consumer_pkgs = pkgs.get("consumer_packages") or {}
    lib_provider = {"openssl": "openssl-libs", "gnutls": "gnutls", "nss": "nss", "libgcrypt": "libgcrypt"}
    for lib, names in consumers.items():
        prov = by_name.get(lib_provider.get(lib))
        for name in names:
            pkg = consumer_pkgs.get(name)
            if pkg:
                ref = _purl(pkg, distro)
                comp = {"type": "application" if name in app_names else "library", "bom-ref": ref, "name": name,
                        "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref}
            else:
                ref = "pkg:rpm/redhat/%s?distro=%s" % (name, distro)
                comp = {"type": "library", "bom-ref": ref, "name": name, "purl": ref}
            comp["properties"] = [_prop("role", "crypto-consumer"), _prop("inherits-policy-via", lib)]
            ref = bom.add(comp) if ref not in bom.refs else ref
            by_name.setdefault(name, ref)
            if prov:
                bom.dep(ref, depends=[prov])
    for pkg in pkgs.get("all") or []:
        ref = _purl(pkg, distro)
        if ref not in bom.refs:
            bom.add({"type": "library", "bom-ref": ref, "name": pkg["name"],
                     "version": "%s-%s" % (pkg["version"], pkg["release"]), "purl": ref})
    openssl_ref = by_name.get("openssl-libs")
    openssh_ref = by_name.get("openssh-server") or by_name.get("openssh")
    # ---- OpenSSL PQ capability (provided, possibly unused)
    ossl = scan.get("openssl") or {}
    cap_refs = []
    if ossl.get("mlkem"):
        cap_refs += [bom.algorithm("ML-KEM-768", "openssl list -kem-algorithms", usage="capability", arch=arch),
                     bom.algorithm("ML-KEM-1024", "openssl list -kem-algorithms", usage="capability", arch=arch)]
    if ossl.get("mldsa"):
        cap_refs += [bom.algorithm("ML-DSA-65", "openssl list -signature-algorithms", usage="capability", arch=arch),
                     bom.algorithm("ML-DSA-87", "openssl list -signature-algorithms", usage="capability", arch=arch)]
    if openssl_ref and cap_refs:
        bom.dep(openssl_ref, provides=[r for r in cap_refs if r])
    services = {s.get("port"): s for s in scan.get("services") or []}
    # ---- TLS endpoints observed from outside
    for ep in _endpoints(tls):
        if not ep.get("speaks_tls"):
            continue
        port = ep.get("port")
        loc = "%s:%s" % (meta.get("address") or host, port)
        alg_refs, cert_refs, suites = [], [], {}
        seen_groups = []
        for probe in ep.get("probes") or []:
            if not probe.get("handshake"):
                continue
            g = probe.get("group")
            if g:
                if g not in seen_groups:
                    seen_groups.append(g)
                alg_refs.append(bom.algorithm(g, "TLS handshake from control node", loc, arch=arch))
            cert = probe.get("certificate")
            if cert:
                cert_refs.append(_cert_component(bom, cert, "presented in TLS handshake", loc, arch))
                alg_refs.append(bom.algorithm(_peer_sig_name(probe.get("peer_signature_type"), cert),
                                              "TLS handshake from control node", loc, arch=arch))
            cipher = probe.get("cipher")
            if cipher and cipher not in suites:
                algs, ids = TLS13_SUITES.get(cipher, ([], []))
                suites[cipher] = {"name": cipher,
                                  "algorithms": [bom.algorithm(a, "TLS handshake from control node", loc, arch=arch) for a in algs],
                                  "identifiers": ids}
        alg_refs = [r for r in dict.fromkeys(alg_refs) if r]
        cert_refs = list(dict.fromkeys(cert_refs))
        svc = services.get(port) or {}
        proto_ref = "crypto/protocol/tls/%s" % _slug(loc)
        versions = sorted(set(p.get("protocol") for p in ep.get("probes") or [] if p.get("protocol")))
        best = "pq-hybrid" if any(g in HYBRID_GROUPS for g in seen_groups) else (
            "quantum-vulnerable" if seen_groups else "unknown")
        proto = {"type": "cryptographic-asset", "bom-ref": proto_ref, "name": "TLS endpoint %s" % loc,
                 "cryptoProperties": {"assetType": "protocol",
                                      "protocolProperties": {"type": "tls",
                                                             "version": (versions[-1].replace("TLSv", "") if versions else "unknown"),
                                                             "cipherSuites": list(suites.values()),
                                                             "cryptoRefArray": alg_refs + cert_refs}},
                 "properties": [_prop("status", best), _prop("location", loc),
                                _prop("observed-by", "outside-in openssl s_client probes from the control node"),
                                _prop("groups-negotiated", ",".join(seen_groups) or "none"),
                                _prop("service", svc.get("process") or "unknown")]}
        bom.add(proto)
        bom.dep(proto_ref, depends=alg_refs + cert_refs)
        svc_pkg = by_name.get(svc.get("package") or "")
        if not svc_pkg and svc.get("process") == "nginx":
            svc_pkg = by_name.get("nginx-core") or by_name.get("nginx")
        if svc_pkg:
            bom.dep(svc_pkg, depends=[proto_ref] + ([openssl_ref] if openssl_ref else []))
        if openssl_ref:
            bom.dep(openssl_ref, provides=[r for r in alg_refs])
    # ---- SSH service
    sshi = scan.get("ssh") or {}
    sp = _ssh(ssh)
    ssh_algs = list(sshi.get("server_kex") or [])
    if sp and sp["default"].get("kex") and sp["default"]["kex"] not in ssh_algs:
        ssh_algs.insert(0, sp["default"]["kex"])
    if ssh_algs or sp:
        loc = "%s:%s" % (meta.get("address") or host, sshi.get("port") or 22)
        neg_kex = sp["default"].get("kex") if sp else None
        refs = [bom.algorithm(a, "ssh -v from the control node" if a == neg_kex else "sshd -T (effective server configuration)",
                              loc, usage="in-use" if a == neg_kex else "allowed", arch=arch) for a in ssh_algs]
        hk_refs = []
        for key in sshi.get("host_keys") or []:
            name = "RSA-%s" % key["bits"] if key["type"] == "RSA" else (
                "ECDSA-P%s" % key["bits"] if key["type"] == "ECDSA" else ("Ed25519" if key["type"] == "ED25519" else key["type"]))
            aref = bom.algorithm(name, "ssh host key", loc, arch=arch)
            kref = "crypto/key/ssh-host-%s" % _slug(key["fingerprint"])[-24:]
            bom.add({"type": "cryptographic-asset", "bom-ref": kref, "name": "SSH host key %s (%s)" % (name, key["path"]),
                     "cryptoProperties": {"assetType": "related-crypto-material",
                                          "relatedCryptoMaterialProperties": {"type": "public-key", "state": "active",
                                                                              "algorithmRef": aref, "size": int(key["bits"]),
                                                                              "id": key["fingerprint"]}},
                     "properties": [_prop("status", alg_status(name)), _prop("threat", "quantum-forgery"), _prop("location", key["path"])]})
            hk_refs.append(kref)
            refs.append(aref)
        refs = [r for r in dict.fromkeys(refs) if r]
        neg = sp["default"].get("kex") if sp else None
        sref = "crypto/protocol/ssh/%s" % _slug(loc)
        bom.add({"type": "cryptographic-asset", "bom-ref": sref, "name": "SSH service %s" % loc,
                 "cryptoProperties": {"assetType": "protocol",
                                      "protocolProperties": {"type": "ssh", "version": "2.0", "cryptoRefArray": refs + hk_refs}},
                 "properties": [_prop("status", alg_status(neg) if neg else "unknown"), _prop("location", loc),
                                _prop("kex-negotiated", neg or "unknown"),
                                _prop("server-accepts-mlkem", str(bool(sp and sp.get("server_accepts_pq"))).lower()),
                                _prop("observed-by", "ssh -v from the control node (the Ansible channel) and sshd -T")]})
        bom.dep(sref, depends=refs + hk_refs)
        if openssh_ref:
            bom.dep(openssh_ref, depends=[sref] + ([openssl_ref] if openssl_ref else []), provides=refs)
    # ---- certificates on disk
    for cert in scan.get("certificates") or []:
        cref = _cert_component(bom, cert, "filesystem scan", cert.get("path"), arch)
        for user in cert.get("used_by") or []:
            pref = by_name.get(user) or by_name.get(user + "-core")
            if pref:
                bom.dep(pref, depends=[cref])
    # ---- data at rest and software signing
    for vol in scan.get("luks") or []:
        if (vol.get("cipher") or "").startswith("aes-xts") and vol.get("key_bits") == 512:
            bom.algorithm("AES-256-XTS", "cryptsetup luksDump", vol.get("device"), arch=arch)
    if any(k.get("post_quantum") for k in pkgs.get("rpm_signing_keys") or []):
        ref = bom.algorithm("ML-DSA-87+Ed448", "rpm -q gpg-pubkey (Red Hat PQ release key)", "rpmdb", arch=arch)
        if by_name.get("rpm-sequoia"):
            bom.dep(by_name["rpm-sequoia"], provides=[ref])
    summary = pqc_assess(scan, tls, ssh, meta)
    deps = []
    for entry in bom.deps.values():
        clean = {"ref": entry["ref"]}
        if entry["dependsOn"]:
            clean["dependsOn"] = [r for r in entry["dependsOn"] if r in bom.refs]
        if entry["provides"]:
            clean["provides"] = [r for r in entry["provides"] if r in bom.refs]
        if entry["ref"] in bom.refs:
            deps.append(clean)
    counts = {}
    for comp in bom.components:
        if comp["type"] == "cryptographic-asset":
            status = [p["value"] for p in comp.get("properties", []) if p["name"] == "%s:status" % NS]
            usage = [p["value"] for p in comp.get("properties", []) if p["name"] == "%s:usage" % NS]
            if usage and usage[0] in ("capability", "allowed"):
                continue
            key = status[0] if status else "unknown"
            counts[key] = counts.get(key, 0) + 1
    host_ref = "host/%s" % _slug(host)
    bom_doc = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {
            "timestamp": meta.get("generated_at") or _now(),
            "lifecycles": [{"phase": "operations"}, {"phase": "discovery"}],
            "tools": {"components": [{"type": "application", "name": KIT_NAME, "version": KIT_VERSION,
                                      "description": "Agentless discovery with Ansible (pqc_host_scan, pqc_tls_probe, pqc_ssh_probe)"}]},
            "component": {"type": "operating-system", "bom-ref": host_ref, "name": osi.get("name") or "Linux",
                          "version": osi.get("version_id") or "unknown",
                          "description": "%s (%s)" % (host, arch or "?"),
                          "properties": [_prop("hostname", host), _prop("fqdn", osi.get("fqdn") or host),
                                         _prop("kernel", osi.get("kernel") or "?"), _prop("fips-mode", str(bool(osi.get("fips"))).lower()),
                                         _prop("crypto-policy", pol.get("current") or "?"),
                                         _prop("crypto-policy-pq-active", str(bool(pol.get("pq_active"))).lower())]},
            "properties": [_prop("phase", meta.get("phase") or "discovery"), _prop("run-id", meta.get("run_id") or "-"),
                           _prop("profile", meta.get("profile") or "nist"),
                           _prop("readiness-score", summary["score"]),
                           _prop("assets-in-use-quantum-vulnerable", counts.get("quantum-vulnerable", 0)),
                           _prop("assets-in-use-pq-or-hybrid", counts.get("pq", 0) + counts.get("pq-hybrid", 0)),
                           _prop("note", "usage=in-use: negotiated or presented; allowed: enabled fallback; capability: implemented, unused")],
        },
        "components": bom.components,
        "dependencies": deps,
    }
    return bom_doc


def pqc_cbom_stats(bom):
    """Small summary of a CBOM for console and report (in-use assets only in by_status)."""
    stats = {"components": 0, "crypto_assets": 0, "packages": 0, "by_status": {}, "by_type": {}, "allowed": 0}
    for comp in (bom or {}).get("components") or []:
        stats["components"] += 1
        if comp.get("type") == "cryptographic-asset":
            props = {p["name"]: p["value"] for p in comp.get("properties") or []}
            if props.get("%s:usage" % NS) == "capability":
                continue
            stats["crypto_assets"] += 1
            if props.get("%s:usage" % NS) == "allowed":
                stats["allowed"] += 1
                continue
            st = props.get("%s:status" % NS, "unknown")
            stats["by_status"][st] = stats["by_status"].get(st, 0) + 1
            at = comp["cryptoProperties"]["assetType"]
            stats["by_type"][at] = stats["by_type"].get(at, 0) + 1
        else:
            stats["packages"] += 1
    return stats


# ---------------------------------------------------------------- proofs
def pqc_proofs(tls=None, ssh=None, scan=None, meta=None):
    """Evaluate the verification probes for one host into PASS/FAIL/WARN/INFO proofs."""
    meta = meta or {}
    scan = scan or {}
    caps = scan.get("capabilities") or {}
    pol = scan.get("crypto_policy") or {}
    host = meta.get("host") or "host"
    profile = meta.get("profile") or "nist"
    proofs = []

    def add(pid, label, result, expected, observed, evidence=None):
        proofs.append({"id": pid, "host": host, "label": label, "result": result,
                       "expected": expected, "observed": observed, "evidence": evidence or []})

    eps = [e for e in _endpoints(tls) if e.get("speaks_tls")]
    for ep in eps:
        port = ep.get("port")
        pq = _probe(ep, "pq-client") or {}
        legacy = _probe(ep, "legacy-client") or {}
        cnsa = _probe(ep, "cnsa2")
        group_ok = pq.get("handshake") and pq.get("group") in HYBRID_GROUPS
        add("tls-pq-kex", "%s:%s  PQ client gets hybrid ML-KEM key exchange" % (host, port),
            "pass" if group_ok else "fail", "X25519MLKEM768 (or another hybrid ML-KEM group)",
            pq.get("group") or pq.get("error") or "-", pq.get("evidence_lines"))
        sig = str(pq.get("peer_signature_type") or "")
        auth_ok = pq.get("handshake") and sig.lower().startswith("mldsa") and pq.get("verify_code") == 0
        if not caps.get("mldsa_certificates") and not auth_ok:
            add("tls-pq-auth", "%s:%s  PQ client authenticates the server with ML-DSA" % (host, port), "warn",
                "mldsa65 signature, chain verified to the PQC root, name checked",
                "not deployed: %s" % ("FIPS mode" if caps.get("fips") else "no ML-DSA on host"), pq.get("evidence_lines"))
        else:
            add("tls-pq-auth", "%s:%s  PQ client authenticates the server with ML-DSA" % (host, port),
                "pass" if auth_ok else "fail", "mldsa65 signature, chain verified to the PQC root, name checked",
                "%s, verify=%s" % (sig or pq.get("error") or "-", pq.get("verify_text") or pq.get("verify_code")),
                pq.get("evidence_lines"))
        leg_ok = legacy.get("handshake") and legacy.get("verify_code") == 0 and \
            str(legacy.get("peer_signature_type") or "").upper().startswith("RSA")
        add("tls-legacy", "%s:%s  Legacy client still connects (no outage)" % (host, port),
            "pass" if leg_ok else "fail", "RSA-PSS signature with a classical group, verified to the legacy CA",
            "%s / %s" % (legacy.get("peer_signature_type") or legacy.get("error") or "-", legacy.get("group") or "-"),
            legacy.get("evidence_lines"))
        if cnsa is not None:
            c_ok = cnsa.get("handshake") and cnsa.get("group") == "SecP384r1MLKEM1024" and \
                str(cnsa.get("peer_signature_type") or "").lower() == "mldsa87"
            add("tls-cnsa2", "%s:%s  CNSA 2.0 parameter check (ML-KEM-1024 + ML-DSA-87)" % (host, port),
                "pass" if c_ok else ("fail" if profile == "cnsa2" else "info"),
                "SecP384r1MLKEM1024 with an mldsa87 signature",
                "%s / %s" % (cnsa.get("group") or cnsa.get("error") or "-", cnsa.get("peer_signature_type") or "-"),
                cnsa.get("evidence_lines"))
    sp = _ssh(ssh)
    if sp:
        kex = sp["default"].get("kex")
        ok = kex in PQ_SSH_KEX
        res = "pass" if ok else ("warn" if not caps.get("ssh_mlkem") else "fail")
        hint = ""
        if not ok and not caps.get("ssh_mlkem"):
            hint = " (OpenSSH on this release has no ML-KEM)"
        elif not ok:
            hint = " (server does not offer ML-KEM: check 'sshd -T'; update crypto-policies, RHBA-2026:18629)"
        add("ssh-kex", "%s  Ansible SSH channel negotiates hybrid ML-KEM" % host, res, "mlkem768x25519-sha256",
            (kex or sp["default"].get("error") or "-") + hint,
            ["kex: algorithm: %s" % kex, "server accepts mlkem768x25519-sha256: %s" % sp.get("server_accepts_pq")])
    add("policy", "%s  System-wide crypto policy has PQC enabled" % host,
        "pass" if pol.get("pq_active") else "fail", "ML-KEM/ML-DSA present in /etc/crypto-policies/state/CURRENT.pol",
        "%s (%s)" % (pol.get("current"), "PQ active" if pol.get("pq_active") else "PQ off"),
        ["update-crypto-policies --show -> %s" % pol.get("current")] + ["CURRENT.pol: %s" % ", ".join((pol.get("pq_tokens") or [])[:6])])
    return proofs


# ---------------------------------------------------------------- console + report
def _bar(score, width=20):
    filled = int(round(width * (score or 0) / 100.0))
    return "#" * filled + "." * (width - filled)


def pqc_console(summaries, title="PQC DISCOVERY"):
    lines = ["%s  (%d host%s)" % (title, len(summaries or []), "" if len(summaries or []) == 1 else "s")]
    for s in summaries or []:
        lines.append("")
        lines.append("%-8s %-10s policy=%-12s readiness [%s] %3d%%  (%d/%d checks)" % (
            s["host"], s["os"], s["policy"]["current"], _bar(s["score"]), s["score"], s["passed"], s["applicable"]))
        for e in s["endpoints"]:
            lines.append("   TLS %-5s %-8s kex=%-18s cert=%-10s %s" % (
                e["port"], e["process"] or "?", e["kex"] or "?",
                ((e["pq_cert"] or {}).get("key") + "+" if e["pq_cert"] else "") + (e["cert"]["key"] or "?"),
                "HYBRID-PQ" if e["hybrid_supported"] else "QUANTUM-VULNERABLE"))
        if s.get("ssh"):
            lines.append("   SSH       sshd     kex=%-30s %s" % (s["ssh"]["kex"], "HYBRID-PQ" if s["ssh"]["kex"] in PQ_SSH_KEX else "QUANTUM-VULNERABLE"))
        for c in s["checks"]:
            lines.append("   [%s] %s" % ({"pass": "PASS", "fail": "FAIL", "na": " NA "}[c["result"]], c["label"]))
        if s["policy"]["recommendation"].get("action") in ("set", "upgrade"):
            lines.append("   next: %s" % s["policy"]["recommendation"]["reason"])
    return lines


def pqc_proof_console(proofs):
    icons = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "info": "INFO"}
    lines = []
    for p in proofs or []:
        lines.append("[%s] %s" % (icons.get(p["result"], p["result"]), p["label"]))
        lines.append("       expected: %s" % p["expected"])
        lines.append("       observed: %s" % p["observed"])
    passed = len([p for p in proofs or [] if p["result"] == "pass"])
    failed = len([p for p in proofs or [] if p["result"] == "fail"])
    lines.append("")
    lines.append("%d passed, %d failed, %d warnings/info" % (passed, failed, len(proofs or []) - passed - failed))
    return lines


def pqc_report_model(before=None, after=None, proofs=None, evidence=None, meta=None):
    """Assemble everything the HTML report needs (keeps the Jinja template simple)."""
    meta = meta or {}
    before = before or []
    after = after or []

    def fleet(summaries):
        if not summaries:
            return None
        targets = [s for s in summaries if s.get("role") != "reference"] or summaries
        return {"score": int(round(sum(s["score"] for s in targets) / float(len(targets)))),
                "hosts": len(summaries),
                "high": sum(1 for s in summaries for f in s["findings"] if f["severity"] == "high"),
                "vulnerable_endpoints": sum(1 for s in summaries for e in s["endpoints"] if not e["hybrid_supported"]),
                "ssh_vulnerable": sum(1 for s in summaries if s.get("ssh") and s["ssh"]["kex"] not in PQ_SSH_KEX)}

    hosts = []
    names = [s["host"] for s in after] + [s["host"] for s in before if s["host"] not in [a["host"] for a in after]]
    for name in names:
        b = next((s for s in before if s["host"] == name), None)
        a = next((s for s in after if s["host"] == name), None)
        hosts.append({"name": name, "before": b, "after": a, "current": a or b,
                      "proofs": [p for p in proofs or [] if p.get("host") == name]})
    proofs = proofs or []
    return {
        "title": meta.get("title") or "Post-Quantum Readiness Proof",
        "org": meta.get("org") or "Agency",
        "profile": meta.get("profile") or "nist",
        "generated_at": meta.get("generated_at") or _now(),
        "run_id": meta.get("run_id"),
        "fleet_before": fleet(before), "fleet_after": fleet(after),
        "hosts": hosts,
        "proofs": proofs,
        "proof_counts": {k: len([p for p in proofs if p["result"] == k]) for k in ("pass", "fail", "warn", "info")},
        "evidence": evidence or {},
        "kit": "%s %s" % (KIT_NAME, KIT_VERSION),
    }


def pqc_score_lines(before, after=None):
    """'app1   RHEL 9.9   readiness   0% -> 100%' for every host seen in either phase."""
    before = before or []
    after = after or []
    lines = []
    names = [s["host"] for s in before] + [s["host"] for s in after if s["host"] not in [b["host"] for b in before]]
    for name in names:
        b = next((s for s in before if s["host"] == name), None)
        a = next((s for s in after if s["host"] == name), None)
        cur = a or b
        lines.append("%-8s %-10s readiness %4s -> %4s   [%s]%s" % (
            name, cur["os"], ("%d%%" % b["score"]) if b else "-", ("%d%%" % a["score"]) if a else "-",
            _bar(a["score"] if a else b["score"]), "  (reference host, scanned only)" if cur.get("role") == "reference" else ""))
    return lines


def pqc_preflight_table(results, title="PREFLIGHT"):
    """results: list of {host, check, status PASS|WARN|FAIL|INFO, detail, fix}"""
    lines = [title]
    for r in results or []:
        lines.append("[%-4s] %-10s %s" % (r.get("status"), r.get("host", ""), r.get("check")))
        if r.get("detail"):
            lines.append("              %s" % str(r.get("detail"))[:160])
        if r.get("status") in ("FAIL", "WARN") and r.get("fix"):
            lines.append("              fix: %s" % r.get("fix"))
    fails = len([r for r in results or [] if r.get("status") == "FAIL"])
    warns = len([r for r in results or [] if r.get("status") == "WARN"])
    lines.append("")
    lines.append("RESULT: %s  (%d fail, %d warn)" % ("READY" if not fails else "NOT READY", fails, warns))
    return lines


# =====================================================================================
# AAP-PQC additions: FIPS 140-3 annotations, Windows and F5 BIG-IP assessments,
# external-scanner CBOM merge, platform report model.
# =====================================================================================

# Algorithms approved for use in a FIPS 140-3 module (SP 800-140C/D summary, simplified for the
# report). X25519/X448 key agreement and the X25519 ML-KEM hybrid are not approved.
FIPS_APPROVED_EXACT = {
    "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072",
    "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519", "Ed448",
    "AES-128-GCM", "AES-256-GCM", "AES-128-CCM", "AES-256-XTS", "SHA-256", "SHA-384",
}


def fips_approved(name):
    if not name:
        return False
    if name in FIPS_APPROVED_EXACT:
        return True
    match = re.match(r"^(RSA|RSA-PSS)-(\d+)$", name)
    if match:
        return int(match.group(2)) >= 2048
    if re.match(r"^ECDSA-P(256|384|521)$", name):
        return True
    if re.match(r"^(RSA|ECDSA)-SHA-(256|384|512)$", name):
        return True
    return False


def pqc_cbom_fips(bom, fips=None):
    """Annotate every algorithm in a CBOM with FIPS 140-3 facts.

    fips = {"mode": bool, "module": str, "cmvp_status": str, "cmvp_cert": str|None, "validated": bool}
    certificationLevel is fips140-3-l1 only when the host runs in FIPS mode, the module has an
    active CMVP certificate and the algorithm is approved. Otherwise it is "none", with the reason
    kept as properties, so the CBOM never overstates FIPS coverage.
    """
    fips = fips or {}
    import copy
    doc = copy.deepcopy(bom or {})
    validated = _truthy(fips.get("mode")) and _truthy(fips.get("validated"))
    # Published module certificates (RHEL 9 #5573 and the RHEL 10 submissions) predate FIPS 203/204/205:
    # ML-KEM, ML-DSA and SLH-DSA are NIST-approved algorithms but sit outside those module boundaries,
    # so they are never marked as covered unless the module's FIPS provider actually offers them.
    pqc_in_module = _truthy(fips.get("pqc_in_fips_provider"))
    for comp in doc.get("components") or []:
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") != "algorithm":
            continue
        name = comp.get("name")
        approved = fips_approved(name)
        is_pqc = bool(re.search(r"ML-?KEM|ML-?DSA|SLH-?DSA|MLKEM|MLDSA", str(name), re.I))
        in_module = approved and (pqc_in_module or not is_pqc)
        level = "fips140-3-l1" if (validated and in_module) else "none"
        cp.setdefault("algorithmProperties", {})["certificationLevel"] = [level]
        props = comp.setdefault("properties", [])
        props.append(_prop("fips-140-3-approved-algorithm", str(approved).lower()))
        props.append(_prop("fips-in-validated-module-boundary", str(bool(validated and in_module)).lower()))
        props.append(_prop("fips-mode", str(_truthy(fips.get("mode"))).lower()))
        if fips.get("module"):
            props.append(_prop("fips-module", fips.get("module")))
        props.append(_prop("fips-cmvp-status", fips.get("cmvp_status") or "unknown"))
    meta_props = ((doc.get("metadata") or {}).get("properties")) if isinstance(doc.get("metadata"), dict) else None
    if isinstance(meta_props, list):
        meta_props.append(_prop("fips-mode", str(_truthy(fips.get("mode"))).lower()))
        meta_props.append(_prop("fips-cmvp-status", fips.get("cmvp_status") or "unknown"))
        if fips.get("cmvp_cert"):
            meta_props.append(_prop("fips-cmvp-certificate", fips.get("cmvp_cert")))
    return doc


def pqc_fips_panel(raw, cmvp=None, os_key=None):
    """raw: {'fips_enabled': '0|1', 'policy': 'FIPS', 'providers': text, 'module_pkg': 'openssl-...'}
    cmvp: the lab's table of published CMVP status per OS release (vars/fips_cmvp.yml)."""
    raw = raw or {}
    cmvp = cmvp or {}
    entry = cmvp.get(os_key or "", {}) if isinstance(cmvp, dict) else {}
    providers = str(raw.get("providers") or "")
    fips_provider = None
    match = re.search(r"fips\s*\n\s*name:\s*([^\n]+)\n\s*version:\s*([^\n]+)\n\s*status:\s*(\w+)", providers, re.I)
    if match:
        fips_provider = {"name": match.group(1).strip(), "version": match.group(2).strip(), "status": match.group(3).strip()}
    mode = str(raw.get("fips_enabled", "0")).strip() == "1"
    status = entry.get("status") or "not listed"
    validated = status.lower() == "active"
    return {
        "mode": mode,
        "policy": raw.get("policy"),
        "policy_is_fips": str(raw.get("policy") or "").split(":")[0] == "FIPS",
        "provider": fips_provider,
        "module": entry.get("module") or (fips_provider or {}).get("name"),
        "module_pkg": raw.get("module_pkg"),
        "cmvp_status": status,
        "cmvp_cert": entry.get("certificate"),
        "cmvp_as_of": entry.get("as_of"),
        "cmvp_source": entry.get("source"),
        "validated": validated,
        "pqc_in_fips_provider": bool(re.search(r"ML-?KEM|ML-?DSA", str(raw.get("fips_algorithms") or ""), re.I)),
        "note": entry.get("note"),
    }


def _base_summary(host, platform, os_label, meta):
    return {"host": host, "platform": platform, "address": meta.get("address"), "phase": meta.get("phase"),
            "role": "target", "os": os_label, "fips": False, "policy": {"current": "-", "pq_active": False, "recommendation": {}},
            "endpoints": [], "findings": [], "checks": [], "ssh": None, "collector_errors": []}


def _finish(summary):
    applicable = [c for c in summary["checks"] if c["result"] != "na"]
    passed = [c for c in applicable if c["result"] == "pass"]
    summary["passed"], summary["applicable"] = len(passed), len(applicable)
    summary["score"] = int(round(100.0 * len(passed) / len(applicable))) if applicable else 0
    return summary


def _tls_entry(ep):
    default = _probe(ep, "default-client", "default") or {}
    pqk = _probe(ep, "pq-client", "pq-kex") or {}
    shown = default if default.get("handshake") else pqk
    cert = shown.get("certificate") or {}
    hybrid = any(p and p.get("handshake") and p.get("group") in HYBRID_GROUPS for p in (default, pqk))
    return {"port": ep.get("port"), "process": ep.get("process"), "package": None,
            "kex": shown.get("group"), "kex_status": alg_status(shown.get("group")),
            "protocol": shown.get("protocol"), "cipher": shown.get("cipher"),
            "hybrid_supported": hybrid, "pq_identity": False, "legacy_ok": bool(default.get("handshake")),
            "cert": {"key": cert_key_name(cert) if cert else None, "sig": cert.get("signature_algorithm"),
                     "issuer": cert.get("issuer"), "status": alg_status(cert_key_name(cert)) if cert else "unknown"},
            "pq_cert": None}


def _truthy(value):
    """Ansible may hand flags over as strings ('True', 'false', 'yes')."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in ("true", "yes", "on", "1", "enable", "enabled")


def _aslist(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            out.extend(_aslist(v) if isinstance(v, (list, tuple)) else ([str(v.get("name") if isinstance(v, dict) else v)]))
        return [v for v in out if v not in ("", "None")]
    return [v for v in str(value).replace(",", " ").split() if v]


def _win_schannel(win):
    """Schannel facts with the group lists as plain names, also when Windows returned them nested or
    flattened to one "a b c" string (Get-TlsEccCurve emits its list as a single object)."""
    sch = dict((win or {}).get("schannel") or {})
    for k in ("curves_enabled", "hybrid_enabled"):
        sch[k] = " ".join(_aslist(sch.get(k))).split()
    sch["hybrid_enabled"] = [c for c in sch["hybrid_enabled"] if "MLKEM" in c.upper()]
    return sch


def pqc_win_assess(win, tls=None, meta=None):
    """Windows Server 2025: Schannel hybrid ML-KEM, CNG PQC, certificates, FIPS policy."""
    meta = meta or {}
    win = win or {}
    osi = win.get("os") or {}
    host = meta.get("host") or osi.get("hostname") or "windows"
    s = _base_summary(host, "windows", "%s %s.%s" % (osi.get("caption") or "Windows", osi.get("build") or "?", osi.get("ubr") or "?"), meta)
    sch = _win_schannel(win)
    s["fips"] = _truthy(win.get("fips_policy"))
    s["policy"] = {"current": "Schannel groups: " + ", ".join((sch.get("curves_enabled") or [])[:4]),
                   "pq_active": bool(sch.get("hybrid_enabled")), "recommendation": {}}
    s["windows"] = {"ubr": osi.get("ubr"), "min_ubr": meta.get("min_ubr"), "cng": win.get("cng") or {},
                    "hybrid_enabled": sch.get("hybrid_enabled") or [], "first_curve": (sch.get("curves_enabled") or [None])[0],
                    "tls13_server": sch.get("tls13_server_enabled"), "iis": win.get("iis") or {}}
    for ep in _endpoints(tls):
        if ep.get("speaks_tls"):
            s["endpoints"].append(_tls_entry(ep))
    ubr_ok = (osi.get("build") == 26100 or str(osi.get("build")) == "26100") and int(osi.get("ubr") or 0) >= int(meta.get("min_ubr") or 0)
    c = s["checks"]
    c.append({"id": "win_update", "label": "Windows Server 2025 has the hybrid ML-KEM Schannel update (KB5099536+)",
              "result": "pass" if ubr_ok else "fail", "detail": "build %s.%s (need 26100.%s+)" % (osi.get("build"), osi.get("ubr"), meta.get("min_ubr"))})
    c.append({"id": "schannel_hybrid", "label": "Schannel offers a hybrid ML-KEM group first",
              "result": "pass" if s["windows"]["first_curve"] in ("X25519_MLKEM768", "SecP256r1_MLKEM768", "SecP384r1_MLKEM1024") else "fail",
              "detail": "enabled: %s" % (", ".join(sch.get("curves_enabled") or []) or "default list")})
    if s["endpoints"]:
        bad = [e for e in s["endpoints"] if not e["hybrid_supported"]]
        c.append({"id": "tls_kex", "label": "IIS (TLS 1.3) negotiates hybrid ML-KEM (harvest-now-decrypt-later)",
                  "result": "fail" if bad else "pass", "detail": ", ".join("%s:%s %s" % (host, e["port"], e["kex"] or "?") for e in s["endpoints"])})
    else:
        c.append({"id": "tls_kex", "label": "IIS (TLS 1.3) negotiates hybrid ML-KEM", "result": "na", "detail": "no HTTPS reachable"})
    cng = win.get("cng") or {}
    c.append({"id": "cng_pqc", "label": "CNG exposes ML-KEM and ML-DSA (apps can use PQC)",
              "result": "pass" if cng.get("ML-KEM") and cng.get("ML-DSA") else "fail",
              "detail": "ML-KEM=%s ML-DSA=%s" % (cng.get("ML-KEM"), cng.get("ML-DSA"))})
    f = s["findings"]
    if not ubr_ok:
        f.append({"severity": "high", "area": "Patching", "asset": "Windows Update", "issue": "The OS build predates hybrid ML-KEM in Schannel.",
                  "fix": "Install the latest cumulative update (KB5099536 or later), then reboot."})
    if s["endpoints"] and not all(e["hybrid_supported"] for e in s["endpoints"]):
        f.append({"severity": "high", "area": "TLS", "asset": "%s:443 (IIS)" % host,
                  "issue": "Key exchange is classical: recorded HTTPS traffic can be decrypted later.",
                  "fix": "Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0 (and the NIST-curve hybrids), restart IIS."})
    certs = win.get("certs") or []
    classical = [x for x in certs if not str(x.get("key_alg") or "").upper().startswith("ML-DSA")]
    if classical:
        f.append({"severity": "medium", "area": "PKI", "asset": "%d machine certificate(s)" % len(classical),
                  "issue": "Server identities are classical (%s): quantum forgery risk." % ", ".join(sorted(set("%s-%s" % (x.get("key_alg"), x.get("key_bits")) for x in classical))[:3]),
                  "fix": "Plan ML-DSA certificates from AD CS (Windows Server 2025, KB5087539) once clients support them."})
    if _truthy(win.get("fips_policy")):
        f.append({"severity": "info", "area": "FIPS", "asset": "FipsAlgorithmPolicy", "issue": "FIPS mode policy is enabled.",
                  "fix": "Use SecP256r1_MLKEM768 / SecP384r1_MLKEM1024 (NIST curves) rather than X25519 hybrids."})
    return _finish(s)


def pqc_win_cbom(win, tls=None, meta=None):
    meta = meta or {}
    win = win or {}
    osi = win.get("os") or {}
    host = meta.get("host") or "windows"
    bom = _Bom()
    obs = "%s/%s" % (KIT_NAME, "windows-discovery")
    sch = _win_schannel(win)
    for name in sch.get("curves_enabled") or []:
        norm = {"X25519_MLKEM768": "X25519MLKEM768", "SecP256r1_MLKEM768": "SecP256r1MLKEM768",
                "SecP384r1_MLKEM1024": "SecP384r1MLKEM1024", "curve25519": "X25519", "NistP256": "secp256r1",
                "NistP384": "secp384r1", "NistP521": "secp521r1"}.get(name, name)
        bom.algorithm(norm, obs, "Schannel (Get-TlsEccCurve)", usage="allowed", arch="x86_64")
    for ep in _endpoints(tls):
        for p in ep.get("probes") or []:
            if p.get("handshake") and p.get("group"):
                bom.algorithm(p["group"], "%s/tls-probe" % KIT_NAME, "%s:%s %s" % (host, ep.get("port"), p.get("name")), arch="x86_64")
            if p.get("handshake") and p.get("certificate"):
                _cert_component(bom, p["certificate"], "%s/tls-probe" % KIT_NAME, "%s:%s" % (host, ep.get("port")), "x86_64")
    for alg, present in (win.get("cng") or {}).items():
        if present:
            bom.algorithm({"ML-KEM": "ML-KEM-768", "ML-DSA": "ML-DSA-65"}.get(alg, alg), obs, "CNG provider (BCryptOpenAlgorithmProvider)", usage="capability")
    for cert in win.get("certs") or []:
        c = {"public_key_algorithm": "RSA" if str(cert.get("key_alg") or "").upper().startswith("RSA") else ("ECDSA" if "EC" in str(cert.get("key_alg") or "").upper() else cert.get("key_alg")),
             "public_key_bits": cert.get("key_bits"), "curve": cert.get("curve"), "signature_algorithm": cert.get("sig_alg") or "unknown",
             "subject": cert.get("subject") or "", "issuer": cert.get("issuer") or "", "sha256": (cert.get("sha256") or "").lower() or None,
             "not_after": cert.get("not_after"), "not_before": cert.get("not_before")}
        _cert_component(bom, c, obs, "Cert:\\LocalMachine\\My", "x86_64")
    return _bom_doc(bom, host, "Windows Server %s.%s" % (osi.get("build"), osi.get("ubr")), meta)


def _bom_doc(bom, host, os_label, meta):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {
            "timestamp": meta.get("generated_at") or _now(),
            "tools": {"components": [{"type": "application", "name": KIT_NAME, "version": KIT_VERSION,
                                      "supplier": {"name": "Red Hat Ansible Automation Platform demo"}}]},
            "component": {"type": "operating-system", "bom-ref": "host/%s" % _slug(host), "name": host,
                          "description": os_label, "properties": [_prop("platform", meta.get("platform") or "-")]},
            "properties": [_prop("phase", meta.get("phase") or "discovery"), _prop("run-id", meta.get("run_id") or "-")],
        },
        "components": bom.components,
        "dependencies": list(bom.deps.values()),
    }


# --- F5 BIG-IP (network platform) --------------------------------------------------------
# nginx prints groups without an OpenSSL NID as hex code points ($ssl_curve); IANA TLS group IDs:
TLS_GROUP_IDS = {"0x11ec": "X25519MLKEM768", "0x11eb": "SecP256r1MLKEM768", "0x11ed": "SecP384r1MLKEM1024",
                 "0x001d": "X25519", "0x0017": "secp256r1", "0x0018": "secp384r1", "0x0019": "secp521r1"}
_NAMED_GROUPS = {"x25519": "X25519", "prime256v1": "secp256r1", "secp256r1": "secp256r1", "secp384r1": "secp384r1",
                 "secp521r1": "secp521r1", "x25519mlkem768": "X25519MLKEM768", "secp256r1mlkem768": "SecP256r1MLKEM768",
                 "secp384r1mlkem1024": "SecP384r1MLKEM1024"}
# BIG-IP dh-groups tokens -> IANA/OpenSSL names used everywhere else in the report and CBOM
BIGIP_GROUPS = {"X25519MLKEM768": "X25519MLKEM768", "P256MLKEM768": "SecP256r1MLKEM768", "P256RMLKEM768": "SecP256r1MLKEM768",
                "SECP256RMLKEM768": "SecP256r1MLKEM768", "P384MLKEM1024": "SecP384r1MLKEM1024", "P384RMLKEM1024": "SecP384r1MLKEM1024",
                "SECP384RMLKEM1024": "SecP384r1MLKEM1024", "X25519KYBER768": "X25519Kyber768Draft00", "X25519": "X25519",
                "P256": "secp256r1", "P384": "secp384r1", "P521": "secp521r1", "FFDHE2048": "ffdhe2048", "FFDHE3072": "ffdhe3072",
                "FFDHE4096": "ffdhe4096"}


def _ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4]) or (0,)


def pqc_version_at_least(version, minimum):
    """'17.5.1.2' >= '17.5.1' -> True; '?' -> False."""
    v = _ver_tuple(version)
    return v != (0,) and v >= _ver_tuple(minimum)


def pqc_bigip_answer(result):
    """One ansible.builtin.uri loop result -> {'status': int, 'json': {...}}."""
    result = result or {}
    try:
        status = int(result.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    body = result.get("json")
    return {"status": status, "json": body if isinstance(body, dict) else {},
            "msg": str(result.get("msg") or "")[:200]}


def _nested_stats(doc):
    """iControl REST stats ({'entries': {url: {'nestedStats': {'entries': {k: {'description'|'value'}}}}}}) -> flat dict."""
    out = {}

    def walk(entries):
        for k, v in (entries or {}).items():
            if not isinstance(v, dict):
                continue
            if "nestedStats" in v:
                walk((v["nestedStats"] or {}).get("entries"))
            elif "description" in v:
                out[k] = v["description"]
            elif "value" in v:
                out[k] = v["value"]
    walk((doc or {}).get("entries"))
    return out


def pqc_bigip_facts(answers, names=None):
    """Answers from tasks/network/bigip_facts.yml (key -> {status, json}) -> the normalized pqc_bigip."""
    answers = answers or {}
    names = names or {}

    def obj(key):
        a = answers.get(key) or {}
        return a.get("json") if a.get("status") == 200 else None

    ver = _nested_stats(obj("version"))
    ready = _nested_stats(obj("ready"))
    rd = {k.replace("Ready", "").replace("-ready", ""): str(v) for k, v in ready.items()}
    reachable = (answers.get("version") or {}).get("status") == 200
    ready_missing = reachable and (answers.get("ready") or {}).get("status") == 404
    rule = obj("rule") or {}
    cssl = obj("clientssl") or {}
    sssl = obj("serverssl") or {}
    vs = obj("virtual") or {}
    fips = obj("fips") or {}

    def opts(p):
        o = p.get("tmOptions")
        if isinstance(o, str):
            o = o.strip("{} ").split()
        return [x for x in (o or []) if x and x != "none"]

    def prof(p, key):
        o = opts(p)
        return {"name": names.get(key), "exists": bool(p), "cipher_group": p.get("cipherGroup"), "ciphers": p.get("ciphers"),
                "options": o, "tls13": bool(p) and "no-tlsv1.3" not in o,
                "cert": p.get("cert") or ((p.get("certKeyChain") or [{}])[0] or {}).get("cert"), "parent": p.get("defaultsFrom")}

    version = ver.get("Version") or ver.get("version") or "?"
    return {
        "product": ver.get("Product") or "BIG-IP", "version": version, "build": ver.get("Build") or "?",
        "edition": ver.get("Edition"), "reachable": reachable,
        "ready": rd or ({"sys/ready": "not available on this release"} if ready_missing else {}),
        "ready_ok": (bool(rd) and all(v == "yes" for v in rd.values())) or (ready_missing and not rd),
        "rule": {"name": names.get("rule"), "exists": bool(rule), "dh_groups": rule.get("dhGroups"), "cipher": rule.get("cipher"),
                 "signature_algorithms": rule.get("signatureAlgorithms")},
        "clientssl": prof(cssl, "clientssl"), "serverssl": prof(sssl, "serverssl"),
        "virtual": {"name": names.get("virtual"), "exists": bool(vs), "destination": vs.get("destination"), "pool": vs.get("pool"),
                    "translate_address": vs.get("translateAddress") or "?", "translate_port": vs.get("translatePort") or "?"},
        "fips": str(fips.get("value") or "").lower() in ("true", "enable", "enabled", "yes"),
    }


def _bigip_groups(dh):
    """'X25519MLKEM768:DEFAULT' -> ['X25519MLKEM768', 'DEFAULT'] with IANA names."""
    return [BIGIP_GROUPS.get(t.strip().upper(), t.strip()) for t in str(dh or "").split(":") if t.strip()]


def pqc_bigip_backend(lines, http="", backend=None):
    """backend_facts.yml output -> what the app server negotiated with the BIG-IP (server-side TLS)."""
    kv = {}
    for line in lines or []:
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    log = kv.get("line") or ""
    m = re.search(r"curve=(\S+)", log)
    raw = m.group(1) if m else ""
    group = TLS_GROUP_IDS.get(raw.lower(), _NAMED_GROUPS.get(raw.lower(), raw)) if raw and raw != "-" else ""
    proto = re.search(r"\b(TLSv1(?:\.[0-3])?)\b", log)
    parts = str(http or "").split()
    return {"backend": backend, "http_status": parts[0] if parts else "", "log_line": log, "group": group,
            "group_raw": raw, "protocol": proto.group(1) if proto else "", "backend_policy": kv.get("policy") or "",
            "hybrid": group in HYBRID_GROUPS}


def _known_tls12_bug(version, fixed):
    """F5 bug ID 2064505 (17.5.1 to 17.5.1.6): TLS 1.2 fails when hybrid groups come first."""
    v = _ver_tuple(version)
    if v < (17, 5, 1):
        return False
    for f in fixed or ["17.5.1.8", "21.0.0"]:
        ft = _ver_tuple(f)
        if v[:2] == ft[:2] and v >= ft:
            return False
    return v < _ver_tuple("21.0.0")


def pqc_net_assess(bigip, backend=None, tls=None, meta=None, tls_mgmt=None):
    """F5 BIG-IP: hybrid ML-KEM on the virtual server (client side), the hop to the app server (server side),
    classical clients still served, management TLS, FIPS compliance mode."""
    meta = meta or {}
    bigip = bigip or {}
    backend = backend or {}
    host = meta.get("host") or "bigip"
    ver = bigip.get("version") or "?"
    s = _base_summary(host, "network", "%s %s" % (bigip.get("product") or "BIG-IP", ver), meta)
    s["fips"] = _truthy(bigip.get("fips"))
    rule = bigip.get("rule") or {}
    groups = _bigip_groups(rule.get("dh_groups"))
    hybrids = [g for g in groups if g in HYBRID_GROUPS]
    s["policy"] = {"current": "cipher rule %s dh-groups %s" % (rule.get("name") or "?", rule.get("dh_groups") or "?"),
                   "pq_active": bool(hybrids), "recommendation": {}}
    vip = next(iter(_endpoints(tls)), {}) or {}
    pq = _probe(vip, "pq-client") or {}
    nist = _probe(vip, "nist-hybrid-client") or {}
    leg = _probe(vip, "legacy-client") or {}
    dflt = _probe(vip, "default-client") or {}
    mgmt_ep = next(iter(_endpoints(tls_mgmt)), {}) or {}
    mgmt = _probe(mgmt_ep, "default-client") or {}
    for ep in _endpoints(tls):
        if ep.get("speaks_tls"):
            s["endpoints"].append(_tls_entry(ep))
    s["bigip"] = {"version": ver, "build": bigip.get("build"), "dh_groups": rule.get("dh_groups"), "groups": groups,
                  "virtual": (bigip.get("virtual") or {}).get("name"), "destination": (bigip.get("virtual") or {}).get("destination"),
                  "clientssl_tls13": (bigip.get("clientssl") or {}).get("tls13"), "serverssl_tls13": (bigip.get("serverssl") or {}).get("tls13"),
                  "client_default": dflt.get("group"), "client_pq": pq.get("group"), "client_nist": nist.get("group"),
                  "client_legacy": leg.get("group"), "server_side": backend.get("group"), "server_protocol": backend.get("protocol"),
                  "backend": backend.get("backend") or meta.get("backend"), "backend_policy": backend.get("backend_policy"),
                  "http_status": backend.get("http_status"), "mgmt_group": mgmt.get("group"), "server_log": backend.get("log_line")}
    capable = pqc_version_at_least(ver, meta.get("min_version") or "17.5.1")
    nist_capable = pqc_version_at_least(ver, meta.get("nist_hybrid_version") or "21.1")
    c = s["checks"]
    c.append({"id": "bigip_release", "label": "TMOS supports hybrid ML-KEM for TLS 1.3 (17.5.1+)",
              "result": "pass" if capable else "fail", "detail": "BIG-IP %s" % ver})
    c.append({"id": "vip_config", "label": "Virtual server cipher rule offers a hybrid ML-KEM group first",
              "result": "pass" if groups and groups[0] in HYBRID_GROUPS else "fail",
              "detail": "dh-groups %s" % (rule.get("dh_groups") or "?")})
    c.append({"id": "client_side", "label": "Clients negotiate hybrid ML-KEM with the virtual server (harvest-now-decrypt-later)",
              "result": "pass" if pq.get("handshake") and pq.get("group") in HYBRID_GROUPS else ("fail" if vip else "na"),
              "detail": "X25519MLKEM768 client -> %s; default OpenSSL 3.5 client -> %s" % (pq.get("group") or pq.get("error") or "no handshake",
                                                                                            dflt.get("group") or "no handshake")})
    c.append({"id": "legacy_ok", "label": "Classical clients still connect (no outage)",
              "result": "pass" if leg.get("handshake") else ("fail" if vip else "na"), "detail": leg.get("group") or leg.get("error") or "-"})
    c.append({"id": "server_side", "label": "BIG-IP to the app server (%s) uses hybrid ML-KEM" % (backend.get("backend") or "backend"),
              "result": "pass" if backend.get("hybrid") else ("fail" if backend.get("group") else "na"),
              "detail": "%s (app server crypto policy %s)" % (backend.get("group") or "not observed", backend.get("backend_policy") or "?")})
    flows = str(backend.get("http_status") or "").startswith(("2", "3"))
    no_translation = (bigip.get("virtual") or {}).get("translate_address") == "disabled"
    c.append({"id": "traffic", "label": "Requests flow through the virtual server to the app",
              "result": "pass" if flows else ("fail" if backend else "na"),
              "detail": "HTTP %s%s" % (backend.get("http_status") or "none", " (address translation is off)" if no_translation and not flows else "")})
    f = s["findings"]
    if not capable:
        f.append({"severity": "high", "area": "Release", "asset": "%s BIG-IP %s" % (host, ver),
                  "issue": "This TMOS release has no ML-KEM for TLS.", "fix": "Upgrade to BIG-IP 17.5.1 or later (21.1+ for NIST-curve hybrids)."})
    if backend and not flows:
        f.append({"severity": "high", "area": "Application traffic", "asset": "%s virtual server %s" % (host, (bigip.get("virtual") or {}).get("name") or "?"),
                  "issue": "Clients finish the TLS handshake, but no request reaches the app server (HTTP %s)." % (backend.get("http_status") or "none"),
                  "fix": "Turn address translation on for the virtual server (this job does it in apply mode)." if no_translation else
                         "Check the pool member, the route from the BIG-IP to the app server and the server-ssl profile."})
    if not hybrids:
        f.append({"severity": "high", "area": "TLS", "asset": "%s virtual server %s" % (host, (bigip.get("virtual") or {}).get("name") or "?"),
                  "issue": "Client-side key exchange is classical (%s): recorded traffic can be decrypted later." % (dflt.get("group") or "?"),
                  "fix": "Cipher rule dh-groups X25519MLKEM768 first (21.1+: also P256MLKEM768:P384MLKEM1024), TLS 1.3 on in the client-ssl profile."})
    if capable and not nist_capable:
        f.append({"severity": "medium", "area": "FIPS clients", "asset": "%s NIST-curve hybrids" % host,
                  "issue": "FIPS-mode clients offer the NIST-curve hybrids (SecP256r1MLKEM768, SecP384r1MLKEM1024); BIG-IP %s does not, so they fall back to %s." % (ver, nist.get("group") or "classical key exchange"),
                  "fix": "BIG-IP 21.1 adds P256MLKEM768 and P384MLKEM1024."})
    if hybrids and _known_tls12_bug(ver, meta.get("tls12_bug_fixed")):
        f.append({"severity": "high", "area": "TLS 1.2 clients", "asset": "%s BIG-IP %s" % (host, ver),
                  "issue": "F5 bug ID 2064505: TLS 1.2 handshakes fail when hybrid groups precede classical ones in the cipher rule.",
                  "fix": "Upgrade to 17.5.1.8 or 21.0.0+, or keep TLS 1.2-only clients on another virtual server."})
    if backend.get("group") and not backend.get("hybrid"):
        f.append({"severity": "medium", "area": "Server side", "asset": "BIG-IP -> %s:443" % (backend.get("backend") or "app"),
                  "issue": "The hop to the app server is classical (%s); the app server's policy is %s." % (backend.get("group"), backend.get("backend_policy") or "?"),
                  "fix": "Remediate the app server (PQC | E2E | RHEL) so it offers ML-KEM; the server-ssl profile already does."})
    cert = (_probe(vip, "default-client") or {}).get("certificate") or {}
    if cert:
        f.append({"severity": "medium", "area": "PKI", "asset": "%s:%s certificate" % (host, vip.get("port")),
                  "issue": "The virtual server presents a classical identity (%s): quantum forgery risk." % (cert_key_name(cert) or "?"),
                  "fix": "Replace the default self-signed certificate; plan ML-DSA identities when BIG-IP and clients support them."})
    if mgmt.get("handshake") and mgmt.get("group") not in HYBRID_GROUPS:
        f.append({"severity": "info", "area": "Management TLS", "asset": "%s:8443 GUI/REST" % host,
                  "issue": "Management HTTPS negotiated %s (classical)." % (mgmt.get("group") or "?"),
                  "fix": "Restrict management access to the admin network; track F5 releases for PQC on the management plane."})
    if not _truthy(bigip.get("fips")):
        f.append({"severity": "info", "area": "FIPS", "asset": "FIPS 140 compliance mode", "issue": "FIPS 140 compliance mode is off.",
                  "fix": "BIG-IP VE needs the FIPS add-on license; validated boundaries do not include ML-KEM today."})
    return _finish(s)


def pqc_net_cbom(bigip, backend=None, tls=None, meta=None, tls_mgmt=None):
    meta = meta or {}
    bigip = bigip or {}
    backend = backend or {}
    host = meta.get("host") or "bigip"
    bom = _Bom()
    obs = "%s/bigip-discovery" % KIT_NAME
    rule = bigip.get("rule") or {}
    loc = "ltm cipher rule %s" % (rule.get("name") or "?")
    for g in _bigip_groups(rule.get("dh_groups")):
        if g.upper() != "DEFAULT":
            bom.algorithm(g, obs, loc, usage="allowed")
    vs = (bigip.get("virtual") or {}).get("name") or "virtual"
    for side, prof in (("client-side", bigip.get("clientssl") or {}), ("server-side", bigip.get("serverssl") or {})):
        if prof.get("exists"):
            bom.add({"type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls-%s-%s" % (_slug(vs), side),
                     "name": "TLS %s (%s %s)" % ("1.3" if prof.get("tls13") else "1.2", vs, side),
                     "cryptoProperties": {"assetType": "protocol",
                                          "protocolProperties": {"type": "tls", "version": "1.3" if prof.get("tls13") else "1.2"}},
                     "properties": [_prop("location", "ltm profile %s" % prof.get("name")), _prop("observed-by", obs)]})
    for label, data in (("virtual server", tls), ("management", tls_mgmt)):
        for ep in _endpoints(data):
            for p in ep.get("probes") or []:
                if p.get("handshake") and p.get("group"):
                    bom.algorithm(p["group"], "%s/tls-probe" % KIT_NAME, "%s:%s %s (%s)" % (host, ep.get("port"), label, p.get("name")))
                if p.get("handshake") and p.get("certificate"):
                    _cert_component(bom, p["certificate"], "%s/tls-probe" % KIT_NAME, "%s:%s" % (host, ep.get("port")), None)
    if backend.get("group"):
        bom.algorithm(backend["group"], "%s/app-server-log" % KIT_NAME,
                      "BIG-IP -> %s:443 server-side (nginx $ssl_curve)" % (backend.get("backend") or "app"))
    return _bom_doc(bom, host, "%s %s" % (bigip.get("product") or "BIG-IP", bigip.get("version") or "?"), meta)


def pqc_merge_cbom(base, extras=None):
    """Merge external-scanner CBOMs (CBOMkit-theia, Sonar cryptography) into the native CBOM.
    extras: list of {"source": "cbomkit-theia", "bom": {...}}. Components keep their own data and
    gain a pqc-lab:source property; duplicates (same name + asset type) are linked, not repeated."""
    import copy
    doc = copy.deepcopy(base or {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [], "dependencies": []})
    doc.setdefault("components", [])
    seen = {}
    for comp in doc["components"]:
        at = (comp.get("cryptoProperties") or {}).get("assetType") or comp.get("type")
        seen[(str(comp.get("name")).lower(), at)] = comp
        comp.setdefault("properties", []).append(_prop("source", "aap-native"))
    added = {}
    for extra in extras or []:
        src = extra.get("source") or "external"
        added.setdefault(src, 0)
        for comp in (extra.get("bom") or {}).get("components") or []:
            at = (comp.get("cryptoProperties") or {}).get("assetType") or comp.get("type")
            key = (str(comp.get("name")).lower(), at)
            if key in seen:
                seen[key].setdefault("properties", []).append(_prop("also-found-by", src))
                continue
            new = copy.deepcopy(comp)
            new["bom-ref"] = "%s/%s" % (_slug(src), new.get("bom-ref") or _slug(new.get("name")))
            new.setdefault("properties", []).append(_prop("source", src))
            doc["components"].append(new)
            seen[key] = new
            added[src] += 1
    if isinstance(doc.get("metadata"), dict):
        doc["metadata"].setdefault("properties", []).extend(_prop("merged-from-%s" % k, v) for k, v in added.items())
    return doc


def pqc_external_stats(bom, source=None):
    """Counts for an external scanner CBOM: by asset type and quantum-vulnerable public-key material."""
    out = {"source": source, "components": 0, "by_type": {}, "names": []}
    for comp in (bom or {}).get("components") or []:
        out["components"] += 1
        at = (comp.get("cryptoProperties") or {}).get("assetType") or comp.get("type") or "other"
        out["by_type"][at] = out["by_type"].get(at, 0) + 1
        if len(out["names"]) < 40:
            out["names"].append("%s (%s)" % (comp.get("name"), at))
    return out


def pqc_net_proofs(tls, bigip=None, backend=None, meta=None):
    """Outside-in proofs for the BIG-IP virtual server and the hop to the app server."""
    meta = meta or {}
    bigip = bigip or {}
    backend = backend or {}
    host = meta.get("host") or "bigip"
    out = []
    nist_capable = pqc_version_at_least(bigip.get("version"), meta.get("nist_hybrid_version") or "21.1")
    for ep in _endpoints(tls):
        port = ep.get("port")
        pq = _probe(ep, "pq-client") or {}
        dflt = _probe(ep, "default-client") or {}
        nist = _probe(ep, "nist-hybrid-client") or {}
        leg = _probe(ep, "legacy-client") or {}
        out.append({"id": "vip-pq-kex", "host": host, "label": "%s:%s  Browser-style client gets hybrid ML-KEM from the BIG-IP" % (host, port),
                    "result": "pass" if pq.get("handshake") and pq.get("group") == "X25519MLKEM768" else "fail",
                    "expected": "X25519MLKEM768 (TLS 1.3)", "observed": pq.get("group") or pq.get("error") or "-",
                    "evidence": pq.get("evidence_lines")})
        out.append({"id": "vip-default", "host": host, "label": "%s:%s  Default OpenSSL 3.5 client (RHEL 10.3) negotiates hybrid" % (host, port),
                    "result": "pass" if dflt.get("group") in HYBRID_GROUPS else "fail", "expected": "X25519MLKEM768",
                    "observed": dflt.get("group") or dflt.get("error") or "-", "evidence": dflt.get("evidence_lines")})
        nist_ok = nist.get("handshake") and nist.get("group") in HYBRID_GROUPS
        out.append({"id": "vip-nist-hybrid", "host": host,
                    "label": "%s:%s  FIPS-style client (NIST-curve hybrids only)" % (host, port),
                    "result": "pass" if nist_ok else ("fail" if nist_capable else "warn"),
                    "expected": "SecP256r1MLKEM768" + ("" if nist_capable else " (needs BIG-IP 21.1+; %s falls back)" % (bigip.get("version") or "?")),
                    "observed": nist.get("group") or nist.get("error") or "-", "evidence": nist.get("evidence_lines")})
        out.append({"id": "vip-legacy", "host": host, "label": "%s:%s  Classical client still connects (no outage)" % (host, port),
                    "result": "pass" if leg.get("handshake") else "fail", "expected": "classical group handshake",
                    "observed": leg.get("group") or leg.get("error") or "-", "evidence": leg.get("evidence_lines")})
    out.append({"id": "server-side", "host": host,
                "label": "%s  BIG-IP -> app server (%s) hop uses hybrid ML-KEM" % (host, backend.get("backend") or meta.get("backend") or "backend"),
                "result": "pass" if backend.get("hybrid") else "warn",
                "expected": "X25519MLKEM768 in the app server's TLS log",
                "observed": "%s (app server policy %s)" % (backend.get("group") or "not observed", backend.get("backend_policy") or "?"),
                "evidence": [backend.get("log_line")] if backend.get("log_line") else
                            ["Run PQC | E2E | RHEL first: the app server must offer ML-KEM for this hop."]})
    out.append({"id": "traffic", "host": host, "label": "%s  Requests still reach the app through the virtual server" % host,
                "result": "pass" if str(backend.get("http_status") or "").startswith(("2", "3")) else "fail",
                "expected": "HTTP 200", "observed": "HTTP %s" % (backend.get("http_status") or "none"), "evidence": []})
    return out


def pqc_win_proofs(tls, win=None, meta=None):
    meta = meta or {}
    host = meta.get("host") or "windows"
    out = []
    for ep in _endpoints(tls):
        pq = _probe(ep, "pq-client") or {}
        x = _probe(ep, "x25519-hybrid-client") or {}
        leg = _probe(ep, "legacy-client") or {}
        out.append({"id": "tls-pq-kex", "host": host, "label": "%s:%s  PQ client gets hybrid ML-KEM from IIS/Schannel" % (host, ep.get("port")),
                    "result": "pass" if pq.get("handshake") and pq.get("group") in HYBRID_GROUPS else "fail",
                    "expected": "X25519MLKEM768 (or SecP256r1MLKEM768)", "observed": pq.get("group") or pq.get("error") or "-",
                    "evidence": pq.get("evidence_lines")})
        out.append({"id": "tls-x25519-hybrid", "host": host, "label": "%s:%s  Browser-style client (X25519MLKEM768 only)" % (host, ep.get("port")),
                    "result": "pass" if x.get("handshake") and x.get("group") == "X25519MLKEM768" else "fail",
                    "expected": "X25519MLKEM768", "observed": x.get("group") or x.get("error") or "-", "evidence": x.get("evidence_lines")})
        out.append({"id": "tls-legacy", "host": host, "label": "%s:%s  Legacy client still connects (no outage)" % (host, ep.get("port")),
                    "result": "pass" if leg.get("handshake") else "fail", "expected": "classical group handshake",
                    "observed": leg.get("group") or leg.get("error") or "-", "evidence": leg.get("evidence_lines")})
        out.append({"id": "tls-pq-auth", "host": host, "label": "%s:%s  ML-DSA server identity" % (host, ep.get("port")),
                    "result": "info", "expected": "ML-DSA certificate (AD CS, KB5087539)", "observed": "classical certificate (not in this lab's scope)",
                    "evidence": []})
    return out


def pqc_fips_proofs(tls, ssh_multi=None, piv=None, fips=None, meta=None):
    """Extra proofs for the FIPS + PIV green image."""
    meta = meta or {}
    host = meta.get("host") or "fips"
    fips = fips or {}
    piv = piv or {}
    out = []
    out.append({"id": "fips-mode", "host": host, "label": "%s  Kernel and crypto policy are in FIPS mode" % host,
                "result": "pass" if _truthy(fips.get("mode")) and _truthy(fips.get("policy_is_fips")) else "fail",
                "expected": "fips_enabled=1, policy FIPS[:...]", "observed": "fips_enabled=%s, policy %s" % (int(bool(fips.get("mode"))), fips.get("policy")),
                "evidence": ["/proc/sys/crypto/fips_enabled", "update-crypto-policies --show"]})
    out.append({"id": "fips-validation", "host": host, "label": "%s  FIPS 140-3 validation status of the crypto module" % host,
                "result": "pass" if fips.get("validated") else "info",
                "expected": "an Active CMVP certificate for this RHEL release",
                "observed": "%s%s (as of %s)" % (fips.get("cmvp_status"), (" #" + str(fips.get("cmvp_cert"))) if fips.get("cmvp_cert") else "", fips.get("cmvp_as_of") or "?"),
                "evidence": [fips.get("cmvp_source") or "access.redhat.com/compliance/fips"]})
    for ep in _endpoints(tls):
        pq = _probe(ep, "pq-client") or {}
        x = _probe(ep, "x25519-hybrid-client") or {}
        out.append({"id": "fips-tls-hybrid", "host": host, "label": "%s:%s  FIPS mode still negotiates a NIST-curve hybrid (SecP256r1MLKEM768 / SecP384r1MLKEM1024)" % (host, ep.get("port")),
                    "result": "pass" if pq.get("handshake") and pq.get("group") in ("SecP256r1MLKEM768", "SecP384r1MLKEM1024") else "fail",
                    "expected": "SecP256r1MLKEM768 or SecP384r1MLKEM1024", "observed": pq.get("group") or pq.get("error") or "-", "evidence": pq.get("evidence_lines")})
        out.append({"id": "fips-x25519-refused", "host": host, "label": "%s:%s  X25519 hybrids are not available in FIPS mode (expected)" % (host, ep.get("port")),
                    "result": "pass" if not (x.get("handshake") and x.get("group") == "X25519MLKEM768") else "warn",
                    "expected": "handshake refused for X25519MLKEM768-only client", "observed": x.get("group") or x.get("error") or "refused",
                    "evidence": x.get("evidence_lines")})
    for label, probe in (ssh_multi or {}).items():
        res = probe or {}
        kex = (res.get("default") or {}).get("kex")
        out.append({"id": "fips-ssh-%s" % _slug(label), "host": host,
                    "label": "%s  SSH from %s negotiates a FIPS-compatible hybrid (mlkem768nistp256 / mlkem1024nistp384)" % (host, label),
                    "result": "pass" if kex in ("mlkem768nistp256-sha256", "mlkem1024nistp384-sha384") else ("warn" if label.startswith("AAP") else "fail"),
                    "expected": "mlkem768nistp256-sha256 or mlkem1024nistp384-sha384",
                    "observed": kex or (res.get("default") or {}).get("error") or "-",
                    "evidence": ["client: %s" % label, "accepted NIST hybrids: %s" % ", ".join(k for k, v in (res.get("candidates") or {}).items() if v)]})
    if piv:
        out.append({"id": "piv-token-login", "host": host, "label": "%s  Login with the PIV token key works (PKCS#11, no password)" % host,
                    "result": "pass" if _truthy(piv.get("token_login_ok")) else "fail", "expected": "ssh -I <pkcs11 module> succeeds",
                    "observed": piv.get("token_login_detail") or "-", "evidence": piv.get("evidence") or []})
        out.append({"id": "piv-password-refused", "host": host, "label": "%s  Password login is refused for the PIV user" % host,
                    "result": "pass" if _truthy(piv.get("password_refused")) else "fail", "expected": "Permission denied (publickey)",
                    "observed": piv.get("password_detail") or "-", "evidence": []})
        out.append({"id": "piv-policy", "host": host, "label": "%s  Smart card is required for local logins (authselect)" % host,
                    "result": "pass" if _truthy(piv.get("smartcard_required")) else "fail", "expected": "authselect feature with-smartcard-required",
                    "observed": piv.get("authselect") or "-", "evidence": []})
    return out


# --- report view: before/after rows, clients, FIPS 140-3 -----------------------------------
_CHECK_TEXT = {
    "policy": ("System crypto policy", "One system-wide switch that decides which algorithms every service may use."),
    "tls_kex": ("HTTPS key exchange", "Protects recorded traffic from being decrypted later by a quantum computer."),
    "tls_identity": ("Server certificate for post-quantum clients", "Stops a quantum computer from impersonating the server."),
    "ssh_kex": ("SSH key exchange (the Ansible channel)", "Protects admin and automation sessions."),
    "win_update": ("Windows update level", "Hybrid ML-KEM in Windows TLS needs the July 2026 update or later."),
    "schannel_hybrid": ("Windows TLS group order", "The first group Windows offers should be a hybrid one."),
    "cng_pqc": ("Post-quantum algorithms for applications", "Windows exposes ML-KEM and ML-DSA to apps through CNG."),
    "bigip_release": ("BIG-IP release", "Hybrid ML-KEM for TLS 1.3 needs 17.5.1 or later."),
    "vip_config": ("Virtual server cipher rule", "The first group the BIG-IP offers should be a hybrid one."),
    "client_side": ("Clients to BIG-IP", "Protects recorded client traffic from being decrypted later."),
    "legacy_ok": ("Older clients", "Clients without post-quantum support must still connect."),
    "server_side": ("BIG-IP to the app server", "The second hop needs protection too."),
    "traffic": ("Application traffic", "Requests still reach the app through the virtual server."),
}
_CLIENT_ROLES = [
    ("Modern client (RHEL 10.3, OpenSSL 3.5)", ("default-client", "default"), False),
    ("Post-quantum client (hybrid groups only)", ("pq-client", "pq-kex"), False),
    ("Browser-style client (X25519MLKEM768 only)", ("x25519-hybrid-client",), False),
    ("FIPS-style client (NIST-curve hybrids)", ("nist-hybrid-client", "pq-kex-fips"), False),
    ("Older client (classical only)", ("legacy-client", "classical"), True),
]
_NIST_HYBRIDS = {"SecP256r1MLKEM768": "P-256", "mlkem768nistp256-sha256": "P-256",
                 "SecP384r1MLKEM1024": "P-384", "mlkem1024nistp384-sha384": "P-384"}


def pqc_fips_class(name, pqc_in_module=False, platform="rhel"):
    """(code, short status, reason) of one algorithm for FIPS 140-3.
    RHEL 10: FIPS mode offers only the hybrids built on NIST curves (Red Hat KB 7119430).
    Windows: Microsoft's "TLS supported groups" page lists every ML-KEM group and curve25519 as not available in
    the legacy FIPS mode. BIG-IP VE: certificate #5299 lists neither ML-KEM nor X25519."""
    name = str(name or "")
    hybrid = name in HYBRID_GROUPS or name in PQ_SSH_KEX
    if hybrid and platform == "windows":
        return ("no", "Not in FIPS mode", "Microsoft lists no ML-KEM group as available in the Windows FIPS mode.")
    if hybrid and platform == "network":
        return ("no", "Outside the FIPS module", "The BIG-IP VE certificate does not list ML-KEM%s." % ("" if name in _NIST_HYBRIDS else " or X25519"))
    if name in _NIST_HYBRIDS:
        if pqc_in_module:
            return ("yes", "Approved", "Both halves come from the FIPS module.")
        return ("partly", "Works in FIPS mode", "The %s half is FIPS-approved. The ML-KEM half adds quantum protection but is not in a validated module yet." % _NIST_HYBRIDS[name])
    if hybrid:
        return ("no", "Not in FIPS mode", "X25519 is not a FIPS-approved curve, so RHEL leaves this hybrid out of FIPS mode. The NIST-curve hybrids work instead.")
    if name.startswith(("ML-KEM", "ML-DSA", "SLH-DSA")) and "+" not in name:
        std = "FIPS 203" if name.startswith("ML-KEM") else ("FIPS 204" if name.startswith("ML-DSA") else "FIPS 205")
        if pqc_in_module:
            return ("yes", "Approved", "%s, in the FIPS module." % std)
        return ("partly", "Standard yes, module not yet", "%s is a NIST standard, but the validated module does not include it yet." % std)
    if fips_approved(name):
        return ("yes", "Approved", "A quantum computer could break it. That is a separate problem from FIPS."
                if alg_status(name) == "quantum-vulnerable" else "Also strong against quantum attacks.")
    return ("no", "Not approved", "X25519 is not a FIPS-approved curve." if "25519" in name else "Not on the FIPS-approved list.")


def _fips_off_text(platform, blocked):
    if platform == "windows":
        return ("Microsoft lists no ML-KEM group as available in the Windows FIPS mode, so turning it on would bring HTTPS back to "
                "classical key exchange. Microsoft also no longer recommends that setting.")
    if platform == "network":
        return "The hybrid key exchange on the virtual server is outside any validated BIG-IP module today."
    if not blocked:
        return ""
    return "In FIPS mode this server would stop using %s. The NIST-curve hybrids would take over." % _and(blocked)


def _and(items):
    items = list(items)
    return items[0] if len(items) == 1 else "%s and %s" % (", ".join(items[:-1]), items[-1])


def _pick_endpoint(tls, port=None):
    eps = [e for e in _endpoints(tls) if e.get("speaks_tls")]
    return next((e for e in eps if port and e.get("port") == port), eps[0] if eps else None)


def _seen(value):
    """OpenSSL prints <NULL> when no group was agreed; say what that means."""
    return re.sub(r"<NULL>( / -)?", "refused, no common algorithm", str(value or "-"))


def _check_value(check, summary, ep):
    text = str((check or {}).get("detail") or "")
    host = str((summary or {}).get("host") or "")
    if host:
        text = re.sub(r"%s:\d+ " % re.escape(host), "", text)
    text = re.sub(r"^(enabled: |dh-groups )", "", text)
    if check.get("id") == "schannel_hybrid":
        names = text.replace(",", " ").split()
        text = ", ".join(names[:3]) + (" + %d more" % (len(names) - 3) if len(names) > 3 else "")
    if check.get("id") == "cng_pqc":
        text = "Available" if check.get("result") == "pass" else "Missing"
    if check.get("id") == "client_side" and ep:
        text = (_probe(ep, "default-client", "default") or {}).get("group") or text
    if check.get("id") == "tls_identity" and check.get("result") == "na":
        text = "No post-quantum certificate yet"
    if check.get("id") == "tls_kex" and ep and check.get("result") == "pass":
        dflt = (_probe(ep, "default-client", "default") or {}).get("group")
        pq = (_probe(ep, "pq-client", "pq-kex") or {}).get("group")
        if pq and dflt and dflt not in HYBRID_GROUPS:
            text = "%s for post-quantum clients (default client: %s)" % (pq, dflt)
    return _seen(text)


def _client_cell(probe, older, fips_mode):
    if probe is None:
        return None
    if not probe.get("handshake"):
        return {"text": "Refused", "note": "expected in FIPS mode" if fips_mode and "x25519" in str(probe.get("name")) else "", "state": "off"}
    group = probe.get("group") or "?"
    if group in HYBRID_GROUPS or group in PQ_SSH_KEX:
        return {"text": group, "note": "protected", "state": "good"}
    return {"text": group, "note": "connects" if older else "can be decrypted later", "state": "plain" if older else "bad"}


def _in_use(summary, ep, order):
    """Algorithms connections really used in one phase: {name: purpose}."""
    out = {}

    def add(name, use):
        if name and name not in ("?", "unknown", "None"):
            out.setdefault(str(name), use)
            if str(name) not in order:
                order.append(str(name))
    for p in (ep or {}).get("probes") or []:
        if p.get("handshake"):
            add(p.get("group"), "HTTPS key exchange")
            curve = re.match(r"ecdsa_secp(256|384|521)r1", str(p.get("peer_signature_type") or ""), re.I)
            if curve:
                add("ECDSA-P" + curve.group(1), "Server certificate")
    for e in (summary or {}).get("endpoints") or []:
        if not ep:
            add(e.get("kex"), "HTTPS key exchange")
        if not ep or e.get("port") == ep.get("port"):
            add((e.get("cert") or {}).get("key"), "Server certificate")
            add((e.get("pq_cert") or {}).get("key"), "Server certificate")
            for sym in TLS13_SUITES.get(e.get("cipher"), ([], []))[0]:
                add(sym, "Data encryption" if sym.startswith(("AES", "CHACHA")) else "Hash")
    for v in ((summary or {}).get("ssh_views") or {}).values():
        add((v or {}).get("kex"), "SSH key exchange")
    return out


def pqc_host_view(host):
    """Everything the report shows about one host, ready to print."""
    before, after = host.get("before") or None, host.get("after") or None
    ep_a = _pick_endpoint(host.get("after_tls"))
    ep_b = _pick_endpoint(host.get("before_tls"), (ep_a or {}).get("port"))
    panel_b, panel_a = (before or {}).get("fips_panel") or {}, (after or {}).get("fips_panel") or {}
    panel = panel_a or panel_b or host.get("fips") or {}
    mode = _truthy(panel.get("mode"))
    platform = str((after or before or {}).get("platform") or "rhel")

    rows = []
    cb = {c["id"]: c for c in (before or {}).get("checks") or []}
    ca = {c["id"]: c for c in (after or {}).get("checks") or []}
    for cid in list(dict.fromkeys(list(ca) + list(cb))):
        b, a = cb.get(cid), ca.get(cid)
        if all(x is None or x.get("result") == "na" for x in (b, a)):
            continue
        name, why = _CHECK_TEXT.get(cid, ((a or b).get("label"), ""))
        rb, ra = (b or {}).get("result"), (a or {}).get("result")
        if a is None:
            change = ("ok", "Ready") if rb == "pass" else ("open", "To do")
        elif ra == "pass":
            change = ("ok", "Already ready") if rb == "pass" else ("fixed", "Fixed" if rb == "fail" else "Ready")
        elif ra == "na":
            change = ("na", "Not checked")
        else:
            change = ("worse", "Got worse") if rb == "pass" else ("open", "Still open")
        rows.append({"id": cid, "name": name, "why": why, "before": _check_value(b, before, ep_b) if b else None, "before_result": rb,
                     "after": _check_value(a, after, ep_a) if a else None, "after_result": ra, "change": change[0], "change_text": change[1]})

    clients = []
    for label, names, older in _CLIENT_ROLES:
        pb, pa = _probe(ep_b or {}, *names), _probe(ep_a or {}, *names)
        if (pa is None) if ep_a else (pb is None):
            continue
        clients.append({"name": label, "kind": "HTTPS", "before": _client_cell(pb, older, mode), "after": _client_cell(pa, older, mode)})
    vb, va = (before or {}).get("ssh_views") or {}, (after or {}).get("ssh_views") or {}
    for label in list(dict.fromkeys(list(va) + list(vb))):
        cell = lambda v: None if v is None else _client_cell({"handshake": bool(v.get("kex")), "group": v.get("kex")}, False, mode)  # noqa: E731
        clients.append({"name": label, "kind": "SSH", "before": cell(vb.get(label)), "after": cell(va.get(label))})

    key = lambda f: (f.get("area"), re.sub(r"\s*\(.*?\)|:\d+", "", str(f.get("asset") or "")))  # noqa: E731
    fb = [f for f in (before or {}).get("findings") or [] if f.get("severity") in ("high", "medium")]
    left = [f for f in (after or before or {}).get("findings") or [] if f.get("severity") in ("high", "medium", "info")]
    left_keys = {key(f) for f in left}
    resolved = [f for f in fb if after and key(f) not in left_keys]
    left.sort(key=lambda f: {"high": 0, "medium": 1}.get(f.get("severity"), 2))

    order = []
    use_b, use_a = _in_use(before, ep_b, order) if before else {}, _in_use(after, ep_a, order) if after else {}
    in_module = _truthy(panel.get("pqc_in_fips_provider"))
    algs = []
    for name in order:
        code, status, reason = pqc_fips_class(name, in_module, platform)
        algs.append({"name": name, "use": use_a.get(name) or use_b.get(name), "before": name in use_b, "after": name in use_a,
                     "code": code, "status": status, "reason": reason, "quantum": alg_status(name)})
    rank = {"HTTPS key exchange": 0, "SSH key exchange": 1, "Server certificate": 2, "Data encryption": 3, "Hash": 4}
    algs.sort(key=lambda x: (rank.get(x["use"], 9), not x["quantum"].startswith("pq")))
    fips = None
    if panel:
        validated = _truthy(panel.get("validated"))
        blocked = [x["name"] for x in algs if x["code"] == "no" and (x["after"] if after else x["before"])]
        if mode and validated:
            head = "FIPS mode is on, and the module has an active certificate."
        elif mode:
            head = "FIPS mode is on. The module itself has no active certificate yet for this release."
        else:
            head = "FIPS mode is off on this host, so this run is not FIPS evidence."
        if not mode:
            text = _fips_off_text(platform, blocked)
        elif blocked:
            text = "This run still negotiated %s, which FIPS mode should not allow. Check the client and the policy." % _and(blocked)
        else:
            text = "Every algorithm negotiated here works in FIPS mode."
        same = bool(panel_a) and bool(panel_b)
        fips = {"mode": mode, "validated": validated, "headline": head, "text": text, "in_module": in_module,
                "mode_before": _truthy(panel_b.get("mode")) if same else None, "mode_after": _truthy(panel_a.get("mode")) if same else None,
                "policy_before": panel_b.get("policy") if same else None, "policy": panel.get("policy"), "provider": panel.get("provider") or None,
                "module": panel.get("module"), "module_pkg": panel.get("module_pkg"), "status": str(panel.get("cmvp_status") or "Unknown").replace("TBD (in process)", "In process, no certificate yet"), "cert": panel.get("cmvp_cert"),
                "as_of": panel.get("cmvp_as_of"), "source": panel.get("cmvp_source"), "note": panel.get("note"), "algorithms": algs}
    special = ("fips-", "piv-")
    proofs = host.get("proofs") or []
    clean = lambda p: dict(p, label=re.sub(r"^\S+\s{2,}", "", str(p.get("label") or "")), observed=_seen(p.get("observed")))  # noqa: E731
    return {"rows": rows, "clients": clients, "resolved": resolved, "remaining": left, "fips": fips,
            "legacy_ok": next((c["after"]["state"] != "off" for c in clients if c["name"].startswith("Older") and c["after"]), None),
            "proofs": [clean(p) for p in proofs if not str(p.get("id")).startswith(special)],
            "fips_proofs": [clean(p) for p in proofs if str(p.get("id")).startswith(special)]}


def _headline(fb, fa, hosts, counts):
    """One plain sentence for the top of the report."""
    check = any((h.get("remediate") or {}).get("mode") == "check" for h in hosts)
    if not fa:
        return "Inventory only: nothing has been remediated yet."
    if check:
        return "Check mode: nothing was changed on the system."
    open_rows = sum(1 for h in hosts for r in h["view"]["rows"] if r["change"] in ("open", "worse"))
    if open_rows:
        text = "%d check%s still open after remediation." % (open_rows, " is" if open_rows == 1 else "s are")
    elif fb and fb["score"] >= 100:
        text = "This system was already ready. Nothing needed to change."
    else:
        text = "Every readiness check passes after remediation."
    exposed = sum(1 for h in hosts for c in h["view"]["clients"] if (c["after"] or {}).get("state") == "bad")
    left = ["%d %s%s" % (n, what, "" if n == 1 else "s") for n, what in ((fa["high"], "high-risk finding"), (exposed, "client type")) if n]
    if left:
        text += " %s still need%s attention." % (_and(left), "s" if fa["high"] + exposed == 1 else "")
    if counts.get("fail"):
        text += " %d proof%s failed." % (counts["fail"], "" if counts["fail"] == 1 else "s")
    return text


def pqc_platform_model(hosts, meta=None):
    """hosts: list of {name, before, after, proofs, cbom_stats, scanners, fips, piv, links}."""
    meta = meta or {}
    hosts = [dict(h, view=pqc_host_view(h)) for h in hosts or []]

    def fleet(key):
        vals = [h[key] for h in hosts if h.get(key)]
        if not vals:
            return None
        return {"score": int(round(sum(v["score"] for v in vals) / float(len(vals)))), "hosts": len(vals),
                "high": sum(1 for v in vals for f in v["findings"] if f["severity"] == "high")}
    proofs = [p for h in hosts for p in h.get("proofs") or []]
    counts = {k: len([p for p in proofs if p["result"] == k]) for k in ("pass", "fail", "warn", "info")}
    for h in hosts:  # the raw probe data is in the evidence pack; the page does not need it
        h.pop("before_tls", None)
        h.pop("after_tls", None)
    return {"headline": _headline(fleet("before"), fleet("after"), hosts, counts),
            "title": meta.get("title") or "Post-Quantum Readiness Report", "org": meta.get("org") or "Agency",
            "platform": meta.get("platform"), "platform_label": meta.get("platform_label"), "run": meta.get("run"),
            "generated_at": meta.get("generated_at") or _now(), "profile": meta.get("profile") or "nist",
            "fleet_before": fleet("before"), "fleet_after": fleet("after"), "hosts": hosts, "proofs": proofs,
            "proof_counts": counts,
            "evidence": meta.get("evidence") or {}, "scanner": meta.get("scanner"), "kit": "%s %s" % (KIT_NAME, KIT_VERSION)}


def pqc_ssh_proof_adjust(proofs, ssh_tools=None, ssh_aap=None):
    """The Ansible-channel SSH proof depends on two parties. When the server negotiates hybrid ML-KEM
    with a current RHEL client but the AAP execution environment's OpenSSH does not, report a
    warning that names the client, instead of a server failure."""
    out = []
    tools_kex = ((ssh_tools or {}).get("default") or {}).get("kex")
    aap = ssh_aap or {}
    for p in proofs or []:
        p = dict(p)
        if p.get("id") == "ssh-kex" and p.get("result") == "fail" and tools_kex in PQ_SSH_KEX:
            p["result"] = "warn"
            p["observed"] = "%s from the AAP execution environment (%s); a RHEL 10.3 client gets %s" % (
                (aap.get("default") or {}).get("kex") or "?", aap.get("client_version") or "OpenSSH ?", tools_kex)
            p["evidence"] = (p.get("evidence") or []) + ["Server is ready; the EE's SSH client lacks ML-KEM. Use an EE built on RHEL 9.8+ or 10."]
        out.append(p)
    return out


def pqc_tpa_file(name, folder):
    return {"name": name, "path": "%s/%s" % (str(folder).rstrip("/"), name)}


def pqc_missing_row(host):
    return {"host": host, "check": "no answer", "status": "FAIL",
            "detail": "the host did not run (unreachable, not deployed yet, or skipped)",
            "fix": "aap-pqc-lab.sh status; for fips-piv run aap-pqc-lab.sh green-ami first"}


class FilterModule(object):
    def filters(self):
        return {
            "pqc_missing_row": pqc_missing_row,
            "pqc_tpa_file": pqc_tpa_file,
            "pqc_ssh_proof_adjust": pqc_ssh_proof_adjust,
            "pqc_preflight_table": pqc_preflight_table,
            "pqc_score_lines": pqc_score_lines,
            "pqc_assess": pqc_assess,
            "pqc_cbom": pqc_cbom,
            "pqc_cbom_stats": pqc_cbom_stats,
            "pqc_proofs": pqc_proofs,
            "pqc_console": pqc_console,
            "pqc_proof_console": pqc_proof_console,
            "pqc_report_model": pqc_report_model,
            "pqc_cbom_fips": pqc_cbom_fips,
            "pqc_fips_panel": pqc_fips_panel,
            "pqc_win_assess": pqc_win_assess,
            "pqc_win_cbom": pqc_win_cbom,
            "pqc_win_proofs": pqc_win_proofs,
            "pqc_net_assess": pqc_net_assess,
            "pqc_net_cbom": pqc_net_cbom,
            "pqc_net_proofs": pqc_net_proofs,
            "pqc_fips_proofs": pqc_fips_proofs,
            "pqc_merge_cbom": pqc_merge_cbom,
            "pqc_external_stats": pqc_external_stats,
            "pqc_platform_model": pqc_platform_model,
            "pqc_bigip_answer": pqc_bigip_answer,
            "pqc_bigip_facts": pqc_bigip_facts,
            "pqc_bigip_backend": pqc_bigip_backend,
            "pqc_version_at_least": pqc_version_at_least,
        }
