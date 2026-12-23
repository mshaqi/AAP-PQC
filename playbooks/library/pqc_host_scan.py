#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# AAP-PQC :: pqc_host_scan (from rhel-pqc-proof-demo)
# Read-only inventory of the cryptography a RHEL host actually has deployed.
# Python standard library only, so it runs on RHEL 8, 9 and 10 with the
# platform Python. Every collector is isolated: a failure is recorded in
# `collector_errors` and never stops the scan.
#
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pqc_host_scan
short_description: Read-only inventory of deployed cryptography on a RHEL host
description:
  - Collects the active system-wide crypto policy and whether post-quantum (PQ)
    algorithms are enabled, OpenSSL and OpenSSH PQ capabilities, effective sshd
    algorithms, SSH host keys, certificates on disk, listening services, the
    crypto-relevant RPM packages (SBOM view) and LUKS ciphers.
  - Makes no changes. Run with become for complete results (sshd -T, nginx -T, ss -p).
options:
  cert_paths:
    description: Directories to search for X.509 certificates.
    type: list
    elements: str
  sbom_scope:
    description: C(crypto) lists crypto providers and their consumers, C(full) adds every installed package.
    type: str
    choices: [crypto, full]
    default: crypto
  probe_skip_ports:
    description: Listening TCP ports that are never offered as TLS probe candidates.
    type: list
    elements: int
  max_cert_files:
    description: Upper bound on certificate files parsed.
    type: int
    default: 200
"""

import datetime
import glob
import json
import os
import re
import socket
import subprocess

try:
    from ansible.module_utils.basic import AnsibleModule
except ImportError:  # unit tests import this file without Ansible
    AnsibleModule = None

DEFAULT_CERT_PATHS = [
    "/etc/pki/tls/certs",
    "/etc/pki/nginx",
    "/etc/pki/ca-trust/source/anchors",
]
DEFAULT_SKIP_PORTS = [22, 25, 53, 80, 111, 2049, 5355]
BUNDLE_NAME_RE = re.compile(r"(ca-bundle|tls-ca-bundle|ca-certificates|cacert\.pem|email-ca|objsign-ca)", re.I)
CERT_EXT_RE = re.compile(r"\.(crt|pem|cer|cert)$", re.I)

PROVIDER_PACKAGES = [
    "openssl-libs", "openssl", "gnutls", "nss", "nss-softokn", "libgcrypt",
    "openssh", "openssh-server", "openssh-clients", "crypto-policies",
    "crypto-policies-scripts", "ca-certificates", "krb5-libs", "libreswan",
    "nginx", "nginx-core", "httpd", "mod_ssl", "python3-cryptography",
    "golang", "rpm-sequoia", "sequoia-sq", "p11-kit", "kernel-core",
]
# Shared-library capabilities whose consumers inherit the system crypto policy.
LIB_CAPABILITIES = {
    "openssl": ["libcrypto.so.3()(64bit)", "libssl.so.3()(64bit)"],
    "gnutls": ["libgnutls.so.30()(64bit)"],
    "nss": ["libnss3.so()(64bit)"],
    "libgcrypt": ["libgcrypt.so.20()(64bit)"],
}
LIB_PROVIDER = {"openssl": "openssl-libs", "gnutls": "gnutls", "nss": "nss", "libgcrypt": "libgcrypt"}
# Red Hat's post-quantum (ML-DSA-87+Ed448) RPM release key, as shown by `rpm -Kv`
# in "What's new in post-quantum cryptography in RHEL 10.1" (Red Hat blog).
PQ_RPM_KEY_IDS = {"05707a62": "Red Hat post-quantum release key (ML-DSA-87+Ed448)"}

ML_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


# ---------------------------------------------------------------- utilities
def _run(cmd, data=None, timeout=30):
    """Run a command without a shell. Returns (rc, stdout, stderr)."""
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        out, err = proc.communicate(
            input=data.encode("utf-8") if data is not None else None, timeout=timeout
        )
        return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    except OSError as exc:  # command not installed
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        return 124, "", "timeout after %ss" % timeout


def _read(path, limit=2 * 1024 * 1024):
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except (IOError, OSError):
        return None


def _glob(pattern):
    return sorted(glob.glob(pattern))


def _listdir_files(path, depth=2):
    found = []
    if not os.path.isdir(path):
        return found
    base_depth = path.rstrip("/").count("/")
    for root, dirs, files in os.walk(path):
        if root.count("/") - base_depth >= depth:
            dirs[:] = []
        for name in files:
            found.append(os.path.join(root, name))
    return sorted(found)


def _split_version(version_id):
    major = minor = None
    if version_id:
        parts = version_id.split(".")
        try:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            pass
    return major, minor


# ---------------------------------------------------------------- X.509 parsing
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def parse_openssl_date(text):
    """'Nov  9 22:41:00 2026 GMT' -> '2026-11-09T22:41:00Z'"""
    if not text:
        return None
    match = re.match(r"\s*(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})", text)
    if not match or match.group(1) not in _MONTHS:
        return None
    month = _MONTHS.index(match.group(1)) + 1
    try:
        value = datetime.datetime(
            int(match.group(6)), month, int(match.group(2)),
            int(match.group(3)), int(match.group(4)), int(match.group(5)),
        )
    except ValueError:
        return None
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_pubkey_alg(raw, curve=None):
    raw = (raw or "").strip()
    low = raw.lower()
    if raw in ML_DSA_OIDS:
        return ML_DSA_OIDS[raw]
    match = re.search(r"ml-?dsa-?(44|65|87)", low)
    if match:
        return "ML-DSA-" + match.group(1)
    match = re.search(r"slh-?dsa", low)
    if match:
        return raw.upper()
    if low in ("rsaencryption", "rsa"):
        return "RSA"
    if low == "rsassapss":
        return "RSA-PSS"
    if low in ("id-ecpublickey", "ec"):
        return "ECDSA"
    if low == "ed25519":
        return "Ed25519"
    if low == "ed448":
        return "Ed448"
    return raw or "unknown"


def normalize_sig_alg(raw):
    raw = (raw or "").strip()
    low = raw.lower()
    if raw in ML_DSA_OIDS:
        return ML_DSA_OIDS[raw]
    match = re.search(r"ml-?dsa-?(44|65|87)", low)
    if match:
        return "ML-DSA-" + match.group(1)
    match = re.match(r"(sha\d+)withrsaencryption", low)
    if match:
        return "RSA-" + match.group(1).upper().replace("SHA", "SHA-")
    if low == "rsassapss":
        return "RSA-PSS"
    match = re.match(r"ecdsa-with-(sha\d+)", low)
    if match:
        return "ECDSA-" + match.group(1).upper().replace("SHA", "SHA-")
    if low == "ed25519":
        return "Ed25519"
    if low == "ed448":
        return "Ed448"
    return raw or "unknown"


_CURVES = {
    "prime256v1": "P-256", "secp256r1": "P-256", "p-256": "P-256",
    "secp384r1": "P-384", "p-384": "P-384",
    "secp521r1": "P-521", "p-521": "P-521",
}


def parse_x509_text(text):
    """Parse `openssl x509 -noout -text -fingerprint -sha256` output."""
    if not text or "Certificate:" not in text:
        return None
    cert = {}

    def grab(pattern, flags=0):
        match = re.search(pattern, text, flags)
        return match.group(1).strip() if match else None

    cert["subject"] = grab(r"^\s*Subject:\s*(.*)$", re.M) or ""
    cert["issuer"] = grab(r"^\s*Issuer:\s*(.*)$", re.M) or ""
    cert["serial"] = (grab(r"Serial Number:\s*\n?\s*([0-9a-fA-F:]+)") or "").replace(":", "").lower()
    cert["not_before"] = parse_openssl_date(grab(r"Not Before\s*:\s*(.*)"))
    cert["not_after"] = parse_openssl_date(grab(r"Not After\s*:\s*(.*)"))
    curve_raw = grab(r"NIST CURVE:\s*(\S+)") or grab(r"ASN1 OID:\s*(\S+)")
    curve = _CURVES.get((curve_raw or "").lower(), curve_raw)
    pk_raw = grab(r"Public Key Algorithm:\s*(.*)")
    cert["public_key_algorithm"] = normalize_pubkey_alg(pk_raw, curve)
    bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)")
    cert["public_key_bits"] = int(bits) if bits else None
    cert["curve"] = curve
    # The certificate's own signature algorithm is the last one printed.
    sigs = re.findall(r"^\s*Signature Algorithm:\s*(.*)$", text, re.M)
    cert["signature_algorithm"] = normalize_sig_alg(sigs[-1] if sigs else None)
    cert["is_ca"] = bool(re.search(r"CA:TRUE", text))
    fingerprint = grab(r"(?:sha256|SHA256) Fingerprint=([0-9A-Fa-f:]+)")
    cert["sha256"] = fingerprint.replace(":", "").lower() if fingerprint else None
    cert["self_signed"] = bool(cert["subject"]) and cert["subject"] == cert["issuer"]
    san = grab(r"X509v3 Subject Alternative Name:[^\n]*\n\s*([^\n]*)")
    cert["san"] = [s.strip() for s in san.split(",")] if san else []
    return cert


# ---------------------------------------------------------------- collectors
def collect_os():
    info = {}
    text = _read("/etc/os-release") or ""
    values = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, val = line.partition("=")
            values[key.strip()] = val.strip().strip('"')
    info["id"] = values.get("ID")
    info["name"] = values.get("NAME")
    info["pretty_name"] = values.get("PRETTY_NAME")
    info["version_id"] = values.get("VERSION_ID")
    info["major"], info["minor"] = _split_version(values.get("VERSION_ID"))
    info["hostname"] = socket.gethostname()
    try:
        info["fqdn"] = socket.getfqdn()
    except Exception:
        info["fqdn"] = info["hostname"]
    info["arch"] = os.uname()[4]
    info["kernel"] = os.uname()[2]
    fips = (_read("/proc/sys/crypto/fips_enabled") or "0").strip()
    info["fips"] = fips == "1"
    return info


def _policy_names(pattern):
    names = set()
    for path in _glob(pattern):
        names.add(os.path.basename(path).rsplit(".", 1)[0])
    return sorted(names)


def recommend_policy(os_major, os_minor, current, modules, pq_active):
    """Capability-aware decision for the system-wide crypto policy (pure function)."""
    parts = [p for p in (current or "").split(":") if p]
    base = parts[0] if parts else "DEFAULT"
    subs = parts[1:]

    def join(b, s):
        return ":".join([b] + s)

    if pq_active:
        return {"action": "none", "target": current,
                "reason": "Post-quantum algorithms are already enabled by the active policy."}
    if os_major is None or os_major < 9:
        return {"action": "upgrade", "target": None,
                "reason": "RHEL %s has no PQC support. Plan an in-place upgrade with Leapp (8.10 -> 9.x -> 10.x)." % (os_major or "?")}
    if "NO-PQ" in subs:
        kept = [s for s in subs if s != "NO-PQ"]
        if os_major >= 10 and (os_minor or 0) >= 1:
            return {"action": "set", "target": join(base, kept),
                    "reason": "Remove the NO-PQ subpolicy: RHEL 10.1+ enables PQC in every predefined policy."}
        if "PQ" in modules:
            return {"action": "set", "target": join(base, kept + ["PQ"]),
                    "reason": "Replace NO-PQ with the PQ subpolicy (RHEL 9.7+ opt-in)."}
    if os_major == 10 and (os_minor or 0) == 0:
        return {"action": "upgrade", "target": None,
                "reason": "RHEL 10.0 shipped PQC as a Technology Preview (TEST-PQ). Update to RHEL 10.1+ where PQC is on by default."}
    if "PQ" in modules:
        return {"action": "set", "target": join(base, [s for s in subs if s != "PQ"] + ["PQ"]),
                "reason": "Apply the PQ subpolicy: RHEL 9.7+ supports PQC as an opt-in (update-crypto-policies --set %s:PQ)." % base}
    return {"action": "upgrade", "target": None,
            "reason": "This RHEL %s.%s release has no PQ subpolicy. Update to RHEL 9.7+ (OpenSSL 3.5) or RHEL 10.1+." % (os_major, os_minor)}


def collect_policy(os_info):
    data = {}
    rc, out, err = _run(["update-crypto-policies", "--show"])
    current = out.strip() if rc == 0 else None
    if not current:
        cfg = _read("/etc/crypto-policies/config") or ""
        for line in cfg.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                current = line
                break
    data["current"] = current or "UNKNOWN"
    parts = data["current"].split(":")
    data["base"] = parts[0]
    data["subpolicies"] = parts[1:]
    current_pol = _read("/etc/crypto-policies/state/CURRENT.pol") or ""
    data["current_pol_found"] = bool(current_pol)
    # Red Hat docs: CURRENT.pol must not contain MLKEM, MLDSA or KEM-ECDH when PQC is off.
    data["pq_tokens"] = sorted(set(re.findall(r"\b(MLKEM[\w-]*|[\w-]*MLKEM[\w-]*|MLDSA\d*|KEM-ECDH)\b", current_pol)))
    data["pq_active"] = bool(re.search(r"MLKEM|MLDSA|KEM-ECDH", current_pol))
    data["available_policies"] = _policy_names("/usr/share/crypto-policies/policies/*.pol") + \
        _policy_names("/etc/crypto-policies/policies/*.pol")
    data["available_subpolicies"] = sorted(set(
        _policy_names("/usr/share/crypto-policies/policies/modules/*.pmod") +
        _policy_names("/etc/crypto-policies/policies/modules/*.pmod")))
    backend = _read("/etc/crypto-policies/back-ends/opensslcnf.config") or ""
    groups = re.search(r"^\s*Groups\s*=\s*(.*)$", backend, re.M)
    sigalgs = re.search(r"^\s*SignatureAlgorithms\s*=\s*(.*)$", backend, re.M)
    data["openssl_groups"] = groups.group(1).strip() if groups else None
    data["openssl_sigalgs"] = sigalgs.group(1).strip() if sigalgs else None
    data["recommendation"] = recommend_policy(
        os_info.get("major"), os_info.get("minor"), data["current"],
        data["available_subpolicies"], data["pq_active"])
    return data


def collect_openssl():
    data = {}
    rc, out, err = _run(["openssl", "version"])
    match = re.search(r"OpenSSL\s+(\d+\.\d+\.\d+\w*)", out or "")
    data["version"] = match.group(1) if match else None
    data["version_text"] = (out or err).strip().splitlines()[0] if (out or err).strip() else None
    rc, kem, _ = _run(["openssl", "list", "-kem-algorithms"])
    rc2, sig, _ = _run(["openssl", "list", "-signature-algorithms"])
    kem_l, sig_l = (kem or "").lower(), (sig or "").lower()
    data["kem_algorithms_present"] = sorted(set(re.findall(r"(ml-?kem-?\d+|x25519mlkem768|x448mlkem1024|secp256r1mlkem768|secp384r1mlkem1024)", kem_l)))
    data["signature_algorithms_present"] = sorted(set(re.findall(r"(ml-?dsa-?\d+|slh-?dsa[\w-]*)", sig_l)))
    data["mlkem"] = bool(re.search(r"ml-?kem", kem_l))
    data["mldsa"] = bool(re.search(r"ml-?dsa", sig_l))
    data["slhdsa"] = bool(re.search(r"slh-?dsa", sig_l))
    return data


def collect_ssh():
    data = {"host_keys": []}
    rc, out, err = _run(["ssh", "-V"])
    data["version_text"] = (err or out).strip() or None
    match = re.search(r"OpenSSH_(\d+\.\d+)", data["version_text"] or "")
    data["openssh_version"] = match.group(1) if match else None
    rc, out, err = _run(["ssh", "-Q", "kex"])
    data["client_supported_kex"] = [l.strip() for l in out.splitlines() if l.strip()] if rc == 0 else []
    rc, out, err = _run(["sshd", "-T"])
    effective = {}
    if rc == 0:
        for line in out.splitlines():
            key, _, val = line.strip().partition(" ")
            if key in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs", "port",
                       "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "gssapikexalgorithms"):
                effective.setdefault(key, val.strip())
    else:
        data["sshd_t_error"] = (err or out).strip()[:300]
    data["server_kex"] = [x for x in effective.get("kexalgorithms", "").split(",") if x]
    data["server_hostkey_algorithms"] = [x for x in effective.get("hostkeyalgorithms", "").split(",") if x]
    data["server_ciphers"] = [x for x in effective.get("ciphers", "").split(",") if x]
    data["server_macs"] = [x for x in effective.get("macs", "").split(",") if x]
    ports = effective.get("port", "22").split()
    try:
        data["port"] = int(ports[0])
    except (ValueError, IndexError):
        data["port"] = 22
    for pub in _glob("/etc/ssh/ssh_host_*_key.pub"):
        rc, out, err = _run(["ssh-keygen", "-lf", pub])
        match = re.match(r"(\d+)\s+(\S+)\s+.*\((\w[\w-]*)\)\s*$", out.strip())
        if match:
            data["host_keys"].append({"path": pub, "bits": int(match.group(1)),
                                      "fingerprint": match.group(2), "type": match.group(3).upper()})
    pq_methods = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")
    data["mlkem_supported"] = any(k in data["client_supported_kex"] or k in data["server_kex"] for k in pq_methods)
    data["mlkem_enabled_server"] = any(k in data["server_kex"] for k in pq_methods)
    data["pq_server_kex"] = [k for k in data["server_kex"] if k in pq_methods]
    return data


def collect_fips():
    data = {"fips_enabled": (_read("/proc/sys/crypto/fips_enabled") or "0").strip()}
    rc, out, err = _run(["update-crypto-policies", "--show"])
    data["policy"] = out.strip() if rc == 0 else None
    rc, out, err = _run(["openssl", "list", "-providers"])
    data["providers"] = out if rc == 0 else (err or "")[:500]
    rc, out, err = _run(["openssl", "list", "-kem-algorithms", "-propquery", "fips=yes"])
    data["fips_algorithms"] = out if rc == 0 else ""
    rc, out, err = _run(["rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}\\n",
                         "openssl-fips-provider", "openssl-fips-provider-so", "openssl-libs"])
    data["module_pkg"] = ", ".join(l for l in out.splitlines() if l and "not installed" not in l)
    return data


_SS_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def parse_ss(output):
    services = {}
    for line in output.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        local = None
        for col in cols:
            if re.search(r":(\d+)$", col) and ("." in col or ":" in col or col.startswith("*")):
                local = col
                break
        if not local:
            continue
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]")
        try:
            port = int(port)
        except ValueError:
            continue
        proc = _SS_PROC_RE.search(line)
        name = proc.group(1) if proc else None
        pid = int(proc.group(2)) if proc else None
        entry = services.setdefault(port, {"port": port, "addresses": [], "process": name, "pid": pid})
        if addr not in entry["addresses"]:
            entry["addresses"].append(addr)
        if name and not entry.get("process"):
            entry["process"], entry["pid"] = name, pid
    result = []
    for port in sorted(services):
        entry = services[port]
        entry["loopback_only"] = all(a in ("127.0.0.1", "::1", "localhost") or a.startswith("127.")
                                     for a in entry["addresses"])
        result.append(entry)
    return result


def collect_services(skip_ports):
    rc, out, err = _run(["ss", "-Htlnp"])
    if rc != 0:
        raise RuntimeError("ss failed: %s" % (err or out).strip()[:200])
    services = parse_ss(out)
    for svc in services:
        pid = svc.get("pid")
        if pid:
            try:
                exe = os.readlink("/proc/%d/exe" % pid)
                svc["exe"] = exe
                rc, pkg, _ = _run(["rpm", "-qf", exe, "--qf", "%{NAME}|%{VERSION}-%{RELEASE}.%{ARCH}"])
                if rc == 0 and "|" in pkg:
                    svc["package"], svc["package_nvra"] = pkg.strip().split("|", 1)
            except OSError:
                pass
        svc["tls_candidate"] = (not svc["loopback_only"]) and svc["port"] not in skip_ports \
            and (svc.get("process") or "") not in ("sshd", "sshd-session")
    return services


def collect_webservers():
    data = {"nginx": None, "httpd": None, "cert_refs": {}}
    rc, out, err = _run(["nginx", "-T"])
    text = out + "\n" + err
    if rc == 0 or "configuration file" in text:
        certs = sorted(set(m.strip() for m in re.findall(r"^\s*ssl_certificate\s+([^;]+);", out, re.M)))
        keys = sorted(set(m.strip() for m in re.findall(r"^\s*ssl_certificate_key\s+([^;]+);", out, re.M)))
        curves = re.findall(r"^\s*ssl_ecdh_curve\s+([^;]+);", out, re.M)
        protos = re.findall(r"^\s*ssl_protocols\s+([^;]+);", out, re.M)
        data["nginx"] = {"config_ok": rc == 0, "ssl_certificates": certs, "ssl_certificate_keys": keys,
                         "ssl_ecdh_curve": curves, "ssl_protocols": protos}
        for path in certs:
            data["cert_refs"].setdefault(path, []).append("nginx")
    for conf in _glob("/etc/httpd/conf.d/*.conf"):
        text = _read(conf) or ""
        for path in re.findall(r"^\s*SSLCertificateFile\s+(\S+)", text, re.M):
            data["cert_refs"].setdefault(path, []).append("httpd")
            data["httpd"] = {"ssl_certificates": sorted(set((data.get("httpd") or {}).get("ssl_certificates", []) + [path]))}
    return data


def collect_certificates(paths, cert_refs, max_files):
    candidates = []
    seen_real = set()
    for path in list(paths) + sorted(cert_refs):
        files = [path] if os.path.isfile(path) else _listdir_files(path)
        for fpath in files:
            name = os.path.basename(fpath)
            explicit = fpath in cert_refs
            if not explicit and (not CERT_EXT_RE.search(name) or BUNDLE_NAME_RE.search(name)):
                continue
            real = os.path.realpath(fpath)
            if real in seen_real or BUNDLE_NAME_RE.search(os.path.basename(real)) and not explicit:
                continue
            try:
                if os.path.getsize(real) > 256 * 1024:
                    continue
            except OSError:
                continue
            seen_real.add(real)
            candidates.append(fpath)
    certs = []
    for fpath in candidates[:max_files]:
        rc, out, err = _run(["openssl", "x509", "-in", fpath, "-noout", "-text", "-fingerprint", "-sha256"])
        if rc != 0:
            continue  # private keys, CSRs and non-certificates are skipped silently
        cert = parse_x509_text(out)
        if not cert:
            continue
        cert["path"] = fpath
        cert["used_by"] = sorted(set(cert_refs.get(fpath, [])))
        certs.append(cert)
    return certs


def collect_packages(scope):
    fmt = "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{VENDOR}\n"

    def parse(out):
        pkgs = []
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) != 6:
                continue
            name, epoch, version, release, arch, vendor = parts
            pkgs.append({"name": name, "epoch": None if epoch in ("(none)", "", "0") else epoch,
                         "version": version, "release": release, "arch": arch, "vendor": vendor})
        return pkgs

    data = {}
    rc, out, err = _run(["rpm", "-q", "--qf", fmt] + PROVIDER_PACKAGES)
    if not out and rc == 127:
        raise RuntimeError("rpm not available")
    data["providers"] = parse(out)
    consumers = {}
    consumer_packages = {}
    for lib, caps in LIB_CAPABILITIES.items():
        names = set()
        for cap in caps:
            rc, out, err = _run(["rpm", "-q", "--whatrequires", cap, "--qf", fmt])
            if rc == 0:
                for pkg in parse(out):
                    names.add(pkg["name"])
                    consumer_packages.setdefault(pkg["name"], pkg)
        names.discard(LIB_PROVIDER.get(lib))
        consumers[lib] = sorted(names)
    data["consumers"] = consumers
    data["consumer_packages"] = consumer_packages
    if scope == "full":
        rc, out, err = _run(["rpm", "-qa", "--qf", fmt], timeout=120)
        data["all"] = sorted(parse(out), key=lambda p: p["name"])
    rc, out, err = _run(["rpm", "-q", "gpg-pubkey", "--qf", "%{VERSION}|%{RELEASE}|%{SUMMARY}\n"])
    keys = []
    for line in out.splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            keyid = parts[0].strip().lower()
            keys.append({"keyid": keyid, "created": parts[1].strip(), "summary": parts[2].strip(),
                         "post_quantum": keyid in PQ_RPM_KEY_IDS,
                         "note": PQ_RPM_KEY_IDS.get(keyid)})
    data["rpm_signing_keys"] = keys
    return data


def collect_luks():
    rc, out, err = _run(["lsblk", "-rno", "NAME,FSTYPE"])
    volumes = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == "crypto_LUKS":
            dev = "/dev/" + parts[0]
            rc, dump, _ = _run(["cryptsetup", "luksDump", dev])
            cipher = re.search(r"^\s*cipher:\s*(\S+)", dump, re.M | re.I) or \
                re.search(r"Cipher name:\s*(\S+)", dump)
            bits = re.search(r"Cipher key:\s*(\d+)\s*bits", dump) or re.search(r"MK bits:\s*(\d+)", dump)
            volumes.append({"device": dev, "cipher": cipher.group(1) if cipher else None,
                            "key_bits": int(bits.group(1)) if bits else None})
    return volumes


# ---------------------------------------------------------------- orchestration
def run_scan(params):
    result = {"scanner": "AAP-PQC/pqc_host_scan", "schema": 1,
              "scanned_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
              "collector_errors": [], "is_root": os.geteuid() == 0}

    def guard(name, func, *args):
        try:
            return func(*args)
        except Exception as exc:  # never fail the whole scan
            result["collector_errors"].append({"collector": name, "error": str(exc)[:300]})
            return None

    os_info = guard("os", collect_os) or {}
    result["os"] = os_info
    result["crypto_policy"] = guard("crypto_policy", collect_policy, os_info) or {}
    result["openssl"] = guard("openssl", collect_openssl) or {}
    result["ssh"] = guard("ssh", collect_ssh) or {}
    skip = params.get("probe_skip_ports") or DEFAULT_SKIP_PORTS
    result["services"] = guard("services", collect_services, skip) or []
    web = guard("webservers", collect_webservers) or {"cert_refs": {}}
    result["webservers"] = {k: v for k, v in web.items() if k != "cert_refs"}
    paths = params.get("cert_paths") or DEFAULT_CERT_PATHS
    result["certificates"] = guard("certificates", collect_certificates, paths,
                                   web.get("cert_refs", {}), params.get("max_cert_files") or 200) or []
    result["packages"] = guard("packages", collect_packages, params.get("sbom_scope") or "crypto") or {}
    result["luks"] = guard("luks", collect_luks) or []
    result["fips"] = guard("fips", collect_fips) or {}
    ssh = result["ssh"]
    ossl = result["openssl"]
    result["capabilities"] = {
        "tls_hybrid_mlkem": bool(ossl.get("mlkem")),
        "mldsa_certificates": bool(ossl.get("mldsa")) and not os_info.get("fips"),
        "ssh_mlkem": bool(ssh.get("mlkem_supported")),
        "pq_subpolicy_available": "PQ" in result["crypto_policy"].get("available_subpolicies", []),
        "fips": bool(os_info.get("fips")),
    }
    result["tls_candidate_ports"] = [s["port"] for s in result["services"] if s.get("tls_candidate")]
    return result


def main():
    module = AnsibleModule(
        argument_spec=dict(
            cert_paths=dict(type="list", elements="str", default=DEFAULT_CERT_PATHS),
            sbom_scope=dict(type="str", default="crypto", choices=["crypto", "full"]),
            probe_skip_ports=dict(type="list", elements="int", default=DEFAULT_SKIP_PORTS),
            max_cert_files=dict(type="int", default=200),
        ),
        supports_check_mode=True,
    )
    scan = run_scan(module.params)
    module.exit_json(changed=False, **scan)


if __name__ == "__main__":
    main()
