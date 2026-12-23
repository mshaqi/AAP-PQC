#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# rhel-pqc-proof-demo :: pqc_tls_probe
# Outside-in TLS probes from the control node with `openssl s_client`,
# using the client options and output lines documented in the RHEL 10
# "Securing networks" guide (Peer signature type / Negotiated TLS1.3 group /
# Server Temp Key, printed as "Peer Temp Key" by OpenSSL 3.5 on RHEL). Runs on the control node (delegate_to: localhost).
#
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pqc_tls_probe
short_description: Probe TLS endpoints with chosen groups and signature algorithms
description:
  - Runs one openssl s_client handshake per probe and port, then reports the
    negotiated protocol, cipher, key-exchange group, peer signature type,
    certificate verification result and the certificate the server presented.
options:
  host: {description: Address to connect to., type: str, required: true}
  ports: {description: TCP ports to probe., type: list, elements: int, required: true}
  probes:
    description:
      - List of probes. Keys are C(name), C(groups), C(sigalgs), C(cafile) and
        C(strict) (abort on verification failure and check the host name or IP).
    type: list
    elements: dict
    required: true
  verify_name: {description: Name or IP the certificate must match when strict., type: str}
  timeout: {description: Seconds per handshake., type: int, default: 6}
  openssl: {description: openssl binary., type: str, default: openssl}
"""

import ipaddress
import re
import subprocess

try:
    from ansible.module_utils.basic import AnsibleModule
except ImportError:
    AnsibleModule = None

ML_DSA_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def is_ip(value):
    try:
        ipaddress.ip_address(u"%s" % value)
        return True
    except ValueError:
        return False


def _run(cmd, data=None, timeout=10):
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        out, _ = proc.communicate(input=(data or "").encode("utf-8"), timeout=timeout)
        return proc.returncode, out.decode("utf-8", "replace")
    except OSError as exc:
        return 127, str(exc)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.communicate()
        except Exception:
            pass
        return 124, "timeout after %ss" % timeout


# ---------------------------------------------------------------- parsing
def parse_openssl_date(text):
    match = re.match(r"\s*(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})", text or "")
    if not match or match.group(1) not in _MONTHS:
        return None
    return "%s-%02d-%02dT%s:%s:%sZ" % (match.group(6), _MONTHS.index(match.group(1)) + 1,
                                       int(match.group(2)), match.group(3), match.group(4), match.group(5))


def _norm_pk(raw):
    raw = (raw or "").strip()
    low = raw.lower()
    if raw in ML_DSA_OIDS:
        return ML_DSA_OIDS[raw]
    match = re.search(r"ml-?dsa-?(44|65|87)", low)
    if match:
        return "ML-DSA-" + match.group(1)
    return {"rsaencryption": "RSA", "rsassapss": "RSA-PSS", "id-ecpublickey": "ECDSA",
            "ed25519": "Ed25519", "ed448": "Ed448"}.get(low, raw or "unknown")


def _norm_sig(raw):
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
    match = re.match(r"ecdsa-with-(sha\d+)", low)
    if match:
        return "ECDSA-" + match.group(1).upper().replace("SHA", "SHA-")
    return {"rsassapss": "RSA-PSS", "ed25519": "Ed25519", "ed448": "Ed448"}.get(low, raw or "unknown")


def parse_x509_text(text):
    if not text or "Certificate:" not in text:
        return None

    def grab(pattern, flags=0):
        match = re.search(pattern, text, flags)
        return match.group(1).strip() if match else None

    curves = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
    curve_raw = grab(r"NIST CURVE:\s*(\S+)") or grab(r"ASN1 OID:\s*(\S+)")
    sigs = re.findall(r"^\s*Signature Algorithm:\s*(.*)$", text, re.M)
    bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)")
    fp = grab(r"(?:sha256|SHA256) Fingerprint=([0-9A-Fa-f:]+)")
    subject = grab(r"^\s*Subject:\s*(.*)$", re.M) or ""
    issuer = grab(r"^\s*Issuer:\s*(.*)$", re.M) or ""
    return {
        "subject": subject,
        "issuer": issuer,
        "serial": (grab(r"Serial Number:\s*\n?\s*([0-9a-fA-F:]+)") or "").replace(":", "").lower(),
        "not_before": parse_openssl_date(grab(r"Not Before\s*:\s*(.*)")),
        "not_after": parse_openssl_date(grab(r"Not After\s*:\s*(.*)")),
        "public_key_algorithm": _norm_pk(grab(r"Public Key Algorithm:\s*(.*)")),
        "public_key_bits": int(bits) if bits else None,
        "curve": curves.get((curve_raw or "").lower(), curve_raw),
        "signature_algorithm": _norm_sig(sigs[-1] if sigs else None),
        "is_ca": "CA:TRUE" in text,
        "self_signed": bool(subject) and subject == issuer,
        "sha256": fp.replace(":", "").lower() if fp else None,
    }


def classify_error(text, rc):
    low = (text or "").lower()
    if rc == 124 or "timeout after" in low:
        return "timeout"
    if rc == 127:
        return "openssl-missing"
    if "connection refused" in low or "errno=111" in low:
        return "refused"
    if "no route to host" in low or "network is unreachable" in low or "errno=113" in low:
        return "unreachable"
    if "error with command" in low or "error setting" in low or "unknown option" in low \
            or "invalid group" in low or "call to ssl_conf_cmd" in low:
        return "client-unsupported"
    if "wrong version number" in low or "packet length too long" in low or "record layer failure" in low \
            or "unknown protocol" in low:
        return "not-tls"
    if "certificate verify failed" in low or "hostname mismatch" in low or "ip address mismatch" in low:
        return "verify-failed"
    if "no suitable signature algorithm" in low or "no suitable key share" in low \
            or "handshake failure" in low or "no shared" in low or "alert number 40" in low:
        return "handshake-failure"
    return "error"


def parse_s_client(text, rc=0):
    """Parse full (non -brief) s_client output into a dict."""
    res = {"handshake": False, "protocol": None, "cipher": None, "group": None, "group_source": None,
           "peer_signature_type": None, "peer_signing_digest": None, "verify_code": None,
           "verify_text": None, "server_pubkey_bits": None, "error": None}
    match = re.search(r"New,\s*(\S+),\s*Cipher is\s*(\S+)", text or "")
    if match and match.group(2) != "(NONE)":
        res["handshake"] = True
        res["protocol"], res["cipher"] = match.group(1), match.group(2)
    proto = re.search(r"^\s*Protocol\s*:\s*(TLSv[\d.]+)", text or "", re.M)
    if proto:
        res["protocol"] = proto.group(1)
    group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text or "")
    if group:
        res["group"], res["group_source"] = group.group(1), "negotiated"
    else:
        # OpenSSL 3.5 on RHEL prints "Peer Temp Key: X25519, 253 bits"; older builds print "Server Temp Key: ..."
        # "Peer Temp Key: ECDH, prime256v1, 256 bits" names the curve in the second field
        temp = re.search(r"(?:Server|Peer) Temp Key:\s*(?:ECDH,\s*)?([^,\s]+)", text or "")
        if temp:
            res["group"] = {"prime256v1": "secp256r1"}.get(temp.group(1), temp.group(1))
            res["group_source"] = "server-temp-key"
    sig = re.search(r"Peer signature type:\s*(\S+)", text or "")
    if sig:
        res["peer_signature_type"] = sig.group(1)
    digest = re.search(r"Peer signing digest:\s*(\S+)", text or "")
    if digest:
        res["peer_signing_digest"] = digest.group(1)
    verify = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", text or "")
    if verify:
        res["verify_code"], res["verify_text"] = int(verify.group(1)), verify.group(2)
    bits = re.search(r"Server public key is (\d+) bit", text or "")
    if bits:
        res["server_pubkey_bits"] = int(bits.group(1))
    if not res["handshake"]:
        res["error"] = classify_error(text, rc)
    return res


def build_cmd(openssl, host, port, probe, verify_name):
    target = "[%s]:%d" % (host, port) if ":" in host and not host.startswith("[") else "%s:%d" % (host, port)
    cmd = [openssl, "s_client", "-connect", target, "-showcerts"]
    if not is_ip(host.strip("[]")):
        cmd += ["-servername", host]
    if probe.get("groups"):
        cmd += ["-groups", probe["groups"]]
    if probe.get("sigalgs"):
        cmd += ["-sigalgs", probe["sigalgs"]]
    if probe.get("cafile"):
        cmd += ["-CAfile", probe["cafile"]]
    if probe.get("strict"):
        cmd += ["-verify_return_error"]
        if verify_name:
            cmd += ["-verify_ip", verify_name] if is_ip(verify_name) else ["-verify_hostname", verify_name]
    return cmd


def probe_once(openssl, host, port, probe, verify_name, timeout):
    cmd = build_cmd(openssl, host, port, probe, verify_name)
    rc, out = _run(cmd, data="", timeout=timeout)
    res = parse_s_client(out, rc)
    res["name"] = probe.get("name")
    res["port"] = port
    res["command"] = " ".join(cmd)
    res["rc"] = rc
    pems = PEM_RE.findall(out or "")
    res["chain_length"] = len(pems)
    res["certificate"] = None
    if pems:
        rc2, text = _run([openssl, "x509", "-noout", "-text", "-fingerprint", "-sha256"],
                         data=pems[0] + "\n", timeout=timeout)
        if rc2 == 0:
            res["certificate"] = parse_x509_text(text)
    # keep the evidence lines an auditor would look for
    res["evidence_lines"] = [l.strip() for l in (out or "").splitlines()
                             if re.search(r"(Peer signature type|Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key|"
                                          r"Cipher is|Verify return code|Verification|alert|error)", l)][:12]
    return res


def run_probes(params):
    results = []
    for port in params["ports"]:
        port_results = []
        for probe in params["probes"]:
            res = probe_once(params.get("openssl") or "openssl", params["host"], int(port), probe,
                             params.get("verify_name"), params.get("timeout") or 6)
            port_results.append(res)
            # first probe is the plain one: stop early if the port does not speak TLS at all
            if len(port_results) == 1 and res.get("error") in ("not-tls", "refused", "timeout", "unreachable"):
                break
        tls = any(r.get("handshake") or r.get("error") in ("handshake-failure", "verify-failed", "client-unsupported")
                  for r in port_results)
        results.append({"host": params["host"], "port": int(port), "speaks_tls": tls, "probes": port_results})
    return results


def main():
    module = AnsibleModule(
        argument_spec=dict(
            host=dict(type="str", required=True),
            ports=dict(type="list", elements="int", required=True),
            probes=dict(type="list", elements="dict", required=True),
            verify_name=dict(type="str"),
            timeout=dict(type="int", default=6),
            openssl=dict(type="str", default="openssl"),
        ),
        supports_check_mode=True,
    )
    module.exit_json(changed=False, endpoints=run_probes(module.params))


if __name__ == "__main__":
    main()
