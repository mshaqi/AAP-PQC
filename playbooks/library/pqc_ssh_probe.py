#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# AAP-PQC :: pqc_ssh_probe (from rhel-pqc-proof-demo)
# Observes the SSH key exchange that the control node actually negotiates
# with a managed host (the same channel Ansible uses), and checks whether the
# server accepts the hybrid ML-KEM method at all. Key exchange happens before
# authentication, so no credentials are needed to see the result.
#
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: pqc_ssh_probe
short_description: Report the negotiated SSH key exchange and ML-KEM support
options:
  host: {description: Address to connect to., type: str, required: true}
  port: {description: SSH port., type: int, default: 22}
  user: {description: Login name (authentication is not required for the result)., type: str}
  pq_kex: {description: PQ method used for the capability check., type: str, default: mlkem768x25519-sha256}
  pq_kex_candidates:
    description: Extra PQ methods to test one by one (for example the FIPS-compatible NIST-curve hybrids).
    type: list
    elements: str
    default: [mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384]
  timeout: {description: Seconds per connection., type: int, default: 8}
"""

import re
import subprocess

try:
    from ansible.module_utils.basic import AnsibleModule
except ImportError:
    AnsibleModule = None

PQ_KEX = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
          "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


def _run(cmd, timeout):
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out, _ = proc.communicate(timeout=timeout)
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


def parse_ssh_debug(text):
    res = {"kex": None, "hostkey_algorithm": None, "cipher": None, "mac": None,
           "server_software": None, "error": None}
    for pattern, key in ((r"kex: algorithm:\s*(\S+)", "kex"),
                         (r"kex: host key algorithm:\s*(\S+)", "hostkey_algorithm"),
                         (r"kex: server->client cipher:\s*(\S+)", "cipher"),
                         (r"kex: server->client cipher:\s*\S+\s+MAC:\s*(\S+)", "mac"),
                         (r"remote software version\s*(\S+)", "server_software")):
        match = re.search(pattern, text or "")
        if match:
            res[key] = match.group(1)
    low = (text or "").lower()
    if not res["kex"]:
        if "no matching key exchange method" in low:
            res["error"] = "kex-unsupported"
        elif "bad key exchange algorithm" in low or "unsupported kex" in low or "bad ssh2 kexalgorithms" in low:
            res["error"] = "client-unsupported"
        elif "connection refused" in low:
            res["error"] = "refused"
        elif "timed out" in low or "timeout after" in low:
            res["error"] = "timeout"
        elif "could not resolve" in low:
            res["error"] = "dns"
        elif "no route to host" in low:
            res["error"] = "unreachable"
        else:
            res["error"] = "error"
    res["pq"] = res["kex"] in PQ_KEX if res["kex"] else False
    return res


def build_cmd(host, port, user, kex=None, timeout=8):
    cmd = ["ssh", "-v", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout,
           "-o", "ControlMaster=no", "-o", "ControlPath=none",
           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
           "-o", "PreferredAuthentications=publickey", "-p", str(port)]
    if kex:
        cmd += ["-o", "KexAlgorithms=%s" % kex]
    cmd += ["%s@%s" % (user, host) if user else host, "true"]
    return cmd


def run_probe(params):
    host, port, user = params["host"], params.get("port") or 22, params.get("user")
    timeout = params.get("timeout") or 8
    out = {"host": host, "port": port}
    cmd = build_cmd(host, port, user, timeout=timeout)
    rc, text = _run(cmd, timeout + 4)
    out["default"] = parse_ssh_debug(text)
    out["default"]["command"] = " ".join(cmd)
    pq = params.get("pq_kex") or "mlkem768x25519-sha256"
    cmd2 = build_cmd(host, port, user, kex=pq, timeout=timeout)
    rc2, text2 = _run(cmd2, timeout + 4)
    out["pq_only"] = parse_ssh_debug(text2)
    out["pq_only"]["command"] = " ".join(cmd2)
    out["server_accepts_pq"] = out["pq_only"].get("kex") == pq
    out["candidates"] = {}
    for cand in params.get("pq_kex_candidates") or []:
        if cand == pq:
            out["candidates"][cand] = out["server_accepts_pq"]
            continue
        rc3, text3 = _run(build_cmd(host, port, user, kex=cand, timeout=timeout), timeout + 4)
        out["candidates"][cand] = parse_ssh_debug(text3).get("kex") == cand
    out["server_accepts_any_pq"] = any(out["candidates"].values()) or out["server_accepts_pq"]
    out["negotiated_pq"] = bool(out["default"].get("pq"))
    rc4, ver = _run(["ssh", "-V"], 5)
    out["client_version"] = ver.strip()
    rc5, kexes = _run(["ssh", "-Q", "kex"], 5)
    out["client_pq_kex"] = [k for k in kexes.split() if k in PQ_KEX]
    return out


def main():
    module = AnsibleModule(
        argument_spec=dict(
            host=dict(type="str", required=True),
            port=dict(type="int", default=22),
            user=dict(type="str"),
            pq_kex=dict(type="str", default="mlkem768x25519-sha256"),
            pq_kex_candidates=dict(type="list", elements="str",
                                   default=["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"]),
            timeout=dict(type="int", default=8),
        ),
        supports_check_mode=True,
    )
    module.exit_json(changed=False, **run_probe(module.params))


if __name__ == "__main__":
    main()
