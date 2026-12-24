#!/usr/bin/env python3
"""A stand-in F5 BIG-IP VE for the offline tests: iControl REST plus a working TLS virtual server.

Management: HTTPS with basic auth. Object formats and error texts follow F5's public code (f5-ansible fixtures,
f5-appsvcs-extension, terraform-provider-bigip) and tmsh output, including what BIG-IP refuses:
  unknown DH group names per release, a profile with both ciphers and a cipher group, TLS 1.3 without a cipher
  group, references to missing objects, creating what exists, 'address' when an existing pool member is modified.
Data plane: once virtual server, pool, profiles, cipher group and rule exist, clients reach an OpenSSL 3.5 server
that offers the groups of the cipher rule, and every connection makes a server-side handshake with the app server,
logged the way nginx does ($ssl_curve prints groups it has no name for as hex).
A virtual server on 0.0.0.0 starts with address translation off, whatever the create request says (F5 bug ID 639049):
clients finish their TLS handshake, but no request reaches the pool, so they get no answer (curl: HTTP 000)."""
import argparse
import base64
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time

CLASSIC = {"P256": "secp256r1", "P384": "secp384r1", "P521": "secp521r1", "X25519": "X25519"}
HYBRID = [((17, 5, 1), {"X25519MLKEM768": "X25519MLKEM768"}),
          ((21, 1), {"P256MLKEM768": "SecP256r1MLKEM768", "P384MLKEM1024": "SecP384r1MLKEM1024"})]   # as a live 21.1.0.4 reports them
NGINX_NAMES = {"X25519": "X25519", "secp256r1": "prime256v1", "secp384r1": "secp384r1",
               "X25519MLKEM768": "0x11ec", "SecP256r1MLKEM768": "0x11eb", "SecP384r1MLKEM1024": "0x11ed"}
KNOWN = {"ltm/cipher/rule": {"cipher", "dhGroups", "signatureAlgorithms", "description"},
         "ltm/cipher/group": {"allow", "require", "exclude", "ordering", "description"},
         "ltm/profile/client-ssl": {"defaultsFrom", "cipherGroup", "ciphers", "tmOptions", "certKeyChain", "description"},
         "ltm/profile/server-ssl": {"defaultsFrom", "cipherGroup", "ciphers", "tmOptions", "description"},
         "ltm/pool": {"members", "monitor", "description"},
         "ltm/virtual": {"destination", "mask", "ipProtocol", "pool", "sourceAddressTranslation", "vlansDisabled",
                         "vlansEnabled", "profiles", "description", "translateAddress", "translatePort"}}
LABEL = {"ltm/cipher/rule": "Cipher Rule", "ltm/cipher/group": "Cipher Group", "ltm/profile/client-ssl": "ClientSSL Profile",
         "ltm/profile/server-ssl": "ServerSSL Profile", "ltm/pool": "Pool", "ltm/virtual": "Virtual Server"}


class RestError(Exception):
    def __init__(self, code, message, api=3):
        super().__init__(message)
        self.code, self.body = code, {"code": code, "message": message, "errorStack": [], "apiError": api}


class BigIp:
    def __init__(self, a):
        self.a = a
        self.version = tuple(int(x) for x in a.version.split("."))
        self.groups = dict(CLASSIC)
        for since, names in HYBRID:
            if self.version >= since:
                self.groups.update(names)
        self.obj = {k: {} for k in KNOWN}
        self.obj["ltm/profile/client-ssl"]["/Common/clientssl"] = {"ciphers": "DEFAULT", "cipherGroup": "none",
                                                                 "tmOptions": ["dont-insert-empty-fragments", "no-tlsv1.3", "no-dtlsv1.2"]}
        self.obj["ltm/profile/server-ssl"]["/Common/serverssl"] = {"ciphers": "DEFAULT", "cipherGroup": "none",
                                                                 "tmOptions": ["dont-insert-empty-fragments", "no-tlsv1.3", "no-dtlsv1.2"]}
        self.log, self.saved, self.proc, self.running, self.lock = [], 0, None, None, threading.RLock()

    # --- validation, as mcpd does it ---------------------------------------------------------
    def need(self, kind, path):
        if path not in self.obj[kind]:
            raise RestError(400, "01020036:3: The requested %s (%s) was not found." % (LABEL[kind], path))

    def validate(self, kind, path, o):
        if kind == "ltm/cipher/rule":
            for g in str(o.get("dhGroups", "DEFAULT")).split(":"):
                if g != "DEFAULT" and g not in self.groups:
                    raise RestError(400, "01071d2a:3: Cipher rule (%s): '%s' is not a valid DH Groups." % (path, g))
        elif kind == "ltm/cipher/group":
            for r in o.get("allow", []):
                if not isinstance(r, dict):
                    raise RestError(400, "invalid property value \"allow\"", 26214401)
                self.need("ltm/cipher/rule", r["name"] if r["name"].startswith("/") else "/Common/" + r["name"])
        elif kind.startswith("ltm/profile/"):
            self.need(kind, o.get("defaultsFrom"))
            e = self.effective(kind, o)
            group = e.get("cipherGroup", "none")
            if group != "none":
                self.need("ltm/cipher/group", group)
                if e.get("ciphers", "none") != "none":
                    raise RestError(400, "010717e4:3: Profile %s's cipher group and ciphers cannot both be set." % path)
            elif "no-tlsv1.3" not in e.get("tmOptions", []):
                raise RestError(400, "010717e3:3: Profile %s's cipher group must be set when TLS 1.3 is enabled." % path)
        elif kind == "ltm/virtual":
            if not re.match(r"^/Common/[\d.]+:\d+$", o.get("destination", "")):
                raise RestError(400, "01070734:3: Configuration error: invalid destination")
            self.need("ltm/pool", o.get("pool"))
            for p in o.get("profiles", []):
                if p["name"] == "/Common/tcp":
                    continue
                self.need("ltm/profile/client-ssl" if p.get("context") == "clientside" else "ltm/profile/server-ssl", p["name"])

    def effective(self, kind, o):
        return dict(self.obj[kind].get(o.get("defaultsFrom"), {}), **{k: v for k, v in o.items()})

    # --- REST ------------------------------------------------------------------------------
    @staticmethod
    def stats(kind, entries):
        url = "https://localhost/mgmt/tm/sys/%s/0" % kind
        return {"kind": "tm:sys:%s:%sstats" % (kind, kind), "selfLink": "https://localhost/mgmt/tm/sys/%s?ver=%s" % (kind, "x"),
                "entries": {url: {"nestedStats": {"entries": {k: {"description": v} for k, v in entries.items()}}}}}

    def handle(self, method, path, body):
        if path == "sys/version":
            return self.stats("version", {"Build": "0.0.5", "Date": "Tue Sep 16 10:11:12 PDT 2026", "Edition": "Point Release 2",
                                          "Product": "BIG-IP", "Title": "Main Package", "Version": self.a.version})
        if path == "sys/ready":
            return self.stats("ready", {"configReady": "yes", "licenseReady": "no" if self.a.not_ready else "yes", "provisionReady": "yes"})
        if path == "sys/db/security.fips140.compliance":
            return {"kind": "tm:sys:db:dbstate", "name": "security.fips140.compliance", "defaultValue": "false", "value": "false"}
        if path == "sys/config" and method == "POST" and body.get("command") == "save":
            self.saved += 1
            return {"kind": "tm:sys:config:savestate", "command": "save"}
        m = re.match(r"^(ltm/[\w-]+(?:/[\w-]+)?)(?:/(~Common~[\w.-]+))?$", path)
        if not m or m.group(1) not in KNOWN:
            raise RestError(404, "Public URI path not registered: /tm/%s" % path, 1)
        kind, full = m.group(1), (m.group(2) or "").replace("~", "/")
        table = self.obj[kind]
        if method == "GET":
            if full not in table:
                raise RestError(404, "01020036:3: The requested %s (%s) was not found." % (LABEL[kind], full))
            out = self.effective(kind, table[full])
            return dict(out, kind="tm:%s:%sstate" % (kind.replace("/", ":"), kind.split("/")[-1]), name=full.split("/")[-1], fullPath=full)
        for k in body:
            if k not in KNOWN[kind] | ({"name", "partition"} if method == "POST" else set()):
                raise RestError(400, "one or more properties must be specified" if not k else '"%s" unknown property' % k, 26214401)
        if method == "POST":
            full = "/%s/%s" % (body.get("partition", "Common"), body["name"])
            if full in table:
                raise RestError(409, "01020066:3: The requested %s (%s) already exists in partition Common." % (LABEL[kind], full))
            new = {k: v for k, v in body.items() if k not in ("name", "partition")}
            if kind == "ltm/virtual":
                wildcard = new.get("destination", "").startswith("/Common/0.0.0.0:")
                for k in ("translateAddress", "translatePort"):
                    new[k] = "disabled" if wildcard else new.get(k, "enabled")
        elif method == "PATCH":
            if full not in table:
                raise RestError(404, "01020036:3: The requested %s (%s) was not found." % (LABEL[kind], full))
            if kind == "ltm/pool" and any("address" in x for x in body.get("members", []) if isinstance(x, dict)):
                raise RestError(400, "\"address\" may not be specified in the context of the \"modify\" command.", 26214401)
            new = dict(table[full], **body)
        else:
            raise RestError(405, "method not allowed", 1)
        self.validate(kind, full, new)
        table[full] = new
        self.data_plane()
        return dict(new, name=full.split("/")[-1], fullPath=full)

    # --- data plane ------------------------------------------------------------------------
    def rule_groups(self, side):
        """OpenSSL group list of the profile the virtual server uses on this side; None: not serving yet."""
        vs = next(iter(self.obj["ltm/virtual"].values()), None)
        if not vs or not vs.get("vlansDisabled"):
            return None
        kind = "ltm/profile/%s-ssl" % ("client" if side == "clientside" else "server")
        name = next((p["name"] for p in vs["profiles"] if p.get("context") == side), None)
        prof = self.effective(kind, self.obj[kind][name])
        rule = self.obj["ltm/cipher/rule"][self.obj["ltm/cipher/group"][prof["cipherGroup"]]["allow"][0]["name"]]
        return ":".join(self.groups[g] for g in rule["dhGroups"].split(":") if g in self.groups)

    def forwards(self):
        vs = next(iter(self.obj["ltm/virtual"].values()), None)
        return bool(vs) and vs.get("translateAddress") == "enabled"

    def data_plane(self):
        groups, answer = self.rule_groups("clientside"), ["-www"] if self.forwards() else []
        if not groups or (groups, answer) == self.running:
            return
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        self.proc = subprocess.Popen([self.a.openssl, "s_server", "-accept", "127.0.0.1:%d" % self.a.inner_port, "-quiet", "-cert",
                                      self.a.cert, "-key", self.a.key, "-groups", groups, "-serverpref"] + answer, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.a.inner_port), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        self.running = (groups, answer)

    def server_side(self):
        """The BIG-IP's own TLS connection to the pool member, then the app server's log line."""
        out = subprocess.run([self.a.openssl, "s_client", "-connect", self.a.backend, "-groups", self.rule_groups("serverside"), "-brief"],
                             input=b"", capture_output=True, timeout=10)
        text = (out.stderr + out.stdout).decode(errors="replace")
        m = re.search(r"Negotiated TLS1.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?(\w+)", text)
        name = (m.group(1) or m.group(2)) if m else "-"
        name = {"prime256v1": "secp256r1"}.get(name, name)
        with open(self.a.backend_log, "a") as fh:
            fh.write('%s %s TLSv1.3 TLS_AES_256_GCM_SHA384 curve=%s "GET / HTTP/1.1" 200\n'
                     % (time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), self.a.address, NGINX_NAMES.get(name, name)))

    def serve_vip(self):
        srv = socket.create_server((self.a.address, self.a.vip_port), reuse_port=False)

        def pipe(a, b):
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def one(client):
            with self.lock:
                if not self.proc:
                    client.close()
                    return
                if self.forwards():
                    self.server_side()
                inner = socket.create_connection(("127.0.0.1", self.a.inner_port), 5)
            threading.Thread(target=pipe, args=(inner, client), daemon=True).start()
            pipe(client, inner)

        while True:
            conn, _ = srv.accept()
            threading.Thread(target=one, args=(conn,), daemon=True).start()


def main():
    p = argparse.ArgumentParser()
    for name in ("--version", "--address", "--cert", "--key", "--openssl", "--backend", "--backend-log", "--password", "--journal"):
        p.add_argument(name, required=True)
    for name in ("--mgmt-port", "--vip-port", "--inner-port"):
        p.add_argument(name, type=int, required=True)
    p.add_argument("--not-ready", action="store_true")
    a = p.parse_args()
    big = BigIp(a)
    want = "Basic " + base64.b64encode(("admin:" + a.password).encode()).decode()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, code, doc):
            data = json.dumps(doc).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=UTF-8")
            self.send_header("Content-Length", str(len(data)))
            if code == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="Enterprise Manager"')
            self.end_headers()
            self.wfile.write(data)

        def any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.split("?")[0]
            if not path.startswith("/mgmt/tm/"):
                return self.reply(200, {})
            if self.headers.get("Authorization") != want:
                return self.reply(401, {"code": 401, "message": "Authorization failed: no user authentication header or token detected.", "restOperationId": 1})
            with big.lock:
                try:
                    code, doc = 200, big.handle(self.command, path[len("/mgmt/tm/"):], json.loads(body or b"{}"))
                except RestError as exc:
                    code, doc = exc.code, exc.body
                with open(a.journal, "a") as fh:
                    fh.write("%s %s %s %s\n" % (self.command, path[len("/mgmt/tm/"):], code, doc.get("message", "") if code != 200 else ""))
            return self.reply(code, doc)
        do_GET = do_POST = do_PATCH = any

    threading.Thread(target=big.serve_vip, daemon=True).start()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv = http.server.ThreadingHTTPServer((a.address, a.mgmt_port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    try:
        srv.serve_forever()
    finally:
        if big.proc:
            big.proc.kill()


if __name__ == "__main__":
    os.umask(0o022)
    main()
