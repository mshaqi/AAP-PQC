# -*- coding: utf-8 -*-
"""Offline fixtures that emulate RHEL command output for the demo's unit tests.

Values follow Red Hat documentation: PQ subpolicy names (DEFAULT:PQ on RHEL 9.7+,
DEFAULT:NO-PQ on RHEL 10.1+), CURRENT.pol tokens (MLKEM, MLDSA, KEM-ECDH), and the
s_client lines shown in the RHEL 10 "Securing networks" guide.
"""

OS_RELEASE = {
    "rhel99": 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="9.9"\nID="rhel"\nPRETTY_NAME="Red Hat Enterprise Linux 9.9 (Plow)"\n',
    "rhel103": 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="10.3"\nID="rhel"\nPRETTY_NAME="Red Hat Enterprise Linux 10.3 (Coughlan)"\n',
    "rhel96": 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="9.6"\nID="rhel"\nPRETTY_NAME="Red Hat Enterprise Linux 9.6 (Plow)"\n',
    "rhel810": 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="8.10"\nID="rhel"\nPRETTY_NAME="Red Hat Enterprise Linux 8.10 (Ootpa)"\n',
}

POL_CLASSICAL = """# Policy DEFAULT dump
# Baseline values for all scopes:
cipher = AES-256-GCM AES-256-CCM CHACHA20-POLY1305 AES-256-CTR AES-128-GCM AES-128-CCM AES-128-CTR
group = X25519 SECP256R1 X448 SECP521R1 SECP384R1 FFDHE-2048 FFDHE-3072 FFDHE-4096
key_exchange = ECDHE RSA DHE DHE-RSA PSK DHE-PSK ECDHE-PSK
sign = ECDSA-SHA2-256 ECDSA-SHA2-384 ECDSA-SHA2-512 EDDSA-ED25519 EDDSA-ED448 RSA-PSS-SHA2-256 RSA-SHA2-256
"""
POL_PQ = """# Policy DEFAULT:PQ dump
# Baseline values for all scopes:
cipher = AES-256-GCM AES-256-CCM CHACHA20-POLY1305 AES-256-CTR AES-128-GCM AES-128-CCM AES-128-CTR
group = MLKEM768-X25519 P256-MLKEM768 P384-MLKEM1024 X25519 SECP256R1 X448 SECP521R1 SECP384R1 FFDHE-2048
key_exchange = KEM-ECDH ECDHE RSA DHE DHE-RSA PSK DHE-PSK ECDHE-PSK
sign = MLDSA44 MLDSA65 MLDSA87 ECDSA-SHA2-256 ECDSA-SHA2-384 EDDSA-ED25519 RSA-PSS-SHA2-256 RSA-SHA2-256
"""

KEM_35 = """  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.3.101.110, X25519 } @ default
  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default
  { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default
  { 2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024 } @ default
  X25519MLKEM768 @ default
  SecP256r1MLKEM768 @ default
  SecP384r1MLKEM1024 @ default
"""
SIG_35 = """  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.3.101.112, ED25519 } @ default
  { 2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44 } @ default
  { 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65 } @ default
  { 2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87 } @ default
  { 2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s } @ default
"""
KEM_32 = """  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.3.101.110, X25519 } @ default
"""
SIG_32 = """  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default
  { 1.3.101.112, ED25519 } @ default
"""

SSH_Q_99 = "diffie-hellman-group14-sha256\necdh-sha2-nistp256\ncurve25519-sha256\ncurve25519-sha256@libssh.org\nsntrup761x25519-sha512\nsntrup761x25519-sha512@openssh.com\nmlkem768x25519-sha256\n"
SSH_Q_87 = "diffie-hellman-group14-sha256\necdh-sha2-nistp256\ncurve25519-sha256\ncurve25519-sha256@libssh.org\nsntrup761x25519-sha512@openssh.com\n"
SSHD_T = """port 22
kexalgorithms {kex}
hostkeyalgorithms ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256,rsa-sha2-512
ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr
macs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
"""
KEX_CLASSICAL = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"
KEX_PQ = "mlkem768x25519-sha256," + KEX_CLASSICAL

SS_APP = """LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=901,fd=3))
LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=1201,fd=6),("nginx",pid=1200,fd=6))
LISTEN 0      511          0.0.0.0:443       0.0.0.0:*    users:(("nginx",pid=1201,fd=8),("nginx",pid=1200,fd=8))
LISTEN 0      4096         0.0.0.0:111       0.0.0.0:*    users:(("rpcbind",pid=700,fd=4),("systemd",pid=1,fd=37))
LISTEN 0      100        127.0.0.1:25        0.0.0.0:*    users:(("master",pid=1102,fd=13))
LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=901,fd=4))
"""
SS_CTRL = """LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=801,fd=3))
LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=801,fd=4))
"""

PROVIDERS = {
    "rhel99": [("openssl-libs", "1", "3.5.1", "4.el9_7", "x86_64"), ("openssl", "1", "3.5.1", "4.el9_7", "x86_64"),
               ("gnutls", "(none)", "3.8.10", "1.el9", "x86_64"), ("nss", "(none)", "3.118.1", "1.el9", "x86_64"),
               ("openssh", "(none)", "9.9p1", "3.el9", "x86_64"), ("openssh-server", "(none)", "9.9p1", "3.el9", "x86_64"),
               ("openssh-clients", "(none)", "9.9p1", "3.el9", "x86_64"),
               ("crypto-policies", "(none)", "20260616", "1.git1a2b3c4.el9", "noarch"),
               ("crypto-policies-scripts", "(none)", "20260616", "1.git1a2b3c4.el9", "noarch"),
               ("nginx", "2", "1.20.1", "22.el9_6", "x86_64"), ("nginx-core", "2", "1.20.1", "22.el9_6", "x86_64"),
               ("ca-certificates", "(none)", "2026.2.84", "1.el9", "noarch"), ("krb5-libs", "(none)", "1.21.1", "8.el9", "x86_64")],
    "rhel103": [("openssl-libs", "1", "3.5.4", "2.el10", "x86_64"), ("openssl", "1", "3.5.4", "2.el10", "x86_64"),
                ("gnutls", "(none)", "3.8.10", "2.el10", "x86_64"), ("openssh", "(none)", "9.9p1", "14.el10", "x86_64"),
                ("openssh-server", "(none)", "9.9p1", "14.el10", "x86_64"), ("openssh-clients", "(none)", "9.9p1", "14.el10", "x86_64"),
                ("crypto-policies", "(none)", "20260901", "1.gitabc1234.el10", "noarch"),
                ("rpm-sequoia", "(none)", "1.9.0", "1.el10", "x86_64")],
}
CONSUMERS = {
    "openssl": ["openssh", "openssh-server", "openssh-clients", "nginx-core", "curl", "libcurl", "python3-libs",
                "cyrus-sasl-lib", "krb5-libs", "libssh", "tpm2-tss", "rsyslog", "sudo", "systemd", "wget"],
    "gnutls": ["cockpit-ws", "libvirt-libs", "rsyslog-gnutls"],
    "nss": ["nss-tools", "rpm-sign"],
    "libgcrypt": ["systemd-libs", "gnupg2"],
}
GPG_KEYS = {"rhel99": "fd431d51|4ae0493b|Red Hat, Inc. (release key 2) <security@redhat.com> public key\n5a6340b3|6229229e|Red Hat, Inc. (auxiliary key 3) <security@redhat.com> public key\n",
            "rhel103": "fd431d51|4ae0493b|Red Hat, Inc. (release key 2) <security@redhat.com> public key\n05707a62|68b0c1d2|Red Hat, Inc. (release key 4, post-quantum) <security@redhat.com> public key\n"}

NGINX_T = """# configuration file /etc/nginx/nginx.conf:
user nginx;
http {{
    include /etc/nginx/conf.d/*.conf;
}}
# configuration file /etc/nginx/conf.d/pqc-demo.conf:
server {{
    listen       443 ssl;
    server_name  app1 _;
    ssl_certificate     {root}/etc/pki/nginx/app1-rsa.crt;
    ssl_certificate_key {root}/etc/pki/nginx/private/app1-rsa.key;
{extra}    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         PROFILE=SYSTEM;
}}
"""
NGINX_DUAL = """    ssl_certificate     {root}/etc/pki/nginx/app1-mldsa.crt;
    ssl_certificate_key {root}/etc/pki/nginx/private/app1-mldsa.key;
"""

# ---- s_client output (OpenSSL 3.5 lines as documented by Red Hat) ----
S_CLIENT_OK = """CONNECTED(00000003)
---
Certificate chain
 0 s:O=Agency, CN=app1
   i:O=Agency, CN={issuer}
-----BEGIN CERTIFICATE-----
{pem}
-----END CERTIFICATE-----
---
Server certificate
subject=O=Agency, CN=app1
issuer=O=Agency, CN={issuer}
---
No client certificate CA names sent
{sigline}
{groupline}
---
SSL handshake has read 9461 bytes and written 1601 bytes
Verification: {verification}
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: {vcode} ({vtext})
---
"""
S_CLIENT_FAIL = """CONNECTED(00000003)
40F7E1B5D07F0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:SSL alert number 40
---
no peer certificate available
---
No client certificate CA names sent
---
SSL handshake has read 7 bytes and written 1470 bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Verify return code: 0 (ok)
---
"""

SSH_DEBUG = """OpenSSH_9.9p1, OpenSSL 3.5.4 30 Sep 2025
debug1: Reading configuration data /etc/ssh/ssh_config
debug1: Connecting to {host} [{host}] port 22.
debug1: Connection established.
debug1: Local version string SSH-2.0-OpenSSH_9.9
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.9
debug1: SSH2_MSG_KEXINIT sent
debug1: SSH2_MSG_KEXINIT received
debug1: kex: algorithm: {kex}
debug1: kex: host key algorithm: ecdsa-sha2-nistp256
debug1: kex: server->client cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
debug1: kex: client->server cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
debug1: Authenticating to {host}:22 as 'demo'
"""
SSH_NOMATCH = """OpenSSH_9.9p1, OpenSSL 3.5.4 30 Sep 2025
debug1: Connecting to {host} [{host}] port 22.
debug1: Connection established.
debug1: Remote protocol version 2.0, remote software version OpenSSH_9.9
debug1: SSH2_MSG_KEXINIT sent
debug1: SSH2_MSG_KEXINIT received
Unable to negotiate with {host} port 22: no matching key exchange method found. Their offer: curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256
"""
