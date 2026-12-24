# Demo script (20 minutes, four platforms)

Before the audience joins: `./aws/aap-pqc-lab.sh check` shows `RESULT: READY`. Every workflow first puts its own platform
back in the old state, so you can run it as often as you like. Open three tabs:
AAP (Automation Execution > Templates), the reports index (`https://<tools IP>/reports/`), and SonarQube.

## 1. The problem and the inventory (3 min)

> "Mandates (NSM-10, OMB M-23-02, CNSA 2.0) start with an inventory. Most agencies can't say where
> RSA and ECDH are used, and every quarter of delay adds traffic that can be harvested now and decrypted later."

Show **Templates**: five workflows, 28 job templates, all created as code from `casc/` in Git. Open the
survey of `PQC | E2E | RHEL`: the scanner question (AAP native, CBOMkit-theia, Sonar cryptography, all),
apply or check-only, NIST or CNSA 2.0 profile, Trusted Profile Analyzer upload.

## 2. RHEL 10.3 end to end (5 min)

Launch `PQC | E2E | RHEL` with scanner `all`, mode `apply`. While it runs, open the workflow visualizer:
preflight → discover → scan → remediate → verify → report (report runs even if a proof fails).

- **Discover**: `DEFAULT:NO-PQ`, RSA certificate, classical X25519 key exchange: readiness 0%.
- **Scan**: CBOMkit-theia finds the certificates and configs; Sonar cryptography finds RSA-2048, ECDH and
  AES-GCM in the agency's own payments code (show the project in SonarQube).
- **Remediate**: one crypto-policy change with RHEL System Roles, an ML-DSA-65 identity next to RSA,
  nginx and sshd restarted, no outage.
- **Verify**: from outside, a PQ client gets X25519MLKEM768 + ML-DSA-65, a legacy client still gets RSA,
  SSH negotiates mlkem768x25519-sha256 from a RHEL 10.3 client. The AAP execution environment's view is
  reported separately, so nobody mistakes an old client for a server problem.

Open the report and stay on the first screen: the before and after score, then the side-by-side table.
Next, "What each client gets" and the FIPS 140-3 table. For auditors, open Technical details: the CBOMs
(native, CBOMkit-theia, Sonar, merged) and the evidence pack signed with ML-DSA-87.

## 3. FIPS + PIV green image (4 min)

> "Your hardened golden image is FIPS and PIV-enforced. Does PQC break it?"

Launch `PQC | E2E | RHEL FIPS+PIV`. Points to make from the report:

- FIPS mode on, policy `FIPS`; the panel states the published CMVP status, it does not claim a
  validation that doesn't exist yet. ML-KEM/ML-DSA are marked outside the validated boundary in the CBOM.
- TLS negotiates **SecP256r1MLKEM768** (NIST-curve hybrid, allowed in FIPS); the X25519MLKEM768-only
  client is refused, as FIPS requires.
- SSH: **mlkem768nistp256-sha256** from the RHEL 10.3 admin client.
- PIV: `pivadmin` logs in only with the token-backed key; password login is refused; local logins
  require a smart card. The hybrid-only option exists but refuses to lock out AAP itself.

## 4. Windows Server 2025 (3 min)

Launch `PQC | E2E | Windows`. Schannel's hybrid ML-KEM groups (July 2026 update) are off by default;
AAP turns them on in the right order and IIS negotiates X25519MLKEM768 for browsers while legacy clients
still connect. CNG already exposes ML-KEM and ML-DSA to applications.

## 5. Network: F5 BIG-IP (3 min)

Launch `PQC | E2E | Network`. A TLS 1.3 virtual server on the BIG-IP fronts the RHEL app and starts with
classical key exchange only. AAP puts **hybrid ML-KEM (X25519MLKEM768) first in the cipher rule** that
both the client-side and server-side profiles use (BIG-IP 21.1+ also gets the NIST-curve hybrids for
FIPS-mode clients). Proof from outside: browser-style and RHEL 10.3 clients negotiate X25519MLKEM768,
classical clients still connect, and the app server's own TLS log shows what the BIG-IP used toward it.

> "This is the crypto-agile proxy story: the BIG-IP gives clients post-quantum key exchange even when the
> app behind it can't yet. Run the RHEL workflow first and the server-side hop turns hybrid too."

Open `https://<BIG-IP IP>/` in a current Chrome or Firefox (laptop IP allowed with `myip`) and show the
security panel in developer tools: X25519MLKEM768.

## 6. Close (2 min)

> "Same platform, same workflow pattern, four very different estates: inventory, remediation, proof and
> an auditable record, in under an hour of automation time. And it is all in Git."

Show `https://<tools IP>/reports/`: one row per run, readiness before → after, proofs, scanners.
Offer: run the same workflows in `check` mode against a customer test environment first.

To leave every machine in the old state: `./aws/aap-pqc-lab.sh run reset`.
