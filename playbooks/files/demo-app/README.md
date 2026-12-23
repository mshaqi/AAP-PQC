# PQC demo application (scanned by Sonar cryptography and CBOMkit-theia)

A small "payments" service, deliberately written with the classical cryptography that most agency
code still uses today, so the code scanners have something real to find:

| File | Crypto API | What the scanner should report |
|---|---|---|
| `python/payments.py` | pyca/cryptography | RSA-2048 signing, ECDH P-256, AES-256-GCM, SHA-256, PBKDF2 |
| `java/src/main/java/lab/pqc/Payments.java` | JCA (java.security, javax.crypto) | RSA-2048 key pair, SHA256withRSA, AES/GCM, SHA-256 |

RSA and ECDH are quantum-vulnerable (CNSA 2.0 / OMB M-23-02 inventory items); AES-256 and SHA-256/384 are not.
The playbooks never run this code: it is copied to `/opt/pqc-demo-app` on the RHEL hosts and analyzed in place.
