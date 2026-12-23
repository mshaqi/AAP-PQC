# The FIPS + PIV "green image" (Red Hat Image Builder)

The fourth platform is a hardened RHEL golden image, similar in spirit to USDA EKR: built in FIPS mode
from the start, then PIV-enforced by AAP. FIPS mode must be in the image: RHEL 10 cannot be switched
into FIPS mode after installation, so the lab never tries.

Image Builder runs in the Red Hat Hybrid Cloud Console. Menu and field names below are the ones the
console used at the time of writing; small wording differences are expected.

## 1. Create the blueprint

console.redhat.com > **Red Hat Enterprise Linux > Inventory > Images** (Image Builder) > **Create image blueprint**.

| Wizard step | Set |
|---|---|
| Image output | Release **Red Hat Enterprise Linux (RHEL) 10** (latest minor, 10.3 or later), architecture **x86_64**, target **Amazon Web Services** |
| Target environment (AWS) | **Manually enter an account ID**: the 12-digit number `aap-pqc-lab.sh init` printed; **Default region**: the region where you run the lab |
| Register | **Automatically register and enable advanced capabilities**, with an activation key from your organization (so `dnf` works on the instance). "Register later" also works if every package below is in the image. |
| Security / compliance | **Enable FIPS mode**: on. A compliance policy is optional; if you pick a STIG or CIS profile, read the note below. |
| Additional packages | `nginx` `openssl` `opensc` `p11-kit` `sssd` `authselect` `python3` `policycoreutils-python-utils` `tar` |
| Users | none (the EC2 key pair gives `ec2-user` access through cloud-init) |
| Details | Name: `aap-pqc-fips-piv` |

**Review > Create blueprint and build image.** The build takes 10-20 minutes.

## 2. Hand it to the lab

When the image shows **Ready**, the console lists its AMI ID in the region you chose (also visible in
the AWS console under EC2 > AMIs > Private images, "Shared with me"). In CloudShell:

```bash
./aws/aap-pqc-lab.sh green-ami ami-0123456789abcdef0
./aws/aap-pqc-lab.sh up
```

`green-ami` copies the shared AMI into your account, because Image Builder's shared images expire after
14 days. `up` adds the `fips-piv` instance (10.50.1.13), confirms `fips_enabled=1`, enables the host in
the AAP inventory, and the bootstrap puts it into the demo's "before" state.

## 3. What AAP then does to it

| Step | Job | Result |
|---|---|---|
| Before state | `PQC \| Lab \| 2 Prepare targets` | crypto policy `FIPS:NO-PQ`, nginx with an RSA certificate, virtual PIV card created on the tools server (SoftHSM token, ECDSA P-384 key that never leaves the token, certificate from the lab FIPS CA), user `pivadmin` that accepts only that token key, passwords refused, `authselect ... with-smartcard-required` for local logins |
| Discover / Scan | `PQC \| RHEL FIPS+PIV \| 2`, `3` | FIPS panel: mode, policy, provider, published CMVP status |
| Remediate | `... \| 4 Remediate` | policy `FIPS` (hybrid NIST-curve groups on), ECDSA P-384 identity from the FIPS CA. Optional survey answer: accept only hybrid key exchange (custom `PQ-KEX-ONLY` subpolicy), refused automatically when AAP's own SSH client could not connect afterwards |
| Verify | `... \| 5 Verify` | SecP256r1MLKEM768 for TLS, X25519MLKEM768 refused (expected in FIPS), SSH mlkem768nistp256-sha256 from a RHEL 10.3 client, PIV token login works, password login refused |

The automation account (`ec2-user` with the lab key) stays as a documented service-account exception,
which is how PIV-enforced estates run automation.

## Notes

- **Why ECDSA, not ML-DSA, on this host:** ML-DSA is not inside the FIPS provider's validated boundary on
  RHEL 10 yet, so a FIPS host keeps a FIPS-approved classical identity and gets its post-quantum
  protection from the hybrid key exchange.
- **STIG/CIS profiles:** they can rewrite `sshd_config` and crypto policy settings. If you add one,
  run the FIPS+PIV workflow in `check` mode first and read the plan.
- **Real smart cards:** EC2 has no card readers, so the lab uses a PKCS#11 software token. Mapping card
  certificates to users for local logins needs an identity source (IdM or Active Directory), as in EKR;
  the lab demonstrates the SSH and policy side.
