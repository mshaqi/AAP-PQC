# AAP-PQC: post-quantum readiness with Ansible Automation Platform 2.7

A lab you build on AWS from CloudShell, then drive entirely from **Ansible Automation Platform 2.7**:
discover, scan, remediate, verify and report post-quantum cryptography (PQC) readiness across

| Platform | Machine | What the demo proves |
|---|---|---|
| **RHEL 10.3** | `rhel10` | DEFAULT:NO-PQ → DEFAULT (hybrid ML-KEM TLS + SSH), ML-DSA-65 server identity next to RSA, legacy clients still work |
| **RHEL FIPS + PIV** (green image, like EKR) | `fips-piv` | FIPS mode + PIV-enforced admin login; NIST-curve hybrids (SecP256r1MLKEM768, mlkem768nistp256-sha256) work in FIPS mode; FIPS 140-3 status stated honestly |
| **Windows Server 2025** | `win2025` | Schannel hybrid ML-KEM (X25519_MLKEM768, SecP256r1_MLKEM768, SecP384r1_MLKEM1024) turned on for IIS; CNG ML-KEM/ML-DSA present |
| **Network** (F5 BIG-IP VE 17.5.1+) | `bigip` + `rhel10` | A TLS 1.3 virtual server gains hybrid ML-KEM (X25519MLKEM768; NIST-curve hybrids on 21.1+) for clients and toward the app server; classical clients still connect; the app server's TLS log proves the server side |

Every run produces a report with a FIPS 140-3 panel, CycloneDX 1.6 CBOMs (AAP-native, merged with
**CBOMkit-theia** and **Sonar cryptography** results), an evidence pack signed with **ML-DSA-87**, and an
optional upload to **Red Hat Trusted Profile Analyzer**. Reports live at `https://<tools-ip>/reports/`.

```mermaid
flowchart LR
  CS[AWS CloudShell<br/>aws/aap-pqc-lab.sh] -->|CloudFormation, SSH| AAP
  subgraph VPC 10.50.0.0/16
    AAP[AAP 2.7<br/>containerized, growth<br/>10.50.1.10]
    TOOLS[tools-server RHEL 10.3<br/>reports, lab CAs, probes,<br/>CBOMkit-theia, SonarQube,<br/>virtual PIV card<br/>10.50.1.11]
    RHEL[rhel10 RHEL 10.3<br/>nginx app<br/>10.50.1.12]
    FIPS[fips-piv green image<br/>FIPS + PIV<br/>10.50.1.13]
    WIN[win2025 Windows Server 2025<br/>IIS / Schannel<br/>10.50.1.14]
    BIGIP[F5 BIG-IP VE<br/>TLS 1.3 virtual server<br/>10.50.1.20]
    AAP -- SSH --> TOOLS & RHEL & FIPS
    AAP -- WinRM 5986 --> WIN
    AAP -- iControl REST 8443 --> BIGIP
    BIGIP == TLS 1.3 hybrid ML-KEM ==> RHEL
    TOOLS -. TLS / SSH probes .-> RHEL & FIPS & WIN & BIGIP
  end
  GH[github.com/mshaqi/AAP-PQC] -->|project sync| AAP
  You((You)) -->|browser| AAP & TOOLS
```

## Start here

1. **Build it**: [docs/RUNBOOK.md](docs/RUNBOOK.md), from AWS CloudShell, about 75 minutes the first time, mostly waiting.
2. **FIPS + PIV green image** (optional, adds the fourth platform): [docs/GREEN-IMAGE.md](docs/GREEN-IMAGE.md).
3. **Run the demo**: [docs/DEMO-SCRIPT.md](docs/DEMO-SCRIPT.md).

```bash
git clone https://github.com/mshaqi/AAP-PQC.git && cd AAP-PQC
./aws/aap-pqc-lab.sh init      # registry service account, setup tarball, manifest (optional), your laptop IP
./aws/aap-pqc-lab.sh plan      # creates nothing: AWS access, repo, AMIs, instance types, F5 subscription, vCPU quota
./aws/aap-pqc-lab.sh up        # builds everything, installs AAP, configures it as code, runs the bootstrap
./aws/aap-pqc-lab.sh urls      # where to click
```

## What AAP gets (all as code: `casc/`)

| Kind | Objects |
|---|---|
| Workflows (surveyed) | `PQC \| E2E \| RHEL`, `PQC \| E2E \| RHEL FIPS+PIV`, `PQC \| E2E \| Windows`, `PQC \| E2E \| Network`, `PQC \| Lab \| Bootstrap` |
| Job templates | 4 lab templates + 6 phases × 4 platforms: `1 Preflight`, `2 Discover`, `3 Scan`, `4 Remediate`, `5 Verify`, `6 Report` |
| Survey questions | start from the old state (`true`/`false`), scanner (`native`, `cbomkit`, `sonar`, `all`), remediation mode (`apply`/`check`), profile (`nist`/`cnsa2`), FIPS hybrid-only (opt-in), TPA upload, strict verify, organization name |
| Inventory `PQC Lab` | groups `tools`, `rhel_targets`, `fips_piv`, `windows`, `f5_bigip`, `bigip_backends` |
| Credentials | Linux SSH (machine), Windows, BIG-IP API (iControl REST admin), Lab Secrets (SonarQube), TPA (OIDC), Galaxy, Red Hat registry; custom credential types inject secrets as environment variables, never into the repository |
| Project / EE | this repository, `ee-supported-rhel9` from AAP 2.7 (BIG-IP is driven with `ansible.builtin.uri`, no extra collection) |

The workflow surveys pick the scanner: **AAP native** (the TLS and SSH client matrix run from AAP and the
tools server) or an external one. Each workflow writes the report even when verification fails, and
every node in a workflow run shares one evidence folder (`wf<workflow job id>`).

Every end-to-end workflow starts with `PQC | Lab | 9 Reset to before` for its own platform, so you can run it again and
again and always go from the old state to the new one. It does not reset in check mode, when you answer `false` to *Start
from the old (non-PQC) state?*, or on an inventory without `pqc_lab_inventory: true` (only the lab inventory has it), so
the same workflows are safe to point at other machines.

## Scanners

| Scanner | Where it runs | What it adds |
|---|---|---|
| AAP native (`pqc_host_scan`, `pqc_tls_probe`, `pqc_ssh_probe`) | on the hosts and from the tools server | crypto policy, OpenSSL/OpenSSH capability, certificates, services, packages (SBOM), TLS/SSH negotiation from real clients |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) (PQCA) | container on the tools server | certificates, keys and crypto configuration found in files (private keys are never copied) |
| [Sonar cryptography](https://github.com/cbomkit/sonar-cryptography) (CBOMkit-hyperion) | SonarQube Community on the tools server | crypto API use in application source (demo app in Python and Java) |
| Red Hat Trusted Profile Analyzer | your RHTPA, or console.redhat.com by hand | CBOM/SBOM upload for vulnerability and license analysis |

## Reports

`https://<tools-ip>/reports/` lists every run. Each report opens with the before and after score, then shows:

- **Before and after**: every check side by side, with the value found and the value now.
- **What each client gets**: the key exchange a modern, post-quantum, browser-style and older client
  negotiated, plus SSH from a RHEL 10.3 admin client and from the AAP execution environment.
- **FIPS 140-3**: mode, policy and published module validation, and a table of every algorithm the
  server used with its FIPS status and the reason.
- **Proofs**, what was fixed and what is left. Scanner results, CBOMs (`*.cdx.json`) and the signed
  evidence pack are under Technical details.

An auditor checks the pack with:

```bash
cd evidence && sha256sum -c MANIFEST.sha256 && \
openssl pkeyutl -verify -rawin -pubin -inkey signing.pub.pem -in MANIFEST.sha256 -sigfile MANIFEST.sha256.sig
```

## FIPS 140-3, stated carefully

The report and the CBOMs never claim more than the published CMVP record supports
(`playbooks/vars/fips_cmvp.yml`, each entry has its date): RHEL 9's OpenSSL module has an Active certificate
(#5573); RHEL 10 modules are in process. The lab claims no validation for the Windows and BIG-IP images.
Microsoft lists no ML-KEM group as available in the Windows FIPS mode. ML-KEM and ML-DSA are NIST-approved algorithms (FIPS 203/204)
but are outside those validated module boundaries, so CBOM `certificationLevel` is `none` for them even
on a FIPS host. In FIPS mode RHEL negotiates the NIST-curve hybrids (SecP256r1MLKEM768,
SecP384r1MLKEM1024, mlkem768nistp256-sha256); X25519 hybrids are refused, which the demo shows.

## Repository

```
aws/                CloudFormation template, aap-pqc-lab.sh (CloudShell), remote installer and CaC runners
casc/               AAP configuration as code (ansible.controller; infra.aap_configuration variable names)
collections/        requirements.yml for the project sync
playbooks/          lab_* (bootstrap, reset) and pqc_10..60 phase playbooks, tasks per platform,
                    modules (library/), filters, templates, demo app, Windows scripts
docs/               runbook, green image guide, demo script
tests/              offline validation: lint, CaC references, parsers, fake-AWS build test, OpenSSL 3.5 integration
tools/gen_casc.py   generates the 28 job templates and 5 workflows
```

## Validation

`tests/run-all.sh` runs yamllint, ansible-lint (production profile), syntax checks, cfn-lint,
shellcheck (scripts and the RHEL first-boot user-data), a check that every variable used is defined, the CaC reference and argument checks
(against the controller modules' argument specs), a real `ansible-playbook` run of `casc/configure.yml` with
ansible-core 2.16 (AAP 2.7's default) against stand-in controller modules, which checks what each module
actually receives, the same run with the real `ansible.controller` modules against an in-memory controller API
that enforces the AAP rules the configuration touches (set `PQC_CONTROLLER_COLLECTIONS` to a directory holding
`ansible_collections/ansible/controller`, for example the upstream `awx_collection` built with its
`tools/template_galaxy.yml -e collection_namespace=ansible -e collection_package=controller`), the parser/expression tests with Ansible's own
templating, the build script against a fake AWS account (103 checks), a launch test
that sends every survey the way `run` does and makes sure AAP would accept it, an integration test that
issues the lab certificates with the real task files and probes OpenSSL 3.5 servers for every
platform, validates every CBOM against the CycloneDX 1.6 schema, and runs the report playbook for all
four platforms including the ML-DSA-87 signature check, and the whole network workflow (before state, reset,
six phases, the same workflow twice in a row, a virtual server that does not forward, check mode, BIG-IP 17.5.1 and 21.1, a BIG-IP that is not ready, too old or has another password)
with the real playbooks against a stand-in BIG-IP that serves iControl REST and hybrid TLS.

Before building, `./aws/aap-pqc-lab.sh plan` checks the parts of AWS that tests cannot: your account's
AMIs, F5 subscription and vCPU quota. What only a live run can confirm: the AAP installer on a
RHEL 10.3 pay-as-you-go host, BIG-IP first boot and iControl REST behavior, Windows behavior, the Image Builder image, and the Sonar
cryptography plugin on the current Community Build (plugin 1.8.0 needs SonarQube 26.1 or later). The
runbook lists each with its fix.

## Costs and cleanup

Six instances (AAP r6i.xlarge, tools m6i.xlarge, 2× t3.medium, Windows t3.large, BIG-IP m5.xlarge
pay-as-you-go with its Marketplace fee). `./aws/aap-pqc-lab.sh stop` when idle; `./aws/aap-pqc-lab.sh clean`
deletes everything the lab created and verifies nothing is left.
