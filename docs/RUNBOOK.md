# Runbook: build the AAP-PQC lab from AWS CloudShell

Total time: about 75 minutes the first time (you wait most of it), plus about 20 minutes if you add the
FIPS + PIV green image. Every command is in `aws/aap-pqc-lab.sh`; you never type AWS CLI by hand.

## 0. What you need

| Item | Where | Notes |
|---|---|---|
| AWS account and region | any region with RHEL 10.3, Windows Server 2025 and F5 BIG-IP VE 17.5.1+ PAYG AMIs (us-east-1 is fine) | Use a lab account. Your user needs CloudFormation and EC2 (instances, key pairs, AMI copy, Elastic IPs) and SSM read; AdministratorAccess is simplest. EC2 quota **Running On-Demand Standard (A, C, D, H, I, M, R, T, Z) instances** ≥ 16 vCPUs (18 with the green image) plus whatever already runs there (new accounts are often lower: Service Quotas > Amazon EC2 > Request increase, ask for 32). `plan` and `up` check it. |
| F5 BIG-IP Marketplace subscription | Subscribe once, signed in to the account CloudShell uses: [**F5 BIG-IP Virtual Edition - GOOD (PAYG, 25Mbps)**](https://aws.amazon.com/marketplace/pp/prodview-lphsy6izllsmq) > View purchase options > Subscribe. The demo needs only LTM, so GOOD is enough; BETTER, BEST and other throughputs work too. BYOL listings do not: they need a license key from F5 | One time per account. Do not click Launch there; `up` launches it. `plan`/`up` test-launch (`--dry-run`) the newest 17.5.1+ image of every F5 pay-as-you-go product and use the first your subscription can launch. To force an image: Marketplace > your subscription > Continue to configuration > copy the AMI ID, then `PQC_BIGIP_AMI=ami-... ./aws/aap-pqc-lab.sh up`. |
| Red Hat registry service account | https://access.redhat.com/terms-based-registry/ > New Service Account | Username looks like `1234567\|aap-pqc`, plus a long token. |
| AAP 2.7 containerized setup (online) | https://access.redhat.com/downloads/content/480/ > **Ansible Automation Platform 2.7 Containerized Setup** | A few MB. Not the "bundle" (gigabytes; CloudShell has 1 GB). |
| AAP subscription (optional manifest) | **Either** a manifest: https://access.redhat.com/management/subscription_allocations > your allocation > **Subscriptions tab > Add Subscriptions** > an Ansible Automation Platform subscription > Export Manifest (the console.redhat.com Manifests page cannot add subscriptions). **Or** no manifest: press Enter at `init`'s manifest question and activate AAP after the install in its own subscription screen, with a Red Hat service account or your Red Hat username and password. No manifest rights needed. | A manifest with no subscription in it is still a valid `.zip`, and AAP refuses it at the end of the install; `init`, `plan` and `up` catch it first. |
| Your laptop's public IP | open https://checkip.amazonaws.com on the laptop | For the AAP UI, the reports and RDP in your browser. |
| This repository on GitHub, public | step 1 | AAP syncs the project from GitHub. |

## 1. Put the repository on GitHub (once)

From the folder with these files on your laptop:

```bash
cd AAP-PQC
git init -b main && git add -A && git commit -m "AAP-PQC lab"
git remote add origin https://github.com/mshaqi/AAP-PQC.git
git push -u origin main
```

Make the repository public (GitHub > Settings > General > Danger Zone > Change visibility), or AAP cannot
sync it without a credential. `up` checks this and stops early if it cannot read the repository.
Nothing secret is in the repository: passwords and keys are generated in CloudShell and stored as AAP
credentials.

## 2. Open CloudShell and upload two files

1. AWS console > choose the region (top right) > CloudShell icon (or https://console.aws.amazon.com/cloudshell).
2. **Actions > Upload file**: the setup tarball `ansible-automation-platform-containerized-setup-2.7-*.tar.gz`.
3. **Actions > Upload file**: the manifest `.zip`, if you have one (optional: see the subscription row above).

Both land in your CloudShell home folder, where `init` finds them.

## 3. Get the lab and initialize it

```bash
git clone https://github.com/mshaqi/AAP-PQC.git
cd AAP-PQC
./aws/aap-pqc-lab.sh init
```

`init` asks four things and checks each one:

1. registry service account (tested against Red Hat's registry token service, the same check `podman login registry.redhat.io` makes),
2. the setup tarball (must contain `inventory-growth`),
3. the manifest, optional: it must hold an active Ansible Automation Platform subscription, checked the way AAP's license step checks it (it names the subscription and its end date). Press Enter for no manifest; `up` then installs AAP, stops once with **ACTION NEEDED** and the steps to activate it in the AAP UI, and continues when you run it again,
4. your laptop IP (Enter to skip; set it later with `./aws/aap-pqc-lab.sh myip <ip>`),

then optionally a Red Hat Trusted Profile Analyzer API you run yourself (most people answer **N** and
upload CBOMs by hand in console.redhat.com). It generates the lab passwords and keeps everything in
`~/.aap-pqc-lab/aap-pqc-lab-<region>/` (mode 600). It also prints your AWS account number: you need it
for the green image.

## 4. Check, then build

```bash
./aws/aap-pqc-lab.sh plan      # 1 minute, creates nothing: AWS access, GitHub repo, AMIs, instance types, F5 subscription, vCPU quota
./aws/aap-pqc-lab.sh up
```

Run `plan` until it ends with `plan complete: nothing was created`; every stop it can hit tells you the fix.
`plan` test-launches every lab machine type with `--dry-run` (nothing starts), so a sandbox account that
blocks an instance type or has no default VPC is caught here, not halfway through the build.

**The F5 license must be in the account CloudShell uses.** The first `OK AWS identity` line shows that
account. A license shared from another account, or seen while signed in to another account, does not count.
No F5 in this account? Build everything else now with `PQC_SKIP_BIGIP=1 ./aws/aap-pqc-lab.sh up`; once the
account can launch F5, add it to the running lab:

```bash
./aws/aap-pqc-lab.sh plan      # must show an F5 BIG-IP image and "plan complete"; creates nothing
./aws/aap-pqc-lab.sh up        # adds only the BIG-IP, then puts every target back in its "before" state
./aws/aap-pqc-lab.sh run rhel  # first: the app server behind the BIG-IP must offer ML-KEM
./aws/aap-pqc-lab.sh run network
```

The other machines are not rebuilt. It needs 4 more vCPUs (16 in total) and adds the BIG-IP's hourly cost.

What happens, in order:

| Step | Time | What you see |
|---|---|---|
| checks (the same as `plan`): GitHub repository readable, AMIs found (RHEL 10.3, Windows Server 2025, a BIG-IP 17.5.1+ image your F5 subscription can launch), vCPU quota, key pair | 1 min | `OK` lines |
| CloudFormation: VPC, security groups (only your CloudShell IP and laptop IP), 5 or 6 instances, 2 Elastic IPs | 5 min | `stack aap-pqc-lab: CREATE_COMPLETE` |
| first boot of every machine (RHEL waits for its Red Hat repositories, see below); WinRM on Windows; BIG-IP iControl REST on 8443, its admin password set once (pay-as-you-go images start with the instance ID; SSH + tmsh as the fallback), then licensing and provisioning (`sys ready`) | 5-15 min | one `OK` per machine |
| AAP 2.7 containerized install (growth topology) on the AAP host | 25-40 min | a progress line every minute |
| configuration as code in the supported EE, then the `PQC \| Lab \| Bootstrap` workflow: reachability, tools server (report site, lab CAs, CBOMkit-theia, SonarQube with the Sonar cryptography plugin and rules), every platform put in its "before" state | 15-25 min | task names, then `bootstrap workflow successful` |
| `check` (15 rows) and the URLs | 1 min | `RESULT: READY` |

**RHEL repositories on first boot:** RHEL 10.1+ images on AWS turn their RHUI repositories off at first
boot and register to Red Hat's CDN instead (outbound HTTPS to subscription.rhsm.redhat.com and
cdn.redhat.com; the lab subnet has it). The first-boot script waits up to 5 minutes for BaseOS/AppStream
and runs `rhui-reenable` if registration cannot finish ([Red Hat KB 7134382](https://access.redhat.com/node/7134382)).

**If CloudShell times out or you close the tab:** open CloudShell again, `cd AAP-PQC`, run
`./aws/aap-pqc-lab.sh up` again. The AAP installer keeps running on the AAP host; `up` picks up where it
was (existing stack kept, installer polled, configuration re-applied). Every step is safe to rerun.

## 5. Open the lab in your browser

```bash
./aws/aap-pqc-lab.sh urls
./aws/aap-pqc-lab.sh secrets     # AAP admin, BIG-IP admin, Windows, SonarQube passwords
```

- **AAP**: `https://<AAP IP>/`, user `admin`. Accept the self-signed certificate.
- **Reports**: `https://<tools IP>/reports/` (the report site negotiates hybrid ML-KEM with current browsers).
- **SonarQube**: `https://<tools IP>/sonar/`.
- **BIG-IP**: GUI `https://<BIG-IP IP>:8443/`, user `admin`; the demo site (TLS 1.3 virtual server) `https://<BIG-IP IP>/`.
- **Windows**: RDP to `<Windows IP>`, user `ansible`.

Your browser can reach these only from the laptop IP you gave (`myip` changes it).

## 6. Add the FIPS + PIV green image (optional)

Build it in Red Hat Image Builder ([GREEN-IMAGE.md](GREEN-IMAGE.md)), share it with your AWS account, then:

```bash
./aws/aap-pqc-lab.sh green-ami ami-0123456789abcdef0   # copies it into your account (Image Builder shares expire after 14 days)
./aws/aap-pqc-lab.sh up                                 # adds fips-piv, enables it in AAP, prepares it (PIV, FIPS:NO-PQ)
```

## 7. Validate

```bash
./aws/aap-pqc-lab.sh check
./aws/aap-pqc-lab.sh run reach    # the AAP job "PQC | Lab | 0 Reachability": SSH, WinRM, BIG-IP REST
```

## 8. Run the demo

In AAP: **Automation Execution > Templates > `PQC | E2E | RHEL` > Launch**, answer the survey
(scanner `all`, mode `apply`). Then `PQC | E2E | Windows`, `PQC | E2E | Network`, `PQC | E2E | RHEL FIPS+PIV`.
Or from CloudShell:

```bash
./aws/aap-pqc-lab.sh run rhel
./aws/aap-pqc-lab.sh run windows
./aws/aap-pqc-lab.sh run network
./aws/aap-pqc-lab.sh run fips '{"pqc_scanner": "native"}'
```

Run `rhel` before `network`: the network report reaches 100% only when the app server behind the BIG-IP
offers ML-KEM too. Without it the clients' side is fixed and the BIG-IP to app server hop stays open (83%).

Each run ends with the report URL. The talk track is in [DEMO-SCRIPT.md](DEMO-SCRIPT.md).

Every workflow first resets its own platform to the old state, so each run goes from before to after, even twice in a row.
To see a machine as it is now, answer `false` to *Start from the old (non-PQC) state?*, or
`./aws/aap-pqc-lab.sh run rhel '{"pqc_start_fresh": "false"}'`. Check mode never resets or changes a machine. To put every
machine back at once: `./aws/aap-pqc-lab.sh run reset` (job template `PQC | Lab | 9 Reset to before`).

## 9. Day 2

| Need | Command |
|---|---|
| Stop paying for compute | `./aws/aap-pqc-lab.sh stop` (disks and the AAP/tools IPs are kept) |
| Start again | `./aws/aap-pqc-lab.sh start`, then `check` |
| Changed `casc/vars` and pushed | `./aws/aap-pqc-lab.sh casc` |
| Changed playbooks and pushed | nothing: the project syncs on every launch |
| New CloudShell IP | any command updates the security group by itself |
| Log in to a machine | `./aws/aap-pqc-lab.sh ssh aap` (or `tools`, `rhel10`, `fips`) |
| Installer log | `./aws/aap-pqc-lab.sh ssh aap`, then `less ~/pqc/install.log` |

## 10. Delete everything

```bash
./aws/aap-pqc-lab.sh clean
```

Lists what the lab created in the region (stack, instances, key pair, copied green image and its
snapshot, local lab folder), asks you to type `clean`, deletes it, then re-queries AWS and prints
`RESULT: CLEAN`. Your Image Builder image and the uploaded setup files are not touched.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `AAP cannot read https://github.com/...` | repository private or not pushed | step 1 |
| `has no active F5 BIG-IP pay-as-you-go subscription` | every F5 pay-as-you-go product was tested and AWS wants a subscription for each. The message lists the F5 licenses AWS has for this account (a BYOL or expired one does not help) | subscribe to the listing it names, in the account it names; if AWS refuses, the account owner has to allow `aws-marketplace:Subscribe`. Or build the rest: `PQC_SKIP_BIGIP=1 ./aws/aap-pqc-lab.sh up` |
| `this account cannot launch every lab machine` | an organization policy (SCP) blocks an instance type, or the type is not offered | pick another type: `PQC_AAP_TYPE`, `PQC_TOOLS_TYPE`, `PQC_TARGET_TYPE`, `PQC_WINDOWS_TYPE` (e.g. `PQC_AAP_TYPE=m6i.2xlarge`), `plan` again |
| `ERROR: stopped at line N (...)` | an unexpected failure | paste that line; the script never stops silently |
| `no RHEL 10.3 pay-as-you-go AMI` | region without it yet | other region, or `PQC_RHEL_AMI=ami-... ./aws/aap-pqc-lab.sh up` |
| `EC2 quota ... is N vCPUs` | account vCPU quota below what the lab needs | Service Quotas > Amazon EC2 > Running On-Demand Standard instances > Request increase (32), `plan` again |
| `could not dry-run the BIG-IP here` | your role cannot dry-run `ec2:RunInstances` | the first candidate image is used; if the stack fails on the BIG-IP, set `PQC_BIGIP_AMI` from your Marketplace subscription |
| `registry.redhat.io refused the service account` | wrong username or token, or the token was regenerated | copy both again from the registry service account page, `init` again |
| first boot never finishes on a RHEL host | no Red Hat repositories (CDN registration and RHUI both failed) | `ssh rhel10` (or `aap`/`tools`), `sudo cat /var/log/cloud-init-output.log`, `sudo dnf repolist` |
| stack `ROLLBACK_COMPLETE` (often vCPU quota) | the reason is printed | raise the quota (Service Quotas > EC2 > Running On-Demand Standard instances), `up` again |
| installer fails | the last 25 log lines are printed | usually registry login or memory; fix, `up` again (safe to rerun) |
| `Invalid manifest: manifest contains no subscriptions` (installer, task *Add Automation Controller subscription*) | the manifest was exported before an AAP subscription was added to it | add the subscription on the Subscription Allocations page, export again, `init` (it asks for the new file), `up` again. Or skip the manifest: `PQC_AAP_MANIFEST=none ./aws/aap-pqc-lab.sh init`, then `up` and activate in the AAP UI |
| Every job, even the project sync, fails at once with `Error: invalid config provided: invalid network "slirp4netns"` | the AAP installer writes `DEFAULT_CONTAINER_RUN_OPTIONS = ["--network", "slirp4netns:enable_ipv6=true", ...]` into `~/aap/controller/etc/settings.py`; podman 6 on RHEL 10.3 has no slirp4netns. A setting in that file overrides the API and the UI | `up` and `casc` replace the slirp4netns pair there with `--network pasta` (the SELinux option stays, the original is kept as `settings.py.pqc-orig`), restart the controller task and web containers, and the configuration checks it before the first project sync. `check` shows it as *Job container network* |
| AAP configuration fails (`AAP configuration did not complete`) | the error is printed in full under `fatal:`; full log on the AAP host in `~/pqc/casc.log` | fix the cause, then `./aws/aap-pqc-lab.sh casc` (safe to rerun), then `./aws/aap-pqc-lab.sh run bootstrap` |
| `the bootstrap workflow ended 'failed'` | the errors of the failed job are printed above that line | fix the cause, then `./aws/aap-pqc-lab.sh run bootstrap` |
| `ACTION NEEDED: AAP is installed and needs its subscription` | no manifest was given | follow the three printed steps (AAP UI > subscription screen > Service Account tab), then run the same command again |
| Subscription screen finds no subscription | the login or service account cannot see an AAP subscription in its Red Hat org | use a login that can, a service account added to a group with subscription access, or upload a manifest in the Subscription manifest tab |
| Windows WinRM does not answer | first boot of Windows takes 10+ minutes | wait, `up` again |
| bootstrap workflow failed | open it in AAP > Automation Execution > Jobs | fix, then `./aws/aap-pqc-lab.sh run bootstrap` |
| SonarQube job step fails | newest plugin and newest Community Build out of step (plugin 1.8.0 needs SonarQube 26.1+) | set `pqc_sonar_image` to a pinned tag in `playbooks/group_vars/all.yml`, push, `run bootstrap` |
| `could not set the BIG-IP admin password` | first boot not finished, or neither the instance-ID password nor SSH as admin worked | EC2 > aap-pqc-bigip > Get system log; `./aws/aap-pqc-lab.sh ssh bigip` then `modify auth user admin password <the one secrets shows>`; `up` again |
| BIG-IP preflight: not ready | pay-as-you-go licensing still running after first boot | wait 5 minutes, rerun the job |
| Network proof `server-side` is WARN | the app server (rhel10) still has `DEFAULT:NO-PQ` | run `PQC | E2E | RHEL` first, then the network workflow again |
| The report starts at 100% | the machine was already fixed and the workflow did not reset it: check mode, `pqc_start_fresh=false`, or AAP still has the workflows of an older kit | `./aws/aap-pqc-lab.sh casc` once after you push a new kit, then run again |
| F5 report: *Application traffic* not ready, `HTTP 000` | a virtual server on 0.0.0.0 starts with address translation off (F5 bug ID 639049), so requests never reach the app server | fixed in this kit: `run network` repairs it. If it stays, open the job `PQC \| Lab \| 9 Reset to before`: it prints what the BIG-IP itself gets from the app server |
| `fips-piv` FIPS mode OFF | image built without **Enable FIPS mode** | rebuild the image ([GREEN-IMAGE.md](GREEN-IMAGE.md)) |
