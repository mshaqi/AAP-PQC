#!/usr/bin/env python3
"""Generate casc/vars/30_job_templates.yml and casc/vars/40_workflows.yml.

The output uses the variable names of the Red Hat CoP infra.aap_configuration collection
(controller_templates, controller_workflows), so the same data works with
casc/configure.yml (ansible.controller modules) or infra.aap_configuration.dispatch.
Run: python3 tools/gen_casc.py   (the tests check the committed files are up to date)
"""
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "casc", "vars")

ORG = "Default"
PROJECT = "AAP-PQC"
INVENTORY = "PQC Lab"
EE = "PQC Lab - EE supported (AAP 2.7)"
CRED_SSH = "PQC Lab - Linux SSH"
CRED_SECRETS = "PQC Lab - Lab Secrets"
CRED_WIN = "PQC Lab - Windows"
CRED_BIGIP = "PQC Lab - BIG-IP API"
CRED_TPA = "PQC Lab - TPA"

PLATFORMS = [
    # key, label, extra credentials, scanner choices
    ("rhel", "RHEL", [], ["native", "cbomkit", "sonar", "all"]),
    ("fips", "RHEL FIPS+PIV", [], ["native", "cbomkit", "sonar", "all"]),
    ("windows", "Windows", [CRED_WIN], ["native", "cbomkit"]),
    ("network", "Network", [CRED_BIGIP], ["native", "cbomkit"]),
]
PHASES = [
    ("1 Preflight", "pqc_10_preflight.yml", "Reachability, versions and PQC capability"),
    ("2 Discover", "pqc_20_discover.yml", "Agentless crypto inventory and CycloneDX 1.6 CBOM (before)"),
    ("3 Scan", "pqc_30_scan.yml", "AAP-native active scan plus optional external scanners"),
    ("4 Remediate", "pqc_40_remediate.yml", "Apply (or plan) the PQC changes"),
    ("5 Verify", "pqc_50_verify.yml", "Prove it from the outside, CBOM after"),
    ("6 Report", "pqc_60_report.yml", "Report with FIPS 140-3 panel, merged CBOMs, signed evidence"),
]


def q(var, name, desc, qtype, choices=None, default=None, required=True):
    item = {"question_name": name, "question_description": desc, "required": required,
            "type": qtype, "variable": var}
    if choices is not None:
        item["choices"] = choices
    if default is not None:
        item["default"] = default
    return item


def survey(name, questions):
    return {"name": name, "description": "", "spec": questions}


Q_ORG = q("pqc_org_name", "Organization name on the report", "Shown in report titles and certificates.", "text", default="Agency")
Q_PROFILE = q("pqc_profile", "Profile", "nist = ML-KEM-768 / ML-DSA-65, cnsa2 = ML-DSA-87 identity and CNSA 2.0 gate", "multiplechoice", ["nist", "cnsa2"], "nist")
Q_MODE = q("pqc_remediation_mode", "Remediation mode", "apply = change the systems, check = only show the plan", "multiplechoice", ["apply", "check"], "apply")
Q_FRESH = q("pqc_start_fresh", "Start from the old (non-PQC) state?", "true = reset the lab machine first, so every run goes from before to after. Ignored in check mode.", "multiplechoice", ["true", "false"], "true")
Q_TPA = q("pqc_tpa_upload", "Upload CBOMs to Red Hat Trusted Profile Analyzer?", "Needs the PQC Lab - TPA credential; otherwise the job prints manual upload steps.", "multiplechoice", ["false", "true"], "false")
Q_FIPS_ONLY = q("pqc_fips_enforce_hybrid_only", "FIPS host: accept ONLY hybrid PQ key exchange?", "Custom subpolicy; refused when AAP itself cannot negotiate a FIPS hybrid.", "multiplechoice", ["false", "true"], "false")
Q_STRICT = q("pqc_verify_strict", "Fail the job when a proof fails?", "Off by default so the report always gets written.", "multiplechoice", ["false", "true"], "false")


def q_scanner(choices):
    return q("pqc_scanner", "Scanner", "native = AAP only; cbomkit = + CBOMkit-theia; sonar = + Sonar cryptography; all = everything", "multiplechoice", choices, choices[-1])


def credentials(extra, phase_file):
    creds = [CRED_SSH, CRED_SECRETS] + extra
    if phase_file == "pqc_60_report.yml":
        creds.append(CRED_TPA)
    return creds


def template(name, playbook, desc, creds, extra_vars=None, srv=None):
    t = {"name": name, "description": desc, "organization": ORG, "project": PROJECT, "inventory": INVENTORY,
         "playbook": "playbooks/" + playbook, "execution_environment": EE, "credentials": creds,
         "job_type": "run", "verbosity": 0, "allow_simultaneous": False, "ask_variables_on_launch": False,
         "extra_vars": extra_vars or {}}
    if srv:
        t["survey_enabled"] = True
        t["survey_spec"] = srv
    else:
        t["survey_enabled"] = False
    return t


def job_templates():
    out = []
    lab = [
        ("PQC | Lab | 0 Reachability", "lab_00_reachability.yml", "Can AAP reach every machine and the BIG-IP?", [CRED_WIN, CRED_BIGIP]),
        ("PQC | Lab | 1 Setup tools server", "lab_10_setup_tools.yml", "Report site, lab CAs, CBOMkit-theia, SonarQube + Sonar cryptography", []),
        ("PQC | Lab | 2 Prepare targets", "lab_20_prepare_targets.yml", "Put every platform into the demo's before state", [CRED_WIN, CRED_BIGIP]),
        ("PQC | Lab | 9 Reset to before", "lab_90_reset.yml", "Back to the before state for the next audience", [CRED_WIN, CRED_BIGIP]),
    ]
    for name, pb, desc, extra in lab:
        srv = None
        if pb in ("lab_20_prepare_targets.yml", "lab_90_reset.yml"):
            srv = survey(name, [Q_ORG, q("pqc_prepare", "Which platform", "all or one platform", "multiplechoice",
                                         ["all", "rhel", "fips", "windows", "network"], "all")])
        out.append(template(name, pb, desc, [CRED_SSH, CRED_SECRETS] + extra, srv=srv))
    for key, label, extra, scanners in PLATFORMS:
        for phase, pb, desc in PHASES:
            name = "PQC | %s | %s" % (label, phase)
            srv = None
            if pb == "pqc_30_scan.yml":
                srv = survey(name, [q_scanner(scanners)])
            elif pb == "pqc_40_remediate.yml":
                qs = [Q_MODE, Q_PROFILE] + ([Q_FIPS_ONLY] if key == "fips" else [])
                srv = survey(name, qs)
            elif pb == "pqc_60_report.yml":
                srv = survey(name, [Q_ORG, Q_TPA])
            out.append(template(name, pb, "%s: %s" % (label, desc), credentials(extra, pb), {"pqc_platform": key}, srv))
    return out


def node(identifier, jt, success=None, always=None):
    n = {"identifier": identifier,
         "unified_job_template": {"name": jt, "type": "job_template", "organization": {"name": ORG}},
         "related": {"success_nodes": [{"identifier": s} for s in success or []],
                     "always_nodes": [{"identifier": a} for a in always or []]}}
    return n


def workflows():
    out = []
    out.append({
        "name": "PQC | Lab | Bootstrap", "organization": ORG, "inventory": INVENTORY,
        "description": "Reachability -> tools server -> targets in the before state (run once after the build)",
        "survey_enabled": False, "allow_simultaneous": False, "destroy_current_nodes": True,
        "workflow_nodes": [
            node("reach", "PQC | Lab | 0 Reachability", success=["tools"]),
            node("tools", "PQC | Lab | 1 Setup tools server", success=["prepare"]),
            node("prepare", "PQC | Lab | 2 Prepare targets"),
        ]})
    for key, label, extra, scanners in PLATFORMS:
        name = "PQC | E2E | %s" % label
        qs = [Q_ORG, Q_FRESH, q_scanner(scanners), Q_MODE, Q_PROFILE] + ([Q_FIPS_ONLY] if key == "fips" else []) + [Q_TPA, Q_STRICT]
        p = "PQC | %s | " % label
        out.append({
            "name": name, "organization": ORG, "inventory": INVENTORY,
            "description": "%s end to end: reset to the old state, preflight, discover, scan, remediate, verify, report + CBOM" % label,
            "extra_vars": {"pqc_prepare": key},
            "survey_enabled": True, "survey_spec": survey(name, qs), "allow_simultaneous": False,
            "destroy_current_nodes": True,
            "workflow_nodes": [
                node("fresh", "PQC | Lab | 9 Reset to before", success=["preflight"]),
                node("preflight", p + "1 Preflight", success=["discover"]),
                node("discover", p + "2 Discover", success=["scan"]),
                node("scan", p + "3 Scan", success=["remediate"]),
                node("remediate", p + "4 Remediate", success=["verify"]),
                node("verify", p + "5 Verify", always=["report"]),
                node("report", p + "6 Report"),
            ]})
    return out


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True

    def increase_indent(self, flow=False, indentless=False):  # indent lists under their key (yamllint default)
        return super().increase_indent(flow, False)


def dump(path, key, data, header):
    with open(path, "w") as fh:
        fh.write(header)
        yaml.dump({key: data}, fh, Dumper=_NoAliasDumper, sort_keys=False, width=140, default_flow_style=False)


def main():
    hdr = "---\n# GENERATED by tools/gen_casc.py - edit the generator, then run it again.\n"
    dump(os.path.join(OUT, "30_job_templates.yml"), "controller_templates", job_templates(), hdr)
    dump(os.path.join(OUT, "40_workflows.yml"), "controller_workflows", workflows(), hdr)
    print("wrote %d job templates and %d workflows" % (len(job_templates()), len(workflows())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
