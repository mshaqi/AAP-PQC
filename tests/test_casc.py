#!/usr/bin/env python3
"""Checks the AAP configuration as code without an AAP:

  * casc/vars/30_job_templates.yml and 40_workflows.yml match tools/gen_casc.py
  * every task in casc/configure.yml only passes options the module accepts
    (argspecs from the awx.awx collection, which ships the same modules as ansible.controller)
  * every reference resolves: credentials, credential types, project, inventory, EE, playbooks,
    workflow nodes -> job templates, success/always links -> node identifiers
  * surveys are valid AWX survey specs (types, choices, defaults among the choices, unique variables)
  * credential type injectors only use declared fields; the env vars they inject are the ones the
    playbooks and inventory read
  python3 tests/test_casc.py
"""
import glob
import os
import re
import subprocess
import sys

import yaml

# casc/vars mark literal AAP templates with !unsafe (Ansible passes them through untemplated)
yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def load(rel):
    with open(os.path.join(REPO, rel)) as fh:
        return yaml.safe_load(fh)


def awx_modules_dir():
    import ansible_collections  # the ansible community package ships awx.awx (same modules as ansible.controller)
    for base in list(ansible_collections.__path__):
        d = os.path.join(base, "awx", "awx", "plugins", "modules")
        if os.path.isdir(d):
            return d
    raise SystemExit("awx.awx not found: pip install ansible")


def module_options(name):
    src = open(os.path.join(awx_modules_dir(), name + ".py")).read()
    doc = yaml.safe_load(re.search(r"DOCUMENTATION = r?'''(.*?)'''", src, re.S).group(1))
    opts = set(doc.get("options", {}))
    for frag in doc.get("extends_documentation_fragment", []) or []:
        if "auth" in frag:
            opts |= {"controller_host", "controller_username", "controller_password", "controller_oauthtoken",
                     "validate_certs", "request_timeout", "controller_config_file", "aap_token"}
    return opts, doc


def w_platforms(w, jts):
    """The platforms the nodes of a workflow work on (its first node, the reset, takes it from the workflow)."""
    return {jts[n["unified_job_template"]["name"]]["extra_vars"]["pqc_platform"] for n in w["workflow_nodes"] if " | Lab | " not in n["unified_job_template"]["name"]}


def main():
    print("[casc] generated files are current")
    before = {p: open(p).read() for p in glob.glob(os.path.join(REPO, "casc/vars/[34]0_*.yml"))}
    subprocess.run([sys.executable, os.path.join(REPO, "tools/gen_casc.py")], check=True, capture_output=True)
    after = {p: open(p).read() for p in before}
    check(before == after, "casc/vars/30_job_templates.yml and 40_workflows.yml equal tools/gen_casc.py output")

    v = {}
    for f in sorted(glob.glob(os.path.join(REPO, "casc/vars/*.yml"))):
        v.update(yaml.safe_load(open(f)))
    play = load("casc/configure.yml")[0]

    print("[casc] module options (awx.awx argspec)")
    for t in play["tasks"]:
        mod = next((k for k in t if k.startswith("ansible.controller.")), None)
        if not mod:
            continue
        name = mod.split(".")[-1]
        opts, _ = module_options(name)
        bad = sorted(set(t[mod]) - opts)
        check(not bad, "%-28s %s" % (name, ("unknown options " + ", ".join(bad)) if bad else "all options exist"))
    _, wdoc = module_options("workflow_job_template")
    node_keys = set(wdoc["options"]["workflow_nodes"]["suboptions"])
    ujt_keys = set(wdoc["options"]["workflow_nodes"]["suboptions"]["unified_job_template"]["suboptions"])
    rel_keys = set(wdoc["options"]["workflow_nodes"]["suboptions"]["related"]["suboptions"])

    print("[casc] references")
    ctypes = {c["name"] for c in v["controller_credential_types"]}
    builtin_types = {"Machine", "Ansible Galaxy/Automation Hub API Token", "Container Registry"}
    for c in v["controller_credentials"]:
        check(c["credential_type"] in ctypes | builtin_types, "credential %s -> type %s" % (c["name"], c["credential_type"]))
    creds = {c["name"] for c in v["controller_credentials"]}
    for o in v["controller_organizations"]:
        check(set(o["galaxy_credentials"]) <= creds, "organization %s galaxy credentials exist" % o["name"])
    ees = {e["name"] for e in v["controller_execution_environments"]}
    for e in v["controller_execution_environments"]:
        check(e["credential"] in creds, "EE %s pull credential exists" % e["name"])
        check(e["image"].startswith("registry.redhat.io/ansible-automation-platform-27/"), "EE image is the AAP 2.7 supported EE")
    projects = {p["name"] for p in v["controller_projects"]}
    invs = {i["name"] for i in v["controller_inventories"]}
    hosts = {h["name"] for h in v["controller_hosts"]}
    for g in v["controller_groups"]:
        check(set(g["hosts"]) <= hosts and g["inventory"] in invs, "group %s -> hosts %s" % (g["name"], g["hosts"]))
    groups_used = set()
    for pb in glob.glob(os.path.join(REPO, "playbooks/*.yml")):
        for p in yaml.safe_load(open(pb)):
            groups_used |= set(re.findall(r"'(rhel_targets|fips_piv|windows|f5_bigip|tools|bigip_backends)'", str(p.get("hosts", ""))))
            if p.get("hosts") in ("tools", "f5_bigip", "bigip_backends", "rhel_targets", "fips_piv", "windows", "all", "localhost"):
                groups_used.add(p["hosts"])
    for tf in glob.glob(os.path.join(REPO, "playbooks/**/*.yml"), recursive=True) + [os.path.join(REPO, "playbooks/group_vars/all.yml")]:
        groups_used |= set(re.findall(r"groups\[\'(\w+)\'\]", open(tf).read()))
    groups = {g["name"] for g in v["controller_groups"]}
    check((groups_used - {"all", "localhost"}) <= groups, "every host group the playbooks target exists: %s" % sorted(groups_used))

    jts = {}
    for t in v["controller_templates"]:
        jts[t["name"]] = t
        okp = os.path.isfile(os.path.join(REPO, t["playbook"]))
        okr = t["project"] in projects and t["inventory"] in invs and t["execution_environment"] in ees
        okc = set(t["credentials"]) <= creds
        machine = [c for c in t["credentials"] if next(x for x in v["controller_credentials"] if x["name"] == c)["credential_type"] == "Machine"]
        kinds = [next(x for x in v["controller_credentials"] if x["name"] == c)["credential_type"] for c in t["credentials"]]
        check(okp and okr and okc and len(machine) == 1 and len(kinds) == len(set(kinds)),
              "JT %-34s playbook, project, inventory, EE, credentials (1 Machine, no duplicate types)" % t["name"])
    check(len(jts) == 28, "28 job templates (4 lab + 4 platforms x 6 phases): %d" % len(jts))

    for w in v["controller_workflows"]:
        ids = {n["identifier"] for n in w["workflow_nodes"]}
        good = True
        for n in w["workflow_nodes"]:
            good &= set(n) <= node_keys and set(n["unified_job_template"]) <= ujt_keys and set(n["related"]) <= rel_keys
            good &= n["unified_job_template"]["name"] in jts
            for kind in ("success_nodes", "failure_nodes", "always_nodes"):
                good &= all(x["identifier"] in ids for x in n["related"].get(kind, []))
        roots = ids - {x["identifier"] for n in w["workflow_nodes"] for k in n["related"].values() for x in k}
        check(good and len(roots) == 1, "workflow %-28s nodes -> job templates, links -> identifiers, one start node" % w["name"])
        if "E2E" in w["name"]:
            order = [n["unified_job_template"]["name"].split(" | ")[-1] for n in w["workflow_nodes"]]
            check(order.pop(0) == "9 Reset to before" and w["workflow_nodes"][0]["identifier"] in roots
                  and w["extra_vars"]["pqc_prepare"] in w_platforms(w, jts), "workflow %s first resets its own platform (%s)" % (w["name"], w["extra_vars"]))
            check(order == ["1 Preflight", "2 Discover", "3 Scan", "4 Remediate", "5 Verify", "6 Report"],
                  "workflow %s runs preflight, discover, scan, remediate, verify, report" % w["name"])
            ver = next(n for n in w["workflow_nodes"] if n["identifier"] == "verify")
            check([x["identifier"] for x in ver["related"]["always_nodes"]] == ["report"],
                  "workflow %s writes the report even when verify fails" % w["name"])
            plat = w_platforms(w, jts)
            check(len(plat) == 1, "workflow %s: every node targets one platform %s" % (w["name"], plat))
    gv = open(os.path.join(REPO, "playbooks", "group_vars", "all.yml")).read()
    check(v["controller_inventories"][0]["variables"].get("pqc_lab_inventory") is True and not re.search(r"^pqc_lab_inventory:", gv, re.M),
          "the lab inventory allows the automatic reset, and group_vars does not override it")
    check(len(v["controller_workflows"]) == 5, "5 workflows (bootstrap + 4 end-to-end)")

    print("[casc] surveys")
    for obj in list(jts.values()) + v["controller_workflows"]:
        if not obj.get("survey_enabled"):
            continue
        spec = obj["survey_spec"]["spec"]
        names = [q["variable"] for q in spec]
        good = len(names) == len(set(names)) and bool(obj["survey_spec"]["name"])
        for q in spec:
            good &= q["type"] in ("text", "textarea", "password", "integer", "float", "multiplechoice", "multiselect")
            good &= set(q) >= {"question_name", "variable", "type", "required"}
            if q["type"] == "multiplechoice":
                good &= isinstance(q["choices"], list) and q.get("default") in q["choices"]
        check(bool(good), "survey on %-34s %s" % (obj["name"], names))
    gv = load("playbooks/group_vars/all.yml")
    survey_vars = {q["variable"] for o in list(jts.values()) + v["controller_workflows"] if o.get("survey_enabled") for q in o["survey_spec"]["spec"]}
    check(survey_vars <= set(gv) | {"pqc_prepare", "pqc_verify_strict"}, "every survey variable is a playbook variable: %s" % sorted(survey_vars))
    for name in ("pqc_tpa_upload", "pqc_fips_enforce_hybrid_only", "pqc_verify_strict"):
        used = subprocess.run(["grep", "-rhoE", name + r"( \| default\([^)]*\))? \| bool", os.path.join(REPO, "playbooks")],
                              capture_output=True, text=True).stdout
        check(bool(used.strip()), "survey answer %s ('true'/'false' strings) is read with | bool" % name)
    scan_choices = {tuple(q["choices"]) for o in jts.values() if o.get("survey_enabled") for q in o["survey_spec"]["spec"] if q["variable"] == "pqc_scanner"}
    scan_tasks = open(os.path.join(REPO, "playbooks/pqc_30_scan.yml")).read()
    check(all(c in scan_tasks for ch in scan_choices for c in ch), "pqc_30_scan.yml handles every scanner choice %s" % sorted(scan_choices))

    print("[casc] credential types and environment variables")
    env_injected = set()
    for ct in v["controller_credential_types"]:
        fields = {f["id"] for f in ct["inputs"]["fields"]}
        used = set()
        for val in ct["injectors"]["env"].values():
            used |= set(re.findall(r"\{\{ '\{\{' \}\} (\w+)", val))
        env_injected |= set(ct["injectors"]["env"])
        check(used <= fields and set(ct["inputs"].get("required", [])) <= fields,
              "credential type %s injects only declared fields %s" % (ct["name"], sorted(used)))
    env_read = set()
    for f in glob.glob(os.path.join(REPO, "playbooks/**/*.yml"), recursive=True) + glob.glob(os.path.join(REPO, "casc/vars/*.yml")):
        env_read |= set(re.findall(r"lookup\('ansible\.builtin\.env', '(PQC_\w+)'\)", open(f).read()))
    check(env_read <= env_injected, "every PQC_* env var the content reads is injected: missing %s" % sorted(env_read - env_injected))
    check(env_injected <= env_read, "every injected env var is used: unused %s" % sorted(env_injected - env_read))

    print("[casc] secrets never in the repository")
    secret_keys = set()
    for c in v["controller_credentials"]:
        for val in c["inputs"].values():
            secret_keys |= set(re.findall(r"\{\{ (pqc_secret_\w+)", str(val)))
    script = open(os.path.join(REPO, "aws/aap-pqc-lab.sh")).read()
    check(all('"%s"' % k in script for k in secret_keys), "aap-pqc-lab.sh writes every pqc_secret_* the credentials use: %s" % sorted(secret_keys))
    tracked = subprocess.run(["grep", "-rlE", "BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY", REPO, "--exclude-dir=.git", "--exclude-dir=tests"],
                             capture_output=True, text=True).stdout.split()
    check(not tracked, "no private keys in the repository %s" % tracked)
    gi = open(os.path.join(REPO, ".gitignore")).read() if os.path.exists(os.path.join(REPO, ".gitignore")) else ""
    check("casc/secrets.yml" in gi, ".gitignore excludes casc/secrets.yml")

    print("\n%s" % ("ALL CHECKS PASSED" if not FAILS else "%d FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
