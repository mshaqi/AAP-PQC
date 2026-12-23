#!/usr/bin/env python3
"""Runs casc/configure.yml with the REAL ansible.controller modules against tests/mock_controller.py,
the way aap-casc.sh runs it on the AAP host (same environment variables, same secrets.yml), twice:
the first run builds everything and launches the bootstrap, the second must change nothing it
should not and fail on nothing. Every API error the modules cause is reported.

Needs the ansible.controller collection (the execution environment's copy, or the upstream
awx_collection built as ansible.controller). Point PQC_CONTROLLER_COLLECTIONS at the directory that
holds ansible_collections/ansible/controller; otherwise ANSIBLE_COLLECTIONS_PATH is searched.
Without it the test says SKIPPED and passes.
  PQC_CONTROLLER_COLLECTIONS=/path python3 tests/test_casc_real.py
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from mock_controller import MockController  # noqa: E402
from test_casc_run import write_secrets  # noqa: E402

yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))
FAILS = []
ADMIN = "PqAdmin1234567890123x"


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def find_collection():
    cands = [os.environ.get("PQC_CONTROLLER_COLLECTIONS", "")] + os.environ.get("ANSIBLE_COLLECTIONS_PATH", "").split(":")
    for c in cands:
        api = os.path.join(c, "ansible_collections/ansible/controller/plugins/module_utils/controller_api.py") if c else ""
        if api and os.path.exists(api):
            # AAP 2.7 removed controller tokens (/api/v2/tokens/); its collection authenticates through the gateway.
            # An older copy (awx.awx 23.x renamed) would fail on that, not on this configuration.
            if "_authenticate_with_basic_auth" in open(api).read():
                return c
            print("[casc real modules] %s holds a pre-AAP 2.5 ansible.controller (controller tokens); not used" % c)
    return None


VALID_PLAYBOOK_RE = re.compile(r'^\s*?-?\s*?(?:hosts|(ansible\.builtin\.)?include|(ansible\.builtin\.)?import_playbook):\s*?.*?$')


def project_playbooks():
    """What AAP lists as the project's playbooks, the way the controller finds them
    (awx/main/utils/ansible.py skip_directory and could_be_playbook): .yml/.yaml files with a hosts:,
    include: or import_playbook: line, outside roles/, tasks/, group_vars/, host_vars/ and dot directories."""
    out = set()
    for dirpath, _dirs, files in os.walk(REPO):
        rel = os.path.relpath(dirpath, REPO)
        parts = [] if rel == "." else rel.split(os.sep)
        if {"roles", "tasks", "group_vars", "host_vars"} & set(parts) or any(x.startswith(".") for x in parts):
            continue
        for f in files:
            if os.path.splitext(f)[1] not in (".yml", ".yaml"):
                continue
            with open(os.path.join(dirpath, f), encoding="utf-8", errors="ignore") as fh:
                if any(VALID_PLAYBOOK_RE.match(line) for line in fh):
                    out.add(os.path.normpath(os.path.join(rel, f)))
    return out


def run(coll, mock, tmp, bootstrap, extra=None):
    sf, secrets = write_secrets(tmp, green=False, bigip=True)
    env = dict(os.environ, ANSIBLE_COLLECTIONS_PATH=coll, AAP_HOSTNAME=mock.url, AAP_USERNAME="admin", AAP_PASSWORD=ADMIN,
               CONTROLLER_OPTIONAL_API_URLPATTERN_PREFIX="/api/controller/",
               ANSIBLE_FORCE_COLOR="0", ANSIBLE_STDOUT_CALLBACK="default", ANSIBLE_CALLBACK_RESULT_FORMAT="yaml",
               ANSIBLE_CONFIG=os.path.join(tmp, "none.cfg"), ANSIBLE_LOCALHOST_WARNING="0", ANSIBLE_INVENTORY_UNPARSED_WARNING="0")
    p = subprocess.run(["ansible-playbook", "casc/configure.yml", "-e", "@" + sf, "-e", "pqc_casc_launch_bootstrap=%s" % str(bootstrap).lower()]
                       + (["-e", json.dumps(extra)] if extra else []),
                       cwd=REPO, env=env, capture_output=True, text=True, timeout=900)
    return p, secrets


def show_error(p):
    out = p.stdout + p.stderr
    i = out.find("fatal:")
    if i < 0:
        i = out.find("failed:")
    print("\n".join("       " + line for line in out[max(0, i):].splitlines()[:30]))


def main():
    coll = find_collection()
    if not coll:
        print("[casc real modules] SKIPPED: no ansible.controller collection (set PQC_CONTROLLER_COLLECTIONS)")
        sys.exit(0)
    cdir = os.path.join(coll, "ansible_collections/ansible/controller")
    if os.path.exists(os.path.join(cdir, "MANIFEST.json")):
        man = json.load(open(os.path.join(cdir, "MANIFEST.json")))["collection_info"]
    else:  # a source tree (upstream awx_collection built as ansible.controller)
        man = yaml.safe_load(open(os.path.join(cdir, "galaxy.yml")))
    core = subprocess.run(["ansible", "--version"], capture_output=True, text=True).stdout.split("\n")[0]
    print("[casc real modules] ansible.controller %s, %s, mock controller API at /api/controller/v2/" % (man["version"], core))
    v = {}
    for f in sorted(glob.glob(os.path.join(REPO, "casc/vars/*.yml"))):
        v.update(yaml.safe_load(open(f)))
    tmp = tempfile.mkdtemp()
    mock = MockController(ADMIN, project_playbooks()).start()
    try:
        p, sec = run(coll, mock, tmp, bootstrap=True)
        check(p.returncode == 0, "first run: configure.yml completes (rc %d)" % p.returncode)
        if p.returncode != 0:
            show_error(p)
        check(not mock.errors, "first run: the API refused nothing%s" % ("".join("\n         " + e for e in mock.errors[:8])))
        db = mock.db
        names = lambda res: {o.get("name") for o in db.get(res, {}).values()}  # noqa: E731
        byname = lambda res, n: next((o for o in db.get(res, {}).values() if o.get("name") == n), None)  # noqa: E731

        want_ct = {c["name"] for c in v["controller_credential_types"]}
        check(want_ct <= names("credential_types"), "credential types created: %s" % sorted(want_ct))
        ct = byname("credential_types", "PQC Lab - Windows") or {}
        check(ct.get("injectors", {}).get("env", {}).get("PQC_WIN_USER") == "{{ username }}", "credential type stored with literal {{ username }}")
        want_cr = {c["name"] for c in v["controller_credentials"]}
        check(want_cr <= names("credentials"), "credentials created: %d" % len(want_cr))
        win = byname("credentials", "PQC Lab - Windows") or {}
        check(win.get("inputs", {}).get("password") == sec["pqc_secret_windows_password"], "Windows password stored exactly")
        reg = byname("credentials", "PQC Lab - Red Hat Registry") or {}
        check(reg.get("inputs", {}).get("verify_ssl") is True and reg.get("inputs", {}).get("username") == sec["pqc_secret_registry_username"],
              "registry credential: username and verify_ssl (boolean)")
        gal = byname("credentials", "PQC Lab - Ansible Galaxy") or {}
        check(mock.assoc.get(("organizations", 1, "galaxy_credentials")) == [gal.get("id")],
              "Default organization: only public Galaxy left (installer's hub credential removed)")
        ee = byname("execution_environments", "PQC Lab - EE supported (AAP 2.7)") or {}
        check(ee.get("credential") == reg.get("id") and ee.get("image", "").startswith("registry.redhat.io/ansible-automation-platform-27/"),
              "execution environment uses the registry credential")
        pr = byname("projects", "AAP-PQC") or {}
        check(pr.get("scm_url") == sec["pqc_git_url"] and pr.get("default_environment") == ee.get("id"), "project: git URL and default EE")
        hosts = {o["name"]: o for o in db.get("hosts", {}).values()}
        check(set(hosts) == {h["name"] for h in v["controller_hosts"]}, "hosts: %s" % sorted(hosts))
        wv = hosts.get("win2025", {}).get("variables", "")
        wv = yaml.safe_load(wv) if isinstance(wv, str) else wv
        check(wv.get("ansible_password") == "{{ lookup('ansible.builtin.env', 'PQC_WIN_PASSWORD') }}", "win2025 variables keep the env lookup")
        check(hosts.get("fips-piv", {}).get("enabled") is False and hosts.get("bigip", {}).get("enabled") is True, "host enabled flags")
        groups = {o["name"]: o for o in db.get("groups", {}).values()}
        gh = {g: sorted(db["hosts"][i]["name"] for i in mock.assoc.get(("groups", o["id"], "hosts"), [])) for g, o in groups.items()}
        want_gh = {g["name"]: sorted(g["hosts"]) for g in v["controller_groups"]}
        check(gh == want_gh, "groups and their hosts match casc/vars")
        jts = {o["name"]: o for o in db.get("job_templates", {}).values()}
        check(len(jts) == len(v["controller_templates"]) == 28, "28 job templates (got %d)" % len(jts))
        bad_creds = []
        for t in v["controller_templates"]:
            got = sorted(db["credentials"][i]["name"] for i in mock.assoc.get(("job_templates", jts.get(t["name"], {}).get("id"), "credentials"), []))
            if got != sorted(t["credentials"]):
                bad_creds.append("%s: %s" % (t["name"], got))
        check(not bad_creds, "every job template has exactly its credentials%s" % "".join("\n         " + b for b in bad_creds[:5]))
        surveyed = [t["name"] for t in v["controller_templates"] if t.get("survey_enabled")]
        missing = [n for n in surveyed if not mock.surveys.get(("job_templates", jts.get(n, {}).get("id")), {}).get("spec")]
        check(not missing, "surveys stored on %d job templates" % len(surveyed))
        wfs = {o["name"]: o for o in db.get("workflow_job_templates", {}).values()}
        check(len(wfs) == 5, "5 workflows (got %d)" % len(wfs))
        bad_nodes = []
        for w in v["controller_workflows"]:
            wid = wfs.get(w["name"], {}).get("id")
            nodes = {n["identifier"]: n for n in db.get("workflow_job_template_nodes", {}).values() if n.get("workflow_job_template") == wid}
            if set(nodes) != {n["identifier"] for n in w["workflow_nodes"]}:
                bad_nodes.append("%s: nodes %s" % (w["name"], sorted(nodes)))
                continue
            for n in w["workflow_nodes"]:
                ujt = mock._find_unified(nodes[n["identifier"]].get("unified_job_template"))
                if not ujt or ujt.get("name") != n["unified_job_template"]["name"]:
                    bad_nodes.append("%s/%s runs %s" % (w["name"], n["identifier"], ujt and ujt.get("name")))
                for link in ("success_nodes", "failure_nodes", "always_nodes"):
                    want = sorted(x["identifier"] for x in n.get("related", {}).get(link, []))
                    got = sorted(db["workflow_job_template_nodes"][i]["identifier"]
                                 for i in mock.assoc.get(("workflow_job_template_nodes", nodes[n["identifier"]]["id"], link), []))
                    if want != got:
                        bad_nodes.append("%s/%s %s: %s" % (w["name"], n["identifier"], link, got))
        check(not bad_nodes, "workflow nodes run the right templates and link as in casc/vars%s" % "".join("\n         " + b for b in bad_nodes[:6]))
        check(mock.launched == ["PQC | Lab | Bootstrap"], "bootstrap workflow launched and waited for")

        counts = {res: len(objs) for res, objs in db.items()}
        mock.errors.clear()
        p2, _ = run(coll, mock, tmp, bootstrap=False)
        check(p2.returncode == 0, "second run (casc again): completes (rc %d)" % p2.returncode)
        if p2.returncode != 0:
            show_error(p2)
        check(not mock.errors, "second run: the API refused nothing%s" % ("".join("\n         " + e for e in mock.errors[:8])))
        grew = {res: (counts.get(res, 0), len(objs)) for res, objs in db.items()
                if res not in ("project_updates", "jobs", "workflow_jobs") and len(objs) != counts.get(res, 0)}
        check(not grew, "second run creates no duplicates %s" % (grew or ""))
        # the installer's settings.py untouched (slirp4netns): the run stops before the first project sync, and says why
        old = MockController(ADMIN, project_playbooks(),
                             job_options=["--network", "slirp4netns:enable_ipv6=true", "--security-opt", "label=level:s0:c100,c200"]).start()
        try:
            p3, _ = run(coll, old, tmp, bootstrap=False)
            out = p3.stdout + p3.stderr
            check(p3.returncode != 0 and "podman 6 on RHEL 10.3 refuses slirp4netns" in out and "aap-pqc-lab.sh up (or casc)" in out,
                  "slirp4netns still set: stops with the reason and the fix")
            check(not old.db.get("projects") and not old.db.get("project_updates"), "it stops before creating the project (no failed sync)")
        finally:
            old.stop()
        # and if a project sync fails anyway, its log is printed
        bad = MockController(ADMIN, project_playbooks()).start()
        try:
            bad.settings["DEFAULT_CONTAINER_RUN_OPTIONS"] = ["--network", "slirp4netns"]  # changed behind the check's back
            p4, _ = run(coll, bad, tmp, bootstrap=False, extra={"pqc_skip_job_network_check": True})
            out = p4.stdout + p4.stderr
            check(p4.returncode != 0 and "Project sync failed (its last 40 log lines)" in out and "invalid network" in out,
                  "a failed project sync prints its log (here podman's invalid network)")
        finally:
            bad.stop()
    finally:
        mock.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    print("ALL CHECKS PASSED" if not FAILS else "%d CHECK(S) FAILED" % len(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
