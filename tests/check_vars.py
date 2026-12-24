#!/usr/bin/env python3
"""Every variable the playbooks, task files and templates use must be defined somewhere.

Collects definitions (group_vars, vars files, play/task/include vars, set_fact, register,
loop_var, facts gathered by setup, AAP/Ansible magic variables) and every Jinja variable
referenced in playbooks/, then reports the ones that are used but never defined.
  python3 tests/check_vars.py
"""
import glob
import os
import re
import sys

import jinja2
import yaml

# casc/vars mark literal AAP templates with !unsafe (Ansible passes them through untemplated)
yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))
from jinja2 import meta

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PB = os.path.join(REPO, "playbooks")

MAGIC = {
    "inventory_hostname", "inventory_hostname_short", "hostvars", "groups", "group_names", "ansible_facts",
    "ansible_host", "ansible_play_hosts", "ansible_play_hosts_all", "ansible_play_batch", "play_hosts",
    "ansible_check_mode", "ansible_version", "ansible_user", "ansible_password", "ansible_connection",
    "ansible_python_interpreter", "ansible_env", "playbook_dir", "role_path", "omit", "item", "ansible_loop",
    "ansible_loop_var", "ansible_index_var", "ansible_parent_role_names", "ansible_run_tags", "ansible_skip_tags",
    "lookup", "query", "q", "now", "undef", "range", "dict", "lipsum", "cycler", "joiner", "namespace",
    "true", "false", "none", "True", "False", "None", "loop", "ansible_failed_task", "ansible_failed_result",
    "awx_workflow_job_id", "awx_job_id", "tower_workflow_job_id", "ansible_distribution_version",
    "ansible_fips", "ansible_hostname", "ansible_fqdn", "ansible_default_ipv4", "ansible_distribution",
    "ansible_distribution_major_version", "ansible_os_family", "vdom", "ansible_network_os",
}

class _Any(dict):
    """Accept every filter/test name: Ansible and this repo add many; only variables matter here."""

    def __contains__(self, key):
        return True

    def __getitem__(self, key):
        return lambda *a, **k: None

    def get(self, key, default=None):
        return self[key]


ENV = jinja2.Environment(extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"])
ENV.filters = _Any()
ENV.tests = _Any()


def jinja_names(text):
    if not isinstance(text, str) or ("{{" not in text and "{%" not in text):
        return set()
    try:
        return meta.find_undeclared_variables(ENV.parse(text))
    except jinja2.TemplateSyntaxError as exc:
        print("  SYNTAX %s: %s" % (exc, text[:120]))
        return {"__syntax_error__"}


def bare_names(expr):
    """when:/until:/failed_when:/changed_when: are bare Jinja expressions."""
    if isinstance(expr, bool) or expr is None:
        return set()
    if isinstance(expr, list):
        out = set()
        for e in expr:
            out |= bare_names(e)
        return out
    return jinja_names("{{ %s }}" % expr)


def walk(node, used, defined):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("when", "changed_when", "failed_when", "until"):
                used |= bare_names(v)
            elif k == "register":
                defined.add(v)
            elif k in ("vars",) and isinstance(v, dict):
                defined.update(v)
                walk(v, used, defined)
            elif k in ("ansible.builtin.set_fact", "set_fact") and isinstance(v, dict):
                defined.update(x for x in v if x not in ("cacheable",))
                walk(v, used, defined)
            elif k == "loop_control" and isinstance(v, dict):
                for lk in ("loop_var", "index_var"):
                    if lk in v:
                        defined.add(v[lk])
                walk(v, used, defined)
            else:
                walk(k, used, defined)
                walk(v, used, defined)
    elif isinstance(node, list):
        for v in node:
            walk(v, used, defined)
    elif isinstance(node, str):
        used |= jinja_names(node)


def main():
    used, defined = set(), set(MAGIC)
    for f in glob.glob(os.path.join(PB, "group_vars", "*.yml")) + glob.glob(os.path.join(PB, "vars", "*.yml")):
        data = yaml.safe_load(open(f)) or {}
        defined.update(data)
        walk(data, used, set())
    files = glob.glob(os.path.join(PB, "*.yml")) + glob.glob(os.path.join(PB, "tasks", "**", "*.yml"), recursive=True)
    for f in files:
        walk(yaml.safe_load(open(f)), used, defined)
    for f in glob.glob(os.path.join(PB, "templates", "*.j2")):
        text = open(f).read()
        used |= jinja_names(text)
        defined.update(re.findall(r"{%-?\s*set\s+(\w+)", text))
        defined.update(re.findall(r"{%-?\s*for\s+(\w+)(?:\s*,\s*(\w+))?\s+in", text) and
                       [n for pair in re.findall(r"{%-?\s*for\s+(\w+)(?:\s*,\s*(\w+))?\s+in", text) for n in pair if n])
    # task files are included with vars (cert_name, ev_name, ...): those are defined at the include
    missing = sorted(n for n in used - defined if not n.startswith("ansible_"))
    template_vars = {"model", "pqc_index_runs"}  # passed with vars: on the template task
    missing = [n for n in missing if n not in template_vars]
    # a variable that is only ever read through | default(...) is optional by design
    corpus = "\n".join(line for f in files + glob.glob(os.path.join(PB, "templates", "*.j2")) + glob.glob(os.path.join(PB, "group_vars", "*.yml"))
                        for line in open(f).read().splitlines() if not line.lstrip().startswith("#"))
    optional = []
    for n in missing:
        uses = re.findall(r"\b%s\b([^\n]{0,40})" % re.escape(n), corpus)
        if uses and all(re.match(r"\s*\|\s*default\(", u) or re.match(r"\s*(is|is not)\s+(defined|undefined)", u) for u in uses):
            optional.append(n)
    if optional:
        print("  ok   optional (always read with | default): %s" % ", ".join(optional))
    missing = [n for n in missing if n not in optional]
    print("[vars] %d variables used, %d defined" % (len(used), len(defined)))
    for n in missing:
        hits = []
        for f in files + glob.glob(os.path.join(PB, "templates", "*.j2")):
            if re.search(r"\b%s\b" % re.escape(n), open(f).read()):
                hits.append(os.path.relpath(f, REPO))
        print("  FAIL used but never defined: %-34s %s" % (n, ", ".join(hits[:4])))
    if not missing:
        print("  ok   every variable used in playbooks/, tasks/ and templates/ is defined")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
