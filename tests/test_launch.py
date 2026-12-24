#!/usr/bin/env python3
"""Runs the real aws/remote/aap-casc.sh launch against tests/mock_controller.py for every template of the kit that
has a survey. Like AAP, the mock refuses broken JSON and a launch without the required survey answers."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from mock_controller import MockController  # noqa: E402

yaml.SafeLoader.add_constructor("!unsafe", lambda loader, node: loader.construct_scalar(node))
FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def main():
    home = tempfile.mkdtemp(prefix="aap-pqc-launch-")
    os.makedirs(home + "/pqc")
    with open(home + "/pqc/install.env", "w") as fh:
        fh.write("AAP_ADMIN_PASSWORD=PqAdmin1234567890123x\nREGISTRY_USERNAME=u\nREGISTRY_PASSWORD=p\n")
    mock = MockController("PqAdmin1234567890123x", []).start()
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env.update(HOME=home, PQC_AAP_URL=mock.url)

    def launch(*args):
        return subprocess.run(["bash", os.path.join(REPO, "aws", "remote", "aap-casc.sh"), "launch"] + list(args), env=env, capture_output=True, text=True,
                              timeout=60, check=False)

    try:
        names = []
        for fname, key, res in (("40_workflows.yml", "controller_workflows", "workflow_job_templates"), ("30_job_templates.yml", "controller_templates", "job_templates")):
            for t in yaml.safe_load(open(os.path.join(REPO, "casc", "vars", fname)))[key]:
                spec = t.get("survey_spec") or t.get("survey")
                obj = mock._insert(res, {"name": t["name"], "survey_enabled": bool(spec)})
                if spec:
                    mock.surveys[(res, obj["id"])] = spec
                    names.append((t["name"], {q["variable"]: q["default"] for q in spec["spec"]}))
        check(len(names) >= 6, "%d templates with a survey" % len(names))
        for name, defaults in names:
            p = launch(name)
            check(p.returncode == 0 and "RESULT successful" in p.stdout and mock.answers and mock.answers[-1] == defaults,
                  "run '%s' sends its defaults%s" % (name, "" if p.returncode == 0 else ": " + p.stderr.strip()[:200]))
        p = launch("PQC | E2E | Network", json.dumps({"pqc_remediation_mode": "check", "pqc_org_name": "Dept of \"X\" $HOME"}))
        check(p.returncode == 0 and mock.answers[-1]["pqc_remediation_mode"] == "check" and mock.answers[-1]["pqc_org_name"] == "Dept of \"X\" $HOME"
              and mock.answers[-1]["pqc_scanner"] == "cbomkit", "given answers win, the rest keep their defaults")
        p = launch("PQC | E2E | Windows", '{"pqc_scanner": "sonar"}')
        check(p.returncode != 0 and "AAP refused POST" in p.stderr and "pqc_scanner" in p.stderr, "a refused launch prints AAP's reason")
        p = launch("PQC | E2E | Windows", "pqc_scanner=native")
        check(p.returncode != 0 and "must be a JSON object" in p.stderr, "answers that are not JSON: says so")
        p = launch("PQC | Lab | Bootstrap")
        check(p.returncode == 0, "a workflow without a survey still launches")
        p = launch("No such template")
        check(p.returncode != 0 and "no workflow or job template named" in p.stderr, "unknown name: says so")
    finally:
        mock.stop()
        shutil.rmtree(home, ignore_errors=True)
    print("\n%s" % ("ALL CHECKS PASSED" if not FAILS else "%d CHECK(S) FAILED" % len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
