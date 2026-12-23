#!/usr/bin/env python3
"""Extract every bash user-data script from the CloudFormation template; bash -n + shellcheck each one."""
import os, subprocess, sys, tempfile
import yaml

class Loader(yaml.SafeLoader):
    pass

def _any(loader, _suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)

Loader.add_multi_constructor("!", _any)
tpl = yaml.load(open(sys.argv[1] if len(sys.argv) > 1 else "aws/aap-pqc-lab.yaml"), Loader=Loader)
bad = 0
with tempfile.TemporaryDirectory() as d:
    for name, res in tpl["Resources"].items():
        ud = (res.get("Properties") or {}).get("UserData")
        body = ud.get("Fn::Base64") if isinstance(ud, dict) else None
        if not (isinstance(body, str) and body.startswith("#!/bin/bash")):
            continue
        f = os.path.join(d, name + ".sh")
        open(f, "w").write(body)
        for cmd in (["bash", "-n", f], ["shellcheck", "-s", "bash", f]):
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                bad += 1
                print("FAIL %s: %s\n%s%s" % (name, cmd[0], r.stdout, r.stderr))
        print("ok   user-data %s" % name)
sys.exit(1 if bad else 0)
