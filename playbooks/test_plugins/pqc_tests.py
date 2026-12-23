# -*- coding: utf-8 -*-
# AAP-PQC :: test plugins
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import importlib.util
import os


def pqc_role_available(fqcn):
    """True when a collection role such as redhat.rhel_system_roles.crypto_policies is installed
    where this execution environment (or the project's requirements) can load it."""
    try:
        ns, coll, role = str(fqcn).split(".", 2)
        spec = importlib.util.find_spec("ansible_collections.%s.%s" % (ns, coll))
    except Exception:
        return False
    if not spec or not spec.submodule_search_locations:
        return False
    return any(os.path.isdir(os.path.join(p, "roles", role)) for p in spec.submodule_search_locations)


def pqc_ev_present(name, evidence):
    """True when the evidence document `name` was loaded and is not empty."""
    return bool((evidence or {}).get(name))


class TestModule(object):
    def tests(self):
        return {"pqc_role_available": pqc_role_available, "pqc_ev_present": pqc_ev_present}
