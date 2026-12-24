"""In-memory stand-in for the automation controller API behind the AAP 2.7 platform gateway
(https://<gateway>/api/controller/v2/), for running casc/configure.yml with the real
ansible.controller modules. It keeps the rules AAP applies that the configuration could break:

  * basic authentication, the product headers the collection checks
  * unified job templates (projects, job templates, workflows) share one id sequence, as in AAP
  * unique names, references to objects that exist
  * credential inputs: only the credential type's fields, required fields present, booleans boolean,
    secrets read back as $encrypted$
  * custom credential types: kind cloud or net, injectors only use declared fields
  * job template credentials: one per credential type, kinds ssh/vault/cloud/net/kubernetes only
    (awx/api/views JobTemplateCredentialsList.is_valid_relation)
  * job template playbooks must exist in the project; host variables must be a mapping
  * project updates, job and workflow launches finish "successful", unless the job container options still
    ask for slirp4netns (the controller default), which podman on RHEL 10.3 refuses: then they end in
    "error" with podman's message as their log, as on the real AAP host

  srv = MockController(admin_password, playbooks).start(); srv.url; srv.db; srv.errors; srv.stop()
"""
import base64
import http.server
import json
import re
import threading
import urllib.parse

import yaml

PREFIX = "/api/controller/v2/"
UNIFIED_JT = ("projects", "job_templates", "workflow_job_templates", "inventory_sources")
UNIFIED_JOB = ("project_updates", "jobs", "workflow_jobs", "inventory_updates")
SINGULAR = {"credential_types": "credential_type", "credentials": "credential", "organizations": "organization",
            "execution_environments": "execution_environment", "projects": "project", "inventories": "inventory",
            "hosts": "host", "groups": "group", "job_templates": "job_template", "labels": "label",
            "workflow_job_templates": "workflow_job_template", "workflow_job_template_nodes": "workflow_job_template_node",
            "project_updates": "project_update", "jobs": "job", "workflow_jobs": "workflow_job", "instance_groups": "instance_group",
            "notification_templates": "notification_template", "users": "user", "teams": "team"}
FK = {"organization": "organizations", "credential_type": "credential_types", "credential": "credentials",
      "project": "projects", "inventory": "inventories", "execution_environment": "execution_environments",
      "default_environment": "execution_environments", "workflow_job_template": "workflow_job_templates"}
ASSOC = ("credentials", "galaxy_credentials", "hosts", "children", "labels", "instance_groups", "success_nodes",
         "failure_nodes", "always_nodes", "notification_templates_started", "notification_templates_success",
         "notification_templates_error", "notification_templates_approvals")
BUILTIN_TYPES = [
    {"name": "Machine", "kind": "ssh", "managed": True, "inputs": {"fields": [
        {"id": f, "type": "string", **({"secret": True} if f in ("password", "ssh_key_data", "ssh_key_unlock", "become_password") else {})}
        for f in ("username", "password", "ssh_key_data", "ssh_public_key_data", "ssh_key_unlock", "become_method",
                  "become_username", "become_password")]}},
    {"name": "Ansible Galaxy/Automation Hub API Token", "kind": "galaxy", "managed": True, "inputs": {"fields": [
        {"id": "url", "type": "string"}, {"id": "auth_url", "type": "string"}, {"id": "token", "type": "string", "secret": True}],
        "required": ["url"]}},
    {"name": "Container Registry", "kind": "registry", "managed": True, "inputs": {"fields": [
        {"id": "host", "type": "string"}, {"id": "username", "type": "string"}, {"id": "password", "type": "string", "secret": True},
        {"id": "verify_ssl", "type": "boolean"}], "required": ["host"]}},
    {"name": "Source Control", "kind": "scm", "managed": True, "inputs": {"fields": [{"id": "username", "type": "string"}]}},
]


class APIError(Exception):
    def __init__(self, code, body):
        super().__init__(code)
        self.code, self.body = code, body


class Text(str):
    """A text/plain response body (job stdout with ?format=txt)."""


class MockController:
    def __init__(self, admin_password, playbooks, job_options=("--network", "pasta", "--security-opt", "label=level:s0:c100,c200")):
        self.admin_password = admin_password
        self.playbooks = set(playbooks)
        self.db = {}
        self.assoc = {}       # (res, id, sub) -> [ids]
        self.surveys = {}     # (res, id) -> spec
        self.answers = []     # extra_vars of every launch
        self.ids = {}
        self.errors = []      # every 4xx the API sent, for the test to report
        self.launched = []
        # the job container options as the controller reads them from settings.py; aap-pqc-lab.sh has removed
        # slirp4netns there (pass the installer's original to see what happens without that)
        self.settings = {"DEFAULT_CONTAINER_RUN_OPTIONS": list(job_options),
                         "AWX_COLLECTIONS_ENABLED": True, "AWX_ISOLATION_SHOW_PATHS": []}
        for t in BUILTIN_TYPES:
            self._insert("credential_types", dict(t))
        self._insert("organizations", {"name": "Default"})
        # what the AAP installer leaves on the Default organization (access.redhat.com/node/7129689)
        hub = self._insert("credentials", {"name": "Automation Hub Published Repository", "organization": 1,
                                           "credential_type": 2, "inputs": {"url": "https://aap.pqc.lab/api/galaxy/"}})
        self.assoc[("organizations", 1, "galaxy_credentials")] = [hub["id"]]

    # --- storage -----------------------------------------------------------------------------
    def _next(self, res):
        key = "unified_jt" if res in UNIFIED_JT else "unified_job" if res in UNIFIED_JOB else res
        self.ids[key] = self.ids.get(key, 0) + 1
        return self.ids[key]

    def _insert(self, res, data):
        oid = self._next(res)
        obj = dict(data, id=oid, type=SINGULAR.get(res, res.rstrip("s")))
        obj["url"] = "%s%s/%d/" % (PREFIX, res, oid)
        obj["related"] = {k: "%s%s/%d/%s/" % (PREFIX, res, oid, k) for k in ASSOC + ("update", "launch", "survey_spec")}
        obj["summary_fields"] = {}
        if res == "workflow_job_template_nodes" and obj.get("unified_job_template"):
            ujt = self._find_unified(obj["unified_job_template"])
            obj["related"]["unified_job_template"] = ujt["url"] if ujt else None
        self.db.setdefault(res, {})[oid] = obj
        return obj

    def _find_unified(self, oid):
        for res in UNIFIED_JT:
            if oid in self.db.get(res, {}):
                return self.db[res][oid]
        return None

    def _get(self, res, oid):
        obj = self.db.get(res, {}).get(oid)
        if obj is None:
            raise APIError(404, {"detail": "Not found."})
        return obj

    def _public(self, res, obj):
        out = json.loads(json.dumps(obj))
        if res == "credentials":
            ct = self.db["credential_types"][obj["credential_type"]]
            secret = {f["id"] for f in ct["inputs"].get("fields", []) if f.get("secret")}
            out["inputs"] = {k: ("$encrypted$" if k in secret and v not in ("", None) else v) for k, v in obj["inputs"].items()}
        if res == "projects" and obj.get("_update"):
            out["summary_fields"]["current_update"] = {"id": obj["_update"], "status": "successful"}
        out.pop("_update", None)
        out.pop("_stdout", None)
        return out

    # --- validation (the parts of AAP's serializers the lab configuration exercises) ------------
    def _check_fk(self, data):
        for field, res in FK.items():
            if data.get(field) not in (None, ""):
                if not isinstance(data[field], int) or data[field] not in self.db.get(res, {}):
                    raise APIError(400, {field: ["Invalid pk \"%s\" - object does not exist." % data[field]]})

    def _validate(self, res, data, current=None):
        merged = dict(current or {}, **data)
        self._check_fk(data)
        if res == "credential_types":
            if merged.get("kind") not in ("cloud", "net"):
                raise APIError(400, {"kind": ["Must be 'cloud' or 'net', not %s" % merged.get("kind")]})
            ids = [f["id"] for f in merged.get("inputs", {}).get("fields", [])]
            used = set(re.findall(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)", json.dumps(merged.get("injectors", {}))))
            bad = used - set(ids) - {"tower", "awx"}
            if bad or len(set(ids)) != len(ids):
                raise APIError(400, {"injectors": ["undefined fields in injectors: %s" % sorted(bad)]})
        if res == "credentials":
            ct = self.db["credential_types"][merged["credential_type"]]
            fields = {f["id"]: f for f in ct["inputs"].get("fields", [])}
            inputs = merged.get("inputs") or {}
            extra = set(inputs) - set(fields)
            if extra:
                raise APIError(400, {"inputs": {k: ["Additional properties are not allowed"] for k in extra}})
            for req in ct["inputs"].get("required", []):
                if inputs.get(req) in (None, ""):
                    raise APIError(400, {"inputs": {req: ["required for %s" % ct["name"]]}})
            for k, v in inputs.items():
                if fields[k].get("type") == "boolean" and not isinstance(v, bool):
                    raise APIError(400, {"inputs": {k: ["%r is not of type 'boolean'" % v]}})
                if fields[k].get("type", "string") == "string" and not isinstance(v, str):
                    raise APIError(400, {"inputs": {k: ["%r is not of type 'string'" % v]}})
        if res == "job_templates":
            for req in ("name", "playbook", "project"):
                if not merged.get(req):
                    raise APIError(400, {req: ["This field may not be blank."]})
            if merged["playbook"] not in self.playbooks:
                raise APIError(400, {"playbook": ["Playbook not found for project."]})
            if merged.get("inventory") is None and not merged.get("ask_inventory_on_launch"):
                raise APIError(400, {"inventory": ["You must either set a default value or ask to prompt on launch."]})
        if res == "hosts":
            v = merged.get("variables", "")
            parsed = yaml.safe_load(v) if isinstance(v, str) and v.strip() else (v or {})
            if not isinstance(parsed, dict):
                raise APIError(400, {"variables": ["Must be a mapping (YAML or JSON)."]})
        if res == "execution_environments" and merged.get("credential"):
            ct = self.db["credential_types"][self.db["credentials"][merged["credential"]]["credential_type"]]
            if ct["kind"] != "registry":
                raise APIError(400, {"credential": ["Only Container Registry credentials can be associated with an Execution Environment"]})
        for mine, theirs, label in (("groups", "hosts", "Host"), ("hosts", "groups", "Group")):  # Group/HostSerializer.validate
            if res == mine and any(o["name"] == merged.get("name") and o["inventory"] == merged.get("inventory")
                                   for o in self.db.get(theirs, {}).values()):
                raise APIError(400, {"__all__": ["A %s with that name already exists." % label]})
        if res == "groups" and merged.get("name") in ("all", "_meta"):
            raise APIError(400, {"name": ["Invalid group name."]})
        name = merged.get("name") or merged.get("identifier")
        scope = ("organization", "inventory", "workflow_job_template")
        for oid, other in self.db.get(res, {}).items():
            if current and oid == current["id"]:
                continue
            if name and (other.get("name") or other.get("identifier")) == name and all(other.get(s) == merged.get(s) for s in scope):
                raise APIError(400, {"__all__": ["%s with this name already exists." % SINGULAR.get(res, res)]})

    @staticmethod
    def _check_survey(spec):
        """awx/api/views JobTemplateSurveySpec._validate_spec_data"""
        types = {"text": str, "textarea": str, "password": str, "multiplechoice": str, "multiselect": str,
                 "integer": int, "float": (float, int)}

        def need(ok, msg):
            if not ok:
                raise APIError(400, {"error": msg})
        for f, t in (("name", str), ("description", str), ("spec", list)):
            need(isinstance(spec.get(f), t), "Expected %s for field '%s'" % (t.__name__, f))
        need(spec["spec"], "'spec' doesn't contain any items.")
        seen = set()
        for i, q in enumerate(spec["spec"]):
            for f in ("type", "question_name", "variable", "required"):
                need(isinstance(q.get(f), bool if f == "required" else str), "'%s' in survey question %d has the wrong type" % (f, i))
            need(q["variable"] not in seen, "'variable' '%s' duplicated" % q["variable"])
            seen.add(q["variable"])
            need(q["type"] in types, "'%s' is not an allowed question type" % q["type"])
            if q.get("default", "") != "":
                need(isinstance(q["default"], types[q["type"]]), "Default value in question %d has the wrong type" % i)
                need(not str(q["default"]).startswith("$encrypted$"), "$encrypted$ is a reserved keyword")
            for k in ("min", "max"):
                need(q.get(k) is None or isinstance(q[k], int), "The %s limit in question %d expected to be integer" % (k, i))
            if q["type"] in ("multiselect", "multiplechoice"):
                need("choices" in q, "Survey question %d must specify choices" % i)
                if "default" in q:
                    d = q["default"].splitlines() if isinstance(q["default"], str) else q["default"]
                    need(q["type"] == "multiselect" or len(d) <= 1, "Multiple Choice (Single Select) can only have one default value.")
                    need(all(x in q["choices"] for x in d), "Default choice must be answered from the choices listed.")

    def _valid_relation(self, res, oid, sub, child):
        if res == "job_templates" and sub == "credentials":
            cred = self.db["credentials"][child]
            ct = self.db["credential_types"][cred["credential_type"]]
            for other in self.assoc.get((res, oid, sub), []):
                if self.db["credentials"][other]["credential_type"] == cred["credential_type"]:
                    raise APIError(400, {"error": "Cannot assign multiple %s credentials." % ct["name"]})
            if ct["kind"] not in ("ssh", "vault", "cloud", "net", "kubernetes"):
                raise APIError(400, {"error": "Cannot assign a Credential of kind `%s`." % ct["kind"]})

    # --- request handling --------------------------------------------------------------------
    def handle(self, method, path, query, body):
        parts = [p for p in path[len(PREFIX):].split("/") if p]
        if not parts:
            return 200, {"ping": PREFIX + "ping/"}
        res = parts[0]
        if res in ("ping", "config"):
            return 200, {"version": "4.7.0", "license_info": {"valid_key": True}}
        if res == "settings":
            if method in ("PATCH", "PUT"):
                opts = body.get("DEFAULT_CONTAINER_RUN_OPTIONS", [])
                if not isinstance(opts, list) or not all(isinstance(o, str) for o in opts):
                    raise APIError(400, {"DEFAULT_CONTAINER_RUN_OPTIONS": ["Expected a list of strings."]})
                self.settings.update(body)
            return 200, dict(self.settings)
        if res == "me":
            return 200, {"count": 1, "results": [{"id": 1, "username": "admin", "is_superuser": True}]}
        if res == "unified_job_templates" and len(parts) == 1:
            pool = [o for r in UNIFIED_JT for o in self.db.get(r, {}).values()]
            return 200, self._list("unified_job_templates", pool, query)
        if len(parts) == 1:
            if method == "GET":
                return 200, self._list(res, list(self.db.get(res, {}).values()), query)
            if method == "POST":
                self._validate(res, body)
                obj = self._insert(res, body)
                if res == "projects" and obj.get("scm_type"):
                    obj["_update"] = self._job("project_updates", obj)["id"]
                    obj["scm_revision"] = "0123abcd"
                return 201, self._public(res, obj)
        oid = int(parts[1])
        if len(parts) == 2:
            obj = self._get(res, oid)
            if method == "GET":
                return 200, self._public(res, obj)
            if method in ("PATCH", "PUT"):
                if res == "credentials" and "inputs" in body:
                    body = dict(body, inputs={k: obj["inputs"].get(k) if v == "$encrypted$" else v for k, v in body["inputs"].items()})
                self._validate(res, body, current=obj)
                obj.update(body)
                return 200, self._public(res, obj)
            if method == "DELETE":
                del self.db[res][oid]
                return 204, None
        sub = parts[2]
        obj = self._get(res, oid)
        if sub == "stdout":
            return 200, Text(obj.get("_stdout", ""))
        if sub == "update" and res == "projects":
            if method == "GET":
                return 200, {"can_update": True}
            job = self._job("project_updates", obj)
            return 202, dict(job, project_update=job["id"])
        if sub == "launch":
            if method == "GET":
                return 200, {"ask_variables_on_launch": obj.get("ask_variables_on_launch", False), "survey_enabled": obj.get("survey_enabled", False),
                             "variables_needed_to_start": [], "credential_needed_to_start": False, "inventory_needed_to_start": False}
            answers = body.get("extra_vars") or {}
            spec = self.surveys.get((res, oid), {}).get("spec", []) if obj.get("survey_enabled") else []
            missing = ["'%s' value missing" % q["variable"] for q in spec if q.get("required") and q["variable"] not in answers]
            missing += ["Value %s for '%s' expected to be one of %s." % (answers[q["variable"]], q["variable"], q["choices"]) for q in spec
                        if q.get("type") == "multiplechoice" and q["variable"] in answers and answers[q["variable"]] not in q["choices"]]
            if missing:   # AAP never fills in a survey default for an API launch
                raise APIError(400, {"variables_needed_to_start": missing})
            job = self._job("workflow_jobs" if res == "workflow_job_templates" else "jobs", obj)
            self.launched.append(obj["name"])
            self.answers.append(answers)
            return 201, dict(job, ignored_fields={}, **{"workflow_job" if res == "workflow_job_templates" else "job": job["id"]})
        if sub == "survey_spec":
            if method == "GET":
                return 200, self.surveys.get((res, oid), {})
            spec = body or {}
            self._check_survey(spec)
            self.surveys[(res, oid)] = spec
            return 200, {}
        if sub == "workflow_nodes":
            nodes = [n for n in self.db.get("workflow_job_template_nodes", {}).values() if n.get("workflow_job_template") == oid]
            return 200, self._list("workflow_job_template_nodes", nodes, query)
        if sub in ASSOC:
            key = (res, oid, sub)
            child_res = "workflow_job_template_nodes" if sub.endswith("_nodes") else "hosts" if sub == "hosts" else \
                "groups" if sub == "children" else "labels" if sub == "labels" else "instance_groups" if sub == "instance_groups" else \
                "notification_templates" if sub.startswith("notification_templates") else "credentials"
            if method == "GET":
                return 200, self._list(child_res, [self.db[child_res][i] for i in self.assoc.get(key, [])], query)
            child = int(body.get("id", 0))
            self._get(child_res, child)
            if body.get("disassociate"):
                self.assoc[key] = [i for i in self.assoc.get(key, []) if i != child]
            elif child not in self.assoc.get(key, []):
                self._valid_relation(res, oid, sub, child)
                self.assoc.setdefault(key, []).append(child)
            return 204, None
        raise APIError(404, {"detail": "Not found."})

    def _job(self, res, template):
        bad = any("slirp4netns" in o for o in self.settings["DEFAULT_CONTAINER_RUN_OPTIONS"])
        log = 'Error: invalid config provided: invalid network "slirp4netns"' if bad else "PLAY RECAP\nlocalhost : ok=3 failed=0"
        job = self._insert(res, {"name": template.get("name"), "status": "error" if bad else "successful", "failed": bad,
                                 "elapsed": 1.0, "started": "2026-12-23T18:00:00Z", "finished": "2026-12-23T18:00:01Z",
                                 "event_processing_finished": True, "scm_revision": "0123abcd", "_stdout": log})
        return self._public(res, job)

    def _list(self, res, objs, query):
        ors = {k[4:]: v for k, v in query.items() if k.startswith("or__")}
        ands = {k: v for k, v in query.items() if not k.startswith("or__") and k not in ("page_size", "page", "order_by")}

        def match(o):
            if any(str(o.get(k)) != v for k, v in ands.items()):
                return False
            return not ors or any(str(o.get(k)) == v for k, v in ors.items())
        found = [self._public(res, o) for o in objs if match(o)]
        if query.get("order_by") == "-id":
            found.sort(key=lambda o: -o["id"])
        if query.get("page_size"):
            found = found[:int(query["page_size"])]
        return {"count": len(found), "next": None, "previous": None, "results": found}

    # --- HTTP --------------------------------------------------------------------------------
    def start(self):
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, code, body):
                text = isinstance(body, Text)
                data = b"" if body is None else body.encode() if text else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/plain" if text else "application/json")
                self.send_header("X-API-Product-Name", "Red Hat Ansible Automation Platform")
                self.send_header("X-API-Product-Version", "4.7.0")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _do(self, method):
                u = urllib.parse.urlparse(self.path)
                if u.path == "/api/gateway/v1/ping/":
                    return self._send(200, {"version": "2.7", "pong": True})
                want = "Basic " + base64.b64encode(("admin:%s" % mock.admin_password).encode()).decode()
                if self.headers.get("Authorization") != want:
                    return self._send(401, {"detail": "Authentication credentials were not provided."})
                if not u.path.startswith(PREFIX):
                    return self._send(404, {"detail": "Not found: %s (expected %s...)" % (u.path, PREFIX)})
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                except ValueError as e:
                    return self._send(400, {"detail": "JSON parse error - %s" % e})
                query = {k: v[-1] for k, v in urllib.parse.parse_qs(u.query).items()}
                try:
                    code, out = mock.handle(method, u.path, query, body)
                except APIError as e:
                    mock.errors.append("%s %s -> %d %s" % (method, u.path, e.code, json.dumps(e.body)))
                    code, out = e.code, e.body
                self._send(code, out)

            def do_GET(self):  # noqa: N802
                self._do("GET")

            def do_POST(self):  # noqa: N802
                self._do("POST")

            def do_PATCH(self):  # noqa: N802
                self._do("PATCH")

            def do_PUT(self):  # noqa: N802
                self._do("PUT")

            def do_DELETE(self):  # noqa: N802
                self._do("DELETE")

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        return self

    def stop(self):
        self.server.shutdown()
