"""CI pulls from Docker Hub anonymously (BlackDiamondHub#582).

GitHub's hosted runners ship a built-in Docker Hub login that Docker Hub
rejects at times (401, then 429), failing every docker.io pull. Two checks:

- scripts/ci_dockerhub_anonymous.sh logs out and fails unless no Docker Hub
  credential is left (auths, credHelpers, credsStore), or when the config
  can't be read. Run here against a fake ``docker`` on PATH.
- Every workflow job that uses Docker runs that script before its first
  Docker use, and no image is an implied Docker Hub reference (service
  containers start before any step, so they must come from a mirror).

The same file is in BlackDiamondHub and bdh-supervisor; keep them equal.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci_dockerhub_anonymous.sh"
WORKFLOWS = ROOT / ".github" / "workflows"
DEFAULT = "https://index.docker.io/v1/"

# Jobs that still use Docker Hub without the script, with the reason.
EXEMPT = {
    # tests/e2e/run_stack.sh pulls registry:2 and python:3.13-slim; moving it
    # is the stack-e2e follow-up of BlackDiamondHub#582.
    ("stack-e2e.yml", "stack-e2e"),
}

FAKE_DOCKER = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, sys
    mode = os.environ.get("FAKE_DOCKER", "ok")
    args = sys.argv[1:]
    if args[:1] != ["logout"]:
        sys.exit(2)
    if mode == "fail":
        print("logout broke", file=sys.stderr)
        sys.exit(1)
    if mode == "ignore":
        sys.exit(0)
    server = args[1] if len(args) > 1 else "https://index.docker.io/v1/"
    d = os.environ.get("DOCKER_CONFIG") or os.path.join(os.path.expanduser("~"), ".docker")
    p = os.path.join(d, "config.json")
    if os.path.exists(p):
        with open(p) as f:
            c = json.load(f)
        (c.get("auths") or {}).pop(server, None)
        with open(p, "w") as f:
            json.dump(c, f)
    """)

# A credential store that keeps whatever FAKE_STORE lists (erase does nothing).
FAKE_HELPER = textwrap.dedent("""\
    #!/usr/bin/env python3
    import os, sys
    if sys.argv[1:] == ["list"]:
        if os.environ.get("FAKE_STORE") == "broken":
            sys.exit(1)
        print(os.environ.get("FAKE_STORE", "{}"))
    """)

RUNNER_CONFIG = {"auths": {DEFAULT: {"auth": "ZmFrZTpmYWtl"}}}


@unittest.skipUnless(shutil.which("bash") and shutil.which("python3"), "needs bash and python3")
class AnonymousScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        (self.home / ".docker").mkdir(parents=True)
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        for name, body in (("docker", FAKE_DOCKER), ("docker-credential-fake", FAKE_HELPER)):
            (bin_ / name).write_text(body)
            (bin_ / name).chmod(0o755)
        self.env = {"PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "HOME": str(self.home)}

    def config(self, value):
        p = self.home / ".docker" / "config.json"
        p.write_text(value if isinstance(value, str) else json.dumps(value))
        return p

    def run_script(self, **env):
        return subprocess.run(["bash", str(SCRIPT)], env={**self.env, **env},
                              capture_output=True, text=True, timeout=60)

    def assertPasses(self, r):
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Docker Hub pulls are anonymous", r.stdout)

    def assertFails(self, r, text):
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn(text, r.stderr)

    def test_runner_login_is_removed(self):
        p = self.config(RUNNER_CONFIG)
        self.assertPasses(self.run_script())
        self.assertEqual(json.loads(p.read_text())["auths"], {})

    def test_every_docker_hub_key_form_is_removed_and_others_kept(self):
        p = self.config({"auths": {"docker.io": {}, "registry-1.docker.io": {},
                                   "https://INDEX.docker.io/v1/": {}, "ghcr.io": {"auth": "x"}}})
        self.assertPasses(self.run_script())
        self.assertEqual(list(json.loads(p.read_text())["auths"]), ["ghcr.io"])

    def test_no_config_is_anonymous(self):
        self.assertPasses(self.run_script())

    def test_unreadable_config_fails(self):
        self.config("{not json")
        self.assertFails(self.run_script(), "can't read")

    def test_config_of_the_wrong_shape_fails(self):
        for bad in ([], {"auths": []}, {"credHelpers": "x"}, {"credsStore": 1}):
            with self.subTest(bad=bad):
                self.config(bad)
                self.assertFails(self.run_script(), "::error::")

    def test_cred_helper_for_docker_hub_fails(self):
        self.config({"credHelpers": {"docker.io": "fake", "ghcr.io": "fake"}})
        self.assertFails(self.run_script(), "docker.io")

    def test_cred_helper_for_other_registries_passes(self):
        self.config({"credHelpers": {"ghcr.io": "fake"}})
        self.assertPasses(self.run_script())

    def test_creds_store_holding_docker_hub_fails(self):
        self.config({"credsStore": "fake"})
        self.assertFails(self.run_script(FAKE_STORE=json.dumps({DEFAULT: "u"})), DEFAULT)

    def test_creds_store_without_docker_hub_passes(self):
        self.config({"credsStore": "fake"})
        self.assertPasses(self.run_script(FAKE_STORE=json.dumps({"ghcr.io": "u"})))

    def test_creds_store_that_cannot_be_listed_fails(self):
        self.config({"credsStore": "fake"})
        self.assertFails(self.run_script(FAKE_STORE="broken"), "can't be listed")
        self.config({"credsStore": "missing"})
        self.assertFails(self.run_script(), "can't be listed")

    def test_login_that_survives_logout_fails(self):
        self.config(RUNNER_CONFIG)
        self.assertFails(self.run_script(FAKE_DOCKER="ignore"), "still configured")

    def test_failing_logout_fails(self):
        self.config(RUNNER_CONFIG)
        self.assertFails(self.run_script(FAKE_DOCKER="fail"), "logout broke")

    def test_docker_config_env_is_honoured(self):
        alt = self.tmp / "alt"
        alt.mkdir()
        (alt / "config.json").write_text(json.dumps(RUNNER_CONFIG))
        self.assertPasses(self.run_script(DOCKER_CONFIG=str(alt)))
        self.assertEqual(json.loads((alt / "config.json").read_text())["auths"], {})


DOCKER_USE = re.compile(
    r"docker\s+(build|buildx|run|pull|create)\b|docker/(build-push|setup-buildx)-action"
    r"|scripts/(build|integration)\.sh|run_stack\.sh|sdk_runtime\.sh")
IMAGE = re.compile(r"^\s*(?:-\s*)?image:\s*['\"]?([^'\"\s#]+)")
JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$")


def jobs(path):
    """{job id: [(line number, text)]} for a workflow, comments dropped."""
    out, current, in_jobs = {}, None, False
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip().startswith("#") or not line.strip():
            continue
        if re.match(r"^\S", line):
            in_jobs, current = line.startswith("jobs:"), None
            continue
        m = JOB.match(line) if in_jobs else None
        if m:
            current = m.group(1)
            out[current] = []
        elif current:
            out[current].append((n, line))
    return out


def docker_hub_ref(ref):
    """True when an image reference resolves to Docker Hub."""
    if ref.startswith("${{"):
        return False
    first = ref.split("/", 1)[0]
    if "/" not in ref or not ("." in first or ":" in first or first == "localhost"):
        return True
    return first in ("docker.io", "index.docker.io", "registry-1.docker.io")


class WorkflowTests(unittest.TestCase):
    def test_docker_hub_ref(self):
        for ref in ("postgres:13", "alexxit/go2rtc", "docker.io/library/python:3.13"):
            self.assertTrue(docker_hub_ref(ref), ref)
        for ref in ("mirror.gcr.io/library/postgres:13", "ghcr.io/x/y:1", "localhost:5000/a",
                    "${{ inputs.image }}"):
            self.assertFalse(docker_hub_ref(ref), ref)

    def test_jobs_parser_sees_these_workflows(self):
        found = {(p.name, j) for p in WORKFLOWS.glob("*.yml") for j in jobs(p)}
        self.assertTrue(found)

    def test_no_image_comes_from_docker_hub(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for job, lines in jobs(path).items():
                for n, line in lines:
                    m = IMAGE.match(line)
                    if m:
                        with self.subTest(f"{path.name}:{n}"):
                            self.assertFalse(docker_hub_ref(m.group(1)),
                                             f"{path.name}:{n} ({job}) pulls {m.group(1)} from Docker Hub; "
                                             "use mirror.gcr.io/library/<image>")

    def test_docker_jobs_drop_the_runner_login_first(self):
        checked = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for job, lines in jobs(path).items():
                uses = [n for n, line in lines if DOCKER_USE.search(line)]
                if not uses or (path.name, job) in EXEMPT:
                    continue
                checked += 1
                guard = [n for n, line in lines if "scripts/ci_dockerhub_anonymous.sh" in line]
                with self.subTest(f"{path.name}:{job}"):
                    self.assertTrue(guard and guard[0] < uses[0],
                                    f"{path.name} job {job} uses Docker at line {uses[0]} without running "
                                    "scripts/ci_dockerhub_anonymous.sh first")
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()
