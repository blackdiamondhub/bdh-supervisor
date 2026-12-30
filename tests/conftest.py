import uuid
from datetime import datetime

import pytest

from bdh_supervisor import templates as T
from bdh_supervisor.catalog import NeedsNewerHub
from bdh_supervisor.config import Config
from bdh_supervisor.driver import ContainerState, DriverError, RuntimeDriver, token_fingerprint
from bdh_supervisor.hublevel import Answer
from bdh_supervisor.manager import zone
from bdh_supervisor.models import ImageRef

TOKEN = "ab" * 32
SUP_TOKEN = "s" * 40
PREFIX = "ghcr.io/blackdiamondhub/"
BASE = PREFIX + "bdh-app-runtime@sha256:" + "b" * 64


def local_ts(text, tz="America/Vancouver"):
    """Unix time of `text` (`YYYY-MM-DD HH:MM[:SS]`) in `tz`."""
    fmt = "%Y-%m-%d %H:%M:%S" if text.count(":") == 2 else "%Y-%m-%d %H:%M"
    return datetime.strptime(text, fmt).replace(tzinfo=zone(tz)).timestamp()


class FakeHub:
    """The hub's live level (hublevel.HubLevel): ``level`` and ``definite``
    (False: the hub didn't answer). ``asks`` counts the probes. ``script``: Answers handed out one per
    probe, whichever method asks (a hub changing between probes), before ``value``/``legacy`` apply."""

    def __init__(self, level=0, definite=True):
        self.value, self.definite, self.asks = level, definite, 0
        self.legacy = True  # what the hub's level answer says about legacy_ha
        self.script = []

    def answer(self, fresh=False):
        self.asks += 1
        if self.script:
            return self.script.pop(0)
        if not self.definite:
            return Answer(0, False, None)
        return Answer(self.value, True, self.legacy)

    def legacy_ha(self):
        return self.answer(True).legacy_ha

    def get(self, fresh=False):
        got = self.answer(fresh)
        return got.level, got.definite

    def level(self):
        return self.get()[0]


@pytest.fixture(autouse=True)
def hub(monkeypatch):
    """Every Manager built in a test gets this hub (never a real HTTP probe)."""
    fake = FakeHub()
    monkeypatch.setattr("bdh_supervisor.manager.HubLevel", lambda cfg: fake)
    return fake


def image_for(app_id, version, build=""):
    digest = format(abs(hash((app_id, version, build))), "x").rjust(64, "0")[:64]
    return f"{PREFIX}bdh-app-{app_id}@sha256:{digest}"


class FakeCatalog:
    """Each (app, version) is one image; bump ``builds[app]`` to simulate a rebuild."""

    def __init__(self):
        self.calls = []
        self.error = None
        self.builds = {}
        # The rebuild check (#505): whole-catalog reads and what `check` says.
        self.loads = 0
        self.load_error = None
        self.load_delay = 0  # seconds each read takes on `clock`
        self.clock = None
        self.newer = set()  # apps with a newer version that wins over a rebuild
        self.widen = {}  # app -> what its new build asks for beyond the installed manifest
        self.checked = []  # (app, read number) per check
        self.min_hub = {}  # (app, version) -> the entry's min_hub

    def _needs_hub(self, app_id, version, hub_level):
        need = self.min_hub.get((app_id, version), 0)
        if need and need > (hub_level() if callable(hub_level) else hub_level):
            raise NeedsNewerHub(f"{app_id} {version} needs a newer hub")

    def image(self, app_id, version, hub_api, force=True, hub_level=0):
        self.calls.append((app_id, version, hub_api))
        if self.error:
            raise self.error
        self._needs_hub(app_id, version, hub_level)
        build = self.builds.get(app_id, "")
        return ImageRef(version, image_for(app_id, version, build), BASE, build,
                        self.min_hub.get((app_id, version), 0))

    def load(self, force=False):
        self.loads += 1
        if self.clock is not None and self.load_delay:
            self.clock.advance(self.load_delay)
        if self.load_error:
            raise self.load_error
        # A snapshot: a check against this read sees the catalog as it was then.
        return {"read": self.loads, "builds": dict(self.builds), "newer": set(self.newer)}

    def check(self, data, app_id, version, hub_api, manifest, hub_level=0):
        assert data and "read" in data
        self.checked.append((app_id, data["read"]))
        if getattr(self.image, "__func__", None) is FakeCatalog.image:
            self.calls.append((app_id, version, hub_api))
            if self.error:
                raise self.error
            self._needs_hub(app_id, version, hub_level)
            build = data["builds"].get(app_id, "")
            ref = ImageRef(version, image_for(app_id, version, build), BASE, build,
                           self.min_hub.get((app_id, version), 0))
        else:  # a test replaced image(): follow it
            ref = self.image(app_id, version, hub_api, False, hub_level)
        wider = list(self.widen.get(app_id) or [])
        return {"ref": ref, "newer": app_id in data["newer"], "blocked": "needs_approval" if wider else "",
                "widened": wider}


class FakeVerifier:
    def __init__(self):
        self.verified = []
        self.error = None

    def verify(self, ref):
        if self.error:
            raise self.error
        self.verified.append(ref.image)


class FakeDriver(RuntimeDriver):
    """Keeps containers as dicts; tests flip ``crash``/``healthy`` to drive it."""

    def __init__(self):
        self.calls = []
        self.containers = {}
        self.orphans = {}  # app id -> companion names left without the app's own container (a partial retire)
        self.manifests = {}
        self.pull_error = None
        self.snapshot_error = None
        self.start_error = None
        self.healthy = True
        self.images = {}  # image id -> app id
        self.removed_images = []
        # Leftover data: volume name -> {"labels", "created"}; tests add foreign
        # ones directly. ``mounted`` names are in use; ``remove_results`` maps a
        # name to scripted ``remove_volume`` replies: a reply, or ``(reply, after)``
        # where ``after`` is True/"gone" (the volume went anyway), "replaced" (a
        # new owned volume under the same name) or "foreign" (an unowned one).
        self.volumes = {}
        self.mounted = set()
        self.remove_results = {}
        self.list_error = None
        self.created_at = "2026-12-05T10:00:00Z"
        # Pull timing and failures per app (the timed nightly test).
        self.clock = None
        self.pull_seconds = 0
        self.pull_delay = {}
        self.pull_fail = {}
        self.snapshot_hook = None
        self.forward_hook = None

    def make_volume(self, app_id, role, nonce=True, created=None, name=None):
        labels = T.labels(app_id, role, {T.VOLUME_ID_LABEL: uuid.uuid4().hex} if nonce else None)
        name = name or T.DATA_ROLES[role](app_id)
        self.volumes[name] = {"labels": labels, "created": created or self.created_at}
        return name

    def _ensure_volume(self, app_id, role):
        if T.DATA_ROLES[role](app_id) not in self.volumes:
            self.make_volume(app_id, role)

    def data_volumes(self, app_id=None):
        self.calls.append(("data_volumes", app_id))
        if self.list_error:
            raise DriverError(self.list_error)
        out = []
        for name, v in self.volumes.items():
            owner = T.owned_volume(name, v["labels"])
            if owner and (app_id is None or owner[0] == app_id):
                out.append({"app_id": owner[0], "name": name, "role": owner[1],
                            "labels": dict(v["labels"]), "created": v["created"]})
        return out

    def volumes_in_use(self, names):
        self.calls.append(("volumes_in_use", tuple(names)))
        return [n for n in names if n in self.mounted]

    def remove_volume(self, name):
        self.calls.append(("remove_volume", name))
        pending = self.remove_results.get(name)
        if pending:
            # A scripted reply, optionally with the volume gone anyway
            # (a lost or misleading acknowledgement).
            reply, after = pending.pop(0) if isinstance(pending[0], tuple) else (pending.pop(0), False)
            if after:
                old = self.volumes.pop(name, None)
            if after == "replaced":
                self.make_volume(old["labels"]["bdh.app"], old["labels"]["bdh.role"], name=name)
            elif after == "foreign":
                self.volumes[name] = {"labels": {}, "created": old["created"]}
            return reply
        if name not in self.volumes:
            return "not_found"
        if name in self.mounted:
            return "in_use"
        del self.volumes[name]
        return "removed"

    def manifest_for(self, app_id, **extra):
        manifest = {"id": app_id, "api_version": 2, "network": "none", "lifecycle": "on_demand",
                    "memory_mb": 96, "companions": [], "permissions": []}
        manifest.update(extra)
        self.manifests[app_id] = manifest
        return manifest

    def prepare(self):
        self.calls.append(("prepare",))
        return {"firewall": True}

    def refresh_companions(self):
        self.calls.append(("refresh_companions",))

    @staticmethod
    def image_id(image):
        return "sha256:id-" + image.rsplit(":", 1)[1][-12:]

    def pull(self, app_id, ref):
        self.calls.append(("pull", app_id, ref.image))
        if self.clock is not None:
            self.clock.advance(self.pull_delay.get(app_id, self.pull_seconds))
        if self.pull_error:
            raise DriverError(self.pull_error)
        if app_id in self.pull_fail:
            raise DriverError(self.pull_fail[app_id])
        image_id = self.image_id(ref.image)
        self.images[image_id] = app_id
        manifest = dict(self.manifests.get(app_id) or self.manifest_for(app_id))
        manifest["version"] = ref.version
        return {"manifest": manifest, "image_id": image_id}

    def snapshot(self, app_id, image):
        self.calls.append(("snapshot", app_id, image))
        if self.snapshot_hook:
            self.snapshot_hook(app_id)
        if self.snapshot_error:
            raise DriverError(self.snapshot_error)
        self.volumes.pop(T.snapshot_volume(app_id), None)
        self._ensure_volume(app_id, "data")
        self._ensure_volume(app_id, "snapshot")

    def restore(self, app_id, image):
        self.calls.append(("restore", app_id, image))
        self._ensure_volume(app_id, "data")

    def gc(self, app_id, keep):
        self.calls.append(("gc", app_id, frozenset(keep)))
        # Like Docker: an image a container (running or stopped) was made from isn't removed.
        used = {c["image"] for c in self.containers.values()}
        removed = [i for i, a in self.images.items() if a == app_id and i not in keep and i not in used]
        for i in removed:
            del self.images[i]
        self.removed_images += removed
        return removed

    def retire(self, app_id):
        self.calls.append(("retire", app_id))
        c = self.containers.get(app_id)
        if c is not None and c["running"]:
            return []
        orphans = self.orphans.pop(app_id, [])
        if c is None:
            return [T.container_name(app_id, n) for n in orphans]
        del self.containers[app_id]
        return [T.container_name(app_id)] + [T.container_name(app_id, n) for n in [*c["companions"], *orphans]]

    def start(self, plan):
        self.calls.append(("start", plan))
        if self.start_error:
            raise DriverError(self.start_error)
        self._ensure_volume(plan.app_id, "data")
        self.orphans.pop(plan.app_id, None)  # like Docker's start: every container of the app is replaced
        self.containers[plan.app_id] = {"running": True, "plan": plan, "exit": None, "oom": False,
                                        "image": self.image_id(plan.image), "ref": plan.image,
                                        "token": plan.token,
                                        "companions": {n: True for n in plan.companions}, "stale": [],
                                        "outdated": []}

    def stop(self, app_id):
        self.calls.append(("stop", app_id))
        if app_id in self.containers:
            self.containers[app_id]["running"] = False
            self.containers[app_id]["exit"] = 0
            self.containers[app_id]["companions"] = {n: False for n in self.containers[app_id]["companions"]}

    def remove(self, app_id, purge_data=False):
        self.calls.append(("remove", app_id, purge_data))
        self.containers.pop(app_id, None)
        self.orphans.pop(app_id, None)
        if purge_data:
            for role in T.DATA_ROLES.values():
                self.volumes.pop(role(app_id), None)

    def has_containers(self, app_id):
        self.calls.append(("has_containers", app_id))
        if self.list_error:
            raise DriverError(self.list_error)
        return app_id in self.containers or bool(self.orphans.get(app_id))

    def crash(self, app_id, code=1, oom=False):
        self.containers[app_id].update(running=False, exit=code, oom=oom)

    def state(self, app_id, plan=None):
        c = self.containers.get(app_id)
        if c is None:
            return ContainerState()
        return ContainerState(exists=True, running=c["running"], exit_code=c["exit"], oom_killed=c["oom"],
                              image_id=c["image"], status="running" if c["running"] else "exited",
                              token_fp=token_fingerprint(c.get("token") or ""),
                              image_ref=c.get("ref", ""), token_id=T.token_id(c.get("token")),
                              companions=dict(c["companions"]), stale_companions=list(c["stale"]),
                              outdated=list(c["outdated"]) if plan else [])

    def logs(self, app_id, lines):
        return f"{app_id} log line\n" * min(lines, 3)

    def stats(self, app_id):
        return {"memory_bytes": 50 << 20, "working_set_bytes": 40 << 20} if app_id in self.containers else {}

    def health(self, plan, timeout=2.0):
        c = self.containers.get(plan.app_id)
        return bool(c and c["running"] and self.healthy)

    def forward(self, plan, method, path, headers, body, timeout, deadline=None):
        """Answers as the container running now; ``forward_hook(plan)`` runs first (tests block in it)."""
        self.calls.append(("forward", plan.app_id, method, path, dict(headers), body))
        if self.forward_hook:
            self.forward_hook(plan)
        c = self.containers.get(plan.app_id)
        if not (c and c["running"]):
            raise DriverError(f"{plan.app_id} unreachable")
        return 200, "application/json", f'{{"built_from": "{c['image']}"}}'.encode()

    def started(self):
        return [c[1] for c in self.calls if c[0] == "start"]

    def named(self, name):
        return [c for c in self.calls if c[0] == name]


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def cfg(tmp_path):
    return Config(token=SUP_TOKEN, state_dir=str(tmp_path / "state"), catalog_url="https://example.test/c.json",
                  start_timeout=2, reconcile_interval=1, dns_check=False)


@pytest.fixture
def driver():
    return FakeDriver()


@pytest.fixture
def catalog():
    return FakeCatalog()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def verifier():
    return FakeVerifier()
