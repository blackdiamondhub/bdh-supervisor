from unittest import mock

import pytest

from bdh_supervisor.docker_driver import DockerDriver
from bdh_supervisor.driver import DriverError
from bdh_supervisor.models import AppPlan

IMAGE = "ghcr.io/blackdiamondlodge/bdh-app-cameras@sha256:" + "c" * 64


def _driver(cfg, missing=()):
    d = DockerDriver(cfg, client=mock.MagicMock())
    calls = []

    def ensure(image):
        calls.append(("pull", image))
        if image in missing:
            raise DriverError(f"No such image: {image}")

    d._ensure_image = ensure
    d._ensure_volume = lambda *a: None
    d._remove_app_containers = lambda app_id: calls.append(("remove", app_id))
    d._remove_network = lambda app_id: None
    d._create = lambda spec, start=False: calls.append(("create", spec["image"]))
    return d, calls


def _plan():
    return AppPlan(app_id="cameras", version="2.0.0", image=IMAGE, slot=0, network="lan",
                   memory_mb=96, token="ab" * 32, companions=("go2rtc", "aec"))


def test_start_pulls_companion_images(cfg):
    d, calls = _driver(cfg)
    d.start(_plan())
    assert ("pull", cfg.go2rtc_image) in calls
    assert calls.index(("pull", cfg.go2rtc_image)) < calls.index(("create", cfg.go2rtc_image))
    assert calls.index(("pull", cfg.aec_image)) < calls.index(("remove", "cameras"))
    assert calls.index(("create", cfg.aec_image)) < calls.index(("create", IMAGE))


def test_missing_companion_image_leaves_running_app_alone(cfg):
    d, calls = _driver(cfg, missing={cfg.go2rtc_image})
    with pytest.raises(DriverError):
        d.start(_plan())
    assert not [c for c in calls if c[0] in ("remove", "create")]


def test_state_flags_companions_on_an_old_image(cfg):
    from docker.errors import NotFound

    d = DockerDriver(cfg, client=mock.MagicMock())
    containers = {
        "bdh-app-cameras": {"State": {"Running": True}, "Image": "sha256:app"},
        "bdh-app-cameras-go2rtc": {"State": {"Running": True}, "Image": "sha256:go2rtc-new"},
        "bdh-app-cameras-aec": {"State": {"Running": True}, "Image": "sha256:aec-old"},
    }

    def inspect(name):
        if name not in containers:
            raise NotFound(name)
        return containers[name]

    d.api.inspect_container.side_effect = inspect
    d._image_id = {cfg.go2rtc_image: "sha256:go2rtc-new", cfg.aec_image: "sha256:aec-new"}.get
    assert d.state("cameras").stale_companions == ["aec"]


def _live(cfg, plan):
    """A DockerDriver whose containers are what ``start(plan)`` created."""
    from docker.errors import NotFound

    d = DockerDriver(cfg, client=mock.MagicMock())
    containers = {}

    def create(image, name, labels, **kw):
        containers[name] = {"State": {"Running": True}, "Image": "sha256:x", "Config": {"Labels": labels}}
        return {"Id": name}

    def inspect(name):
        if name not in containers:
            raise NotFound(name)
        return containers[name]

    d.api.create_container.side_effect = create
    d.api.inspect_container.side_effect = inspect
    d._image_id = lambda ref: None
    d._ensure_image = d._ensure_volume = lambda *a: None
    d._remove_app_containers = d._remove_network = lambda app_id: None
    d.start(plan)
    return d, containers


def test_state_unchanged_spec_is_not_outdated(cfg):
    d, _ = _live(cfg, _plan())
    assert d.state("cameras", _plan()).outdated == []
    assert d.state("cameras").outdated == []


def test_state_flags_containers_from_an_older_template(cfg, monkeypatch):
    """A supervisor update that changes a template (here go2rtc's listen
    address) must reach running containers."""
    from bdh_supervisor import templates as T

    d, _ = _live(cfg, _plan())
    old = T.go2rtc_config
    monkeypatch.setattr(T, "go2rtc_config", lambda c, p: {**old(c, p), "api": {"listen": ":11900"}})
    assert d.state("cameras", _plan()).outdated == ["go2rtc"]


def test_state_flags_changed_app_env_and_unstamped_containers(cfg):
    import dataclasses

    d, containers = _live(cfg, _plan())
    other = dataclasses.replace(cfg, lan_aec_port_base=cfg.lan_aec_port_base + 1)
    d.cfg = other
    assert d.state("cameras", _plan()).outdated == ["app", "aec"]
    d.cfg = cfg
    del containers["bdh-app-cameras-go2rtc"]["Config"]["Labels"]["bdh.spec"]
    assert d.state("cameras", _plan()).outdated == ["go2rtc"]


def test_state_flags_companions_the_plan_dropped(cfg):
    import dataclasses

    d, _ = _live(cfg, _plan())
    assert d.state("cameras", dataclasses.replace(_plan(), companions=("go2rtc",))).outdated == ["app", "aec"]


OLD_REPO = "ghcr.io/blackdiamondlodge/bdh-app-cameras"
NEW_REPO = "ghcr.io/blackdiamondhub/bdh-app-cameras"


def _both_orgs(cfg):
    import dataclasses

    return dataclasses.replace(cfg, image_prefixes=("ghcr.io/blackdiamondhub/", "ghcr.io/blackdiamondlodge/"))


def test_gc_collects_images_named_under_either_org(cfg):
    d = DockerDriver(_both_orgs(cfg), client=mock.MagicMock())
    dual = {"Id": "sha256:dual", "RepoDigests": [f"{OLD_REPO}@sha256:1", f"{NEW_REPO}@sha256:1"],
            "RepoTags": [f"{OLD_REPO}@sha256:1", f"{NEW_REPO}@sha256:1"]}
    new_only = {"Id": "sha256:new", "RepoDigests": [f"{NEW_REPO}@sha256:2"], "RepoTags": []}
    shared = {"Id": "sha256:shared", "RepoDigests": [f"{NEW_REPO}@sha256:3", "ghcr.io/evil/x@sha256:3"]}
    current = {"Id": "sha256:current", "RepoDigests": [f"{NEW_REPO}@sha256:4"]}
    listing = {OLD_REPO: [dual], NEW_REPO: [dual, new_only, shared, current]}
    d.api.images.side_effect = lambda name, all: listing[name]
    assert sorted(d.gc("cameras", {"sha256:current"})) == ["sha256:dual", "sha256:new"]
    calls = [c.args[0] for c in d.api.remove_image.call_args_list]
    # The dual-named image loses one name first (Docker won't delete an image in
    # two repositories by id), then goes; each image is removed only once.
    assert calls == [f"{NEW_REPO}@sha256:1", "sha256:dual", "sha256:new"]
    assert {c.kwargs["name"] for c in d.api.images.call_args_list} == {OLD_REPO, NEW_REPO}


def test_renamed_image_does_not_make_containers_outdated(cfg):
    import dataclasses

    d, _ = _live(_both_orgs(cfg), _plan())
    renamed = dataclasses.replace(_plan(), image=IMAGE.replace("blackdiamondlodge", "blackdiamondhub"))
    assert d.state("cameras", renamed).outdated == []
    rebuilt = dataclasses.replace(_plan(), image=IMAGE.replace("c" * 64, "d" * 64))
    assert d.state("cameras", rebuilt).outdated == ["app"]
    foreign = dataclasses.replace(_plan(), image=IMAGE.replace("blackdiamondlodge", "evil"))
    assert d.state("cameras", foreign).outdated == ["app"]


def test_prepare_repulls_companion_tags_best_effort(cfg):
    from docker.errors import APIError

    d = DockerDriver(cfg, client=mock.MagicMock())
    d._ensure_image = d._ensure_network = lambda *a: None
    d.apply_firewall = lambda: True
    d._ensure_gateway = lambda: None
    d.api.pull.side_effect = lambda ref: (_ for _ in ()).throw(APIError("offline")) \
        if ref == cfg.go2rtc_image else None
    assert d.prepare()["firewall"] is True
    assert [c.args[0] for c in d.api.pull.call_args_list] == [cfg.go2rtc_image, cfg.aec_image]


# -- leftover data (#477) ----------------------------------------------------------

class _Volumes:
    """docker-py's ``client.volumes`` over a dict, so mounts can be checked."""

    def __init__(self):
        self.made = {}

    def get(self, name):
        from docker.errors import NotFound

        if name not in self.made:
            raise NotFound(name)
        vol = mock.MagicMock()
        vol.remove.side_effect = lambda force=False: self.made.pop(name)
        return vol

    def create(self, name, labels=None):
        self.made[name] = dict(labels or {})


def test_ensure_volume_stamps_a_fresh_nonce(cfg):
    from bdh_supervisor import templates as T

    d = DockerDriver(cfg, client=mock.MagicMock())
    d.client.volumes = vols = _Volumes()
    d._ensure_volume("bdh-app-hello-data", "hello", "data")
    first = vols.made["bdh-app-hello-data"]
    assert T.owned_volume("bdh-app-hello-data", first) == ("hello", "data")
    assert len(first[T.VOLUME_ID_LABEL]) == 32
    d._ensure_volume("bdh-app-hello-data", "hello", "data")  # exists: untouched
    assert vols.made["bdh-app-hello-data"] is first
    del vols.made["bdh-app-hello-data"]
    d._ensure_volume("bdh-app-hello-data", "hello", "data")
    assert vols.made["bdh-app-hello-data"][T.VOLUME_ID_LABEL] != first[T.VOLUME_ID_LABEL]


@pytest.mark.parametrize("action", ["start", "snapshot", "restore"])
def test_every_mount_of_app_data_creates_the_volume_first(cfg, action):
    """Docker would create a missing named volume on mount, without the nonce."""
    d = DockerDriver(cfg, client=mock.MagicMock())
    d.client.volumes = vols = _Volumes()
    d._ensure_image = lambda image: None
    d._remove_app_containers = lambda app_id: None
    d._remove_network = lambda app_id: None
    mounted = []

    def check(spec, *a, **kw):
        for m in spec.get("mounts") or []:
            if m["type"] == "volume":
                assert m["source"] in vols.made, f"{m['source']} mounted before it was created"
                mounted.append(m["source"])
        return (0, "") if a else "cid"

    d._create = check
    d._run_once = check
    if action == "start":
        d.start(_plan())
    elif action == "snapshot":
        d.snapshot("cameras", IMAGE)
    else:
        vols.create("bdh-app-cameras-data-snap", {})
        d.restore("cameras", IMAGE)
    assert "bdh-app-cameras-data" in mounted


def test_data_volumes_lists_only_owned_volumes(cfg):
    from bdh_supervisor import templates as T

    d = DockerDriver(cfg, client=mock.MagicMock())
    good = T.labels("hello", "data", {T.VOLUME_ID_LABEL: "a" * 32})
    d.api.volumes.return_value = {"Volumes": [
        {"Name": "bdh-app-hello-data", "Labels": good, "CreatedAt": "t1"},
        {"Name": "bdh-app-hello-data-snap", "Labels": T.labels("hello", "data"), "CreatedAt": "t1"},
        {"Name": "bdh-app-x-data", "Labels": T.labels("hello", "data"), "CreatedAt": "t1"},
        {"Name": "bdh-app-y-data", "Labels": None, "CreatedAt": "t1"},
    ]}
    assert d.data_volumes("hello") == [{"app_id": "hello", "name": "bdh-app-hello-data", "role": "data",
                                        "labels": good, "created": "t1"}]
    assert d.api.volumes.call_args.kwargs["filters"] == {"label": ["bdh.managed=1", "bdh.app=hello"]}


def test_volume_helpers_map_docker_errors(cfg):
    from docker.errors import APIError, DockerException, NotFound

    from bdh_supervisor.driver import DriverError

    d = DockerDriver(cfg, client=mock.MagicMock())
    conflict = APIError("volume is in use", response=mock.MagicMock(status_code=409))
    other = APIError("boom", response=mock.MagicMock(status_code=500))
    import requests

    results = iter([None, NotFound("gone"), conflict, other, OSError("socket"),
                    requests.exceptions.ReadTimeout("read timed out"), DockerException("no reply")])

    def remove(name):
        r = next(results)
        if r:
            raise r

    d.api.remove_volume.side_effect = remove
    assert [d.remove_volume("v") for _ in range(7)] == ["removed", "not_found", "in_use", "driver",
                                                       "lost", "lost", "lost"]

    d.api.containers.side_effect = lambda all, filters: [{"Id": "c"}] if filters["volume"] == "b" else []
    assert d.volumes_in_use(["a", "b"]) == ["b"]
    assert all(c.kwargs["all"] for c in d.api.containers.call_args_list)

    d.api.volumes.side_effect = APIError("daemon gone")
    with pytest.raises(DriverError):
        d.data_volumes()


def test_has_containers_counts_stopped_ones_and_fails_closed(cfg):
    """An app's containers by its label, running or stopped (``all=True``); Docker that can't be asked
    raises DriverError (the API then answers app_state_unknown, never app_not_found)."""
    from docker.errors import DockerException

    from bdh_supervisor.driver import DriverError

    d = DockerDriver(cfg, client=mock.MagicMock())
    d.client.containers.list.return_value = []
    assert d.has_containers("hello") is False
    _args, kwargs = d.client.containers.list.call_args
    assert kwargs["all"] is True and "bdh.app=hello" in kwargs["filters"]["label"]
    d.client.containers.list.return_value = [mock.MagicMock(status="exited")]
    assert d.has_containers("hello") is True
    d.client.containers.list.side_effect = DockerException("socket gone")
    with pytest.raises(DriverError):
        d.has_containers("hello")
