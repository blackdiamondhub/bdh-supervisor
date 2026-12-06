import pytest
from fastapi.testclient import TestClient

from bdh_supervisor.api import create_app

from .conftest import SUP_TOKEN, TOKEN, image_for


@pytest.fixture
def client(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        c.manager = app.state.manager
        yield c


def body(**kw):
    base = {"version": "1.0.0", "token": TOKEN, "slot": 1, "network": "none"}
    base.update(kw)
    return base


def test_auth_required(client):
    for headers in ({"Authorization": ""}, {"Authorization": "Bearer wrong"}, {"Authorization": SUP_TOKEN}):
        assert client.get("/healthz", headers=headers).status_code == 401
    health = client.get("/healthz")
    assert health.status_code == 200 and health.json()["attestation"] == "required"


def test_docs_are_disabled(client):
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(path).status_code == 404


@pytest.mark.parametrize("bad", [
    {"token": "x" * 64}, {"slot": 254}, {"slot": -1}, {"network": "host"}, {"version": "../1"},
    {"time_zone": "$(reboot)"}, {"hub_brand": {"x": "y" * 5000}},
    {"image": "alpine"}, {"volumes": ["/:/host"]}, {"privileged": True},
])
def test_put_validation(client, bad):
    assert client.put("/apps/hello", json=body(**bad)).status_code == 422


@pytest.mark.parametrize("app_id", ["Hello", "a.b", "-x"])
def test_bad_app_id(client, app_id):
    assert client.put(f"/apps/{app_id}", json=body()).status_code == 422


def test_full_lifecycle(client, driver):
    r = client.put("/apps/hello", json=body(hub_brand={"name": "BDL"}))
    assert r.status_code == 202
    assert r.json()["upstream"] == "http://10.213.1.2:8000"
    assert client.get("/apps").json()["apps"][0]["app_id"] == "hello"
    # TestClient runs background tasks on its own loop; wait for the install.
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == "installed":
            break
    assert client.get("/apps/hello").json()["status"] == "installed"

    r = client.post("/apps/hello/start")
    assert r.status_code == 200 and r.json()["healthy"] is True
    assert client.get("/apps/hello").json()["running"] is True
    assert client.get("/apps/hello/health").json()["healthy"] is True
    assert client.post("/apps/hello/activity").json()["running"] is True
    assert client.get("/apps/hello/logs?lines=2").text == "hello log line\n" * 2
    assert client.get("/apps/hello/logs?lines=5000").status_code == 422
    assert client.get("/apps/hello/stats").json()["working_set_bytes"] == 40 << 20
    assert client.post("/apps/hello/restart").json()["healthy"] is True
    assert client.post("/apps/hello/stop").json()["desired"] == "stopped"
    assert client.put("/apps/other", json=body()).status_code == 409
    assert client.delete("/apps/hello?purge_data=true").json() == {"deleted": "hello", "purged_data": True}
    assert client.get("/apps/hello").status_code == 404
    assert client.get("/apps/hello/logs").status_code == 404


def test_an_unknown_app_is_named_in_an_explicit_body(client):
    """The hub accepts "the app is gone" only from this body naming the app it asked about (hub M2):
    GET and DELETE both answer it; a route the supervisor doesn't have answers a plain 404."""
    for r in (client.get("/apps/nope"), client.delete("/apps/nope"), client.delete("/apps/nope?purge_data=true")):
        assert r.status_code == 404
        assert r.json()["error"] == "app_not_found" and r.json()["app"] == "nope"
    other = client.get("/no-such-route")
    assert other.status_code == 404 and "error" not in other.json()


def _unknown(r, app_id):
    return r.status_code == 503 and r.json()["error"] == "app_state_unknown" and r.json()["app"] == app_id


def test_no_record_but_a_container_is_not_app_not_found(client, driver):
    """The record is gone (an emptied registry) but Docker still has the app's container, running or
    stopped: GET and DELETE answer app_state_unknown, never app_not_found (the hub keeps the
    appliances). Once Docker has none, they answer app_not_found."""
    assert client.put("/apps/hello", json=body()).status_code == 202
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == "installed":
            break
    r = client.post("/apps/hello/start")
    assert r.json().get("healthy") is True, r.json()
    assert driver.containers["hello"]["running"]
    client.manager.apps.clear()  # the registry lost its record
    for running in (True, False):
        driver.containers["hello"]["running"] = running
        for r in (client.get("/apps/hello"), client.delete("/apps/hello"), client.delete("/apps/hello?purge_data=true"),
                  client.get("/apps/hello/health")):
            assert _unknown(r, "hello"), r.json()
    assert "hello" in driver.containers  # nothing was removed on a guess
    driver.list_error = "docker is down"
    driver.containers.pop("hello")
    assert _unknown(client.get("/apps/hello"), "hello")
    assert _unknown(client.delete("/apps/hello"), "hello")
    driver.list_error = None
    for r in (client.get("/apps/hello"), client.delete("/apps/hello")):
        assert r.status_code == 404 and r.json()["error"] == "app_not_found" and r.json()["app"] == "hello"


@pytest.mark.parametrize("state", ["missing", "corrupt"])
def test_a_lost_state_file_with_a_live_container_is_unknown(cfg, driver, catalog, verifier, state):
    """A missing or corrupt apps.json starts the supervisor with no records; a container it ran before
    is still there, so the app isn't confirmed gone."""
    from pathlib import Path

    path = Path(cfg.state_dir) / "apps.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if state == "corrupt":
        path.write_text("{not json")
    driver.containers["hello"] = {"running": True, "plan": None, "exit": None, "oom": False, "image": "x",
                                  "token": TOKEN, "companions": {}, "stale": [], "outdated": []}
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        assert app.state.manager.apps == {}
        assert _unknown(c.get("/apps/hello"), "hello")
        assert _unknown(c.delete("/apps/hello"), "hello")
        assert c.get("/apps/other").json()["error"] == "app_not_found"


def test_start_not_installed_is_conflict(client, catalog):
    from bdh_supervisor.catalog import CatalogError

    catalog.error = CatalogError("missing")
    client.put("/apps/hello", json=body())
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == "failed":
            break
    assert client.post("/apps/hello/start").status_code == 409


def test_driver_errors_are_502(client, driver):
    client.put("/apps/hello", json=body())
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == "installed":
            break
    driver.start_error = "docker said no"
    r = client.post("/apps/hello/start")
    assert r.status_code == 502 and "docker said no" in r.json()["detail"]


def wait_status(client, status):
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == status:
            break
    assert client.get("/apps/hello").json()["status"] == status


def test_rollback_and_catalog_refresh(client, driver, catalog):
    client.put("/apps/hello", json=body())
    wait_status(client, "installed")
    assert client.post("/apps/hello/rollback").status_code == 409
    client.put("/apps/hello", json=body(version="1.1.0"))
    wait_status(client, "installed")
    r = client.post("/apps/hello/rollback")
    assert r.status_code == 200 and r.json()["installed_version"] == "1.0.0"
    assert client.post("/catalog/refresh").json() == {"rebuild_available": []}
    assert client.post("/runtime/refresh").status_code == 404


def test_holds_and_wakes(client):
    client.put("/apps/hello", json=body())
    hold = client.put("/apps/hello/holds/timer:1", json={"until": 9e9, "reason": "Pasta"})
    assert hold.status_code == 200 and hold.json()["holds"]["timer:1"]["reason"] == "Pasta"
    assert client.put("/apps/hello/holds/a%20b", json={"until": 9e9}).status_code == 422
    assert client.put("/apps/hello/holds/x", json={"until": 9e9, "reason": "y" * 121}).status_code == 422
    assert client.delete("/apps/hello/holds/timer:1").json()["holds"] == {}
    assert "AS341" in client.put("/apps/hello/wakes/AS341", json={"at": 9e9}).json()["wakes"]
    assert client.delete("/apps/hello/wakes/AS341").json()["wakes"] == {}
    assert client.put("/apps/nope/holds/x", json={"until": 9e9}).status_code == 404


REBUILT = image_for("hello", "1.0.0", "rebuilt")


@pytest.mark.parametrize("bad", [
    {"expect_image": "alpine"}, {"expect_image": "evil@sha256:" + "0" * 63},
    {"mode": "settings", "expect_image": "alpine"},
    {"generation": 0}, {"generation": 2 ** 31}, {"hub_builds": "maybe"},
])
def test_expect_image_is_a_digest(client, bad):
    """The hub names a build to compare against; it can never choose what is pulled."""
    assert client.put("/apps/hello", json=body(**bad)).status_code == 422


PORTED = "localhost:5000/blackdiamondhub/bdh-app-hello@sha256:" + "a" * 64


def test_every_image_pin_accepts_a_registry_with_a_port():
    """Class check: every digest-pinned field of the API takes the same pattern, so an image from a
    registry with a port (``localhost:5000/...``, as a local registry is) is never refused by one
    route and accepted by another (the handoff rehearsal found the first version refusing it)."""
    import re

    import pydantic

    from bdh_supervisor import api

    pins = []
    for model in vars(api).values():
        if isinstance(model, type) and issubclass(model, pydantic.BaseModel) and model is not pydantic.BaseModel:
            for name, field in model.model_fields.items():
                for meta in field.metadata:
                    pattern = getattr(meta, "pattern", None)
                    if pattern and "sha256" in pattern:
                        pins.append((model.__name__, name, pattern))
    assert {(m, n) for m, n, _p in pins} >= {("InstallRequest", "expect_image"), ("RollbackRequest", "expect_image")}
    for model, name, pattern in pins:
        assert pattern == api.IMAGE_PIN, f"{model}.{name} has its own image pattern"
    assert re.match(api.IMAGE_PIN, PORTED)
    for bad in ("localhost:5000/hello:1.0", "hello@sha256:" + "a" * 63, "Hello@sha256:" + "a" * 64, ""):
        assert not re.match(api.IMAGE_PIN, bad), bad


def test_a_ported_registry_pin_reaches_the_manager(client):
    """Through HTTP: not a 422 (the catalog decides whether it is the build it lists)."""
    assert client.put("/apps/hello", json=body(expect_image=PORTED)).status_code != 422
    assert client.post("/apps/hello/rollback", json={"expect_image": PORTED, "token": "ab" * 32}).status_code != 422


def test_healthz_says_builds_are_paired(client):
    assert client.get("/healthz").json()["paired_builds"] == 2


def test_a_settings_write_may_name_its_build(client):
    """Paired builds 2: a token write names the build it is for (checked by the manager, not a 422)."""
    assert client.put("/apps/hello", json=body(mode="settings", expect_image=REBUILT)).status_code != 422


def test_an_unpinned_connector_install_is_a_400(client):
    r = client.put("/apps/hello", json=body(hub_builds=True))
    assert r.status_code == 400 and r.json()["kind"] == "expect_image_required"


@pytest.mark.parametrize("bad", [
    {"expect_image": "alpine", "token": "ab" * 32}, {"expect_image": REBUILT, "token": "nope"},
    {"expect_image": REBUILT}, {"expect_image": REBUILT, "token": "ab" * 32, "image": REBUILT},
])
def test_rollback_body_is_checked(client, bad):
    assert client.post("/apps/hello/rollback", json=bad).status_code == 422

