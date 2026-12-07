"""Every update path covers apps that aren't running (stopped, idle on-demand, never started).

An update of an app that isn't (re)started saves the new build in its record; its next start makes new
containers from the record. The stopped containers of the build it replaced are removed then and
there (``Manager._retire``), so nothing on the host names a build that isn't installed and none pins
an image GC should remove. A leftover from before (or a failed removal) goes at the next supervisor
start (``Manager.sweep_stale``).
"""
import ast
import inspect

import pytest

from bdh_supervisor import manager as manager_module
from bdh_supervisor.driver import DriverError
from bdh_supervisor.manager import IDLE, INSTALLED, Manager

from .conftest import image_for
from .test_manager import installed, request, settle
from .test_rebuild import NEW, OLD, night

NEW_TOKEN = "cd" * 32
V11 = image_for("hello", "1.1.0")


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


# -- the states an app can be in when an update lands ----------------------------------------------

async def never_started(manager, driver):
    pass


async def idle_on_demand(manager, driver):
    await manager.start("hello", wait=False)
    await manager.stop("hello", desired=IDLE)  # what the reconcile loop does after idle_timeout


async def stopped_by_admin(manager, driver):
    await manager.start("hello", wait=False)
    await manager.stop("hello")


async def running_on_demand(manager, driver):
    await manager.start("hello", wait=False)


async def running_always(manager, driver):
    await manager.start("hello", wait=False)


STATES = {"never_started": never_started, "idle_on_demand": idle_on_demand,
          "stopped_by_admin": stopped_by_admin, "running_on_demand": running_on_demand,
          "running_always": running_always}
RUNNING_STATES = {"running_on_demand", "running_always"}


# -- every path that changes the record's build ------------------------------------------------------
# Each: (install kwargs, prepare(manager, catalog) before the state is set, update(manager, catalog,
# clock), the build the record must name after it).

async def _no_prep(manager, catalog):
    pass


async def _version_upgrade(manager, catalog, clock):
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)


async def _admin_rebuild(manager, catalog, clock):
    catalog.builds["hello"] = "rebuilt"
    await manager.put("hello", request(mode="rebuild"))
    await settle(manager)


async def _nightly_rebuild(manager, catalog, clock):
    catalog.builds["hello"] = "rebuilt"
    await night(manager, clock)


async def _paired_rebuild(manager, catalog, clock):
    catalog.builds["hello"] = "rebuilt"
    await manager.put("hello", request(mode="rebuild", token=NEW_TOKEN, generation=6, expect_image=NEW))
    await settle(manager)


async def _resumed_upgrade(manager, catalog, clock):
    """A supervisor restart mid-upgrade (Watchtower): the new process finishes it."""
    rec = manager.apps["hello"]
    rec.update(version="1.1.0", status="installing",
               upgrade={"version": "1.1.0", "image": V11, "base": "b", "build": "", "stage": "verified"})
    manager.save()
    again = Manager(manager.cfg, manager.driver, manager.catalog, manager.verifier, clock=manager.clock)
    await again.resume()
    await settle(again)
    return again


async def _upgraded_first(manager, catalog):
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)


async def _rollback(manager, catalog, clock):
    await manager.rollback("hello")
    await settle(manager)


PATHS = {
    "version_upgrade": ({}, _no_prep, _version_upgrade, V11),
    "admin_rebuild": ({}, _no_prep, _admin_rebuild, NEW),
    "nightly_rebuild": ({}, _no_prep, _nightly_rebuild, NEW),
    "paired_rebuild": ({"generation": 5, "hub_builds": True, "expect_image": OLD}, _no_prep, _paired_rebuild,
                       NEW),
    "resumed_upgrade": ({}, _no_prep, _resumed_upgrade, V11),
    "rollback": ({}, _upgraded_first, _rollback, OLD),
}


def _containers_of(driver, app_id="hello"):
    c = driver.containers.get(app_id)
    return [] if c is None else [c]


@pytest.mark.parametrize("state", sorted(STATES))
@pytest.mark.parametrize("path", sorted(PATHS))
async def test_every_update_path_leaves_no_container_of_another_build(
        manager, driver, catalog, clock, path, state):
    install_kw, prep, update, expected = PATHS[path]
    if state == "running_always":
        driver.manifest_for("hello", lifecycle="always")
    await installed(manager, **install_kw)
    await prep(manager, catalog)
    await STATES[state](manager, driver)

    manager = (await update(manager, catalog, clock)) or manager
    rec = manager.apps["hello"]
    assert rec["status"] == INSTALLED and rec["image"] == expected, (rec["status"], rec["error"])

    # Nothing on the host names a build that isn't installed: a running app runs the new build, an
    # app that isn't running has no container left.
    for c in _containers_of(driver):
        assert c["image"] == driver.image_id(expected), f"{path}/{state}: a container of another build"
        assert c["running"], f"{path}/{state}: a stopped container was left behind"
    if state in RUNNING_STATES:
        assert _containers_of(driver), f"{path}/{state}: the running app wasn't restarted"

    # The next start (an on-demand wake, an admin's start, the reconcile loop) runs the record's build.
    await manager.start("hello", wait=False)
    assert driver.started()[-1].image == expected
    assert driver.containers["hello"]["image"] == driver.image_id(expected)


async def test_gc_removes_what_two_updates_of_an_idle_app_left(manager, driver, catalog, clock):
    """Current and N-1 are kept for a rollback; N-2 goes, which a leftover container would prevent."""
    await installed(manager)
    await idle_on_demand(manager, driver)
    await _admin_rebuild(manager, catalog, clock)
    catalog.builds["hello"] = "rebuilt-2"
    await manager.put("hello", request(mode="rebuild"))
    await settle(manager)
    assert manager.apps["hello"]["image"] == image_for("hello", "1.0.0", "rebuilt-2")
    assert driver.image_id(OLD) in driver.removed_images, "the oldest build is still on disk"
    assert driver.image_id(OLD) not in driver.images


async def test_a_running_app_is_never_retired(manager, driver, catalog, clock):
    await installed(manager)
    await running_on_demand(manager, driver)
    assert driver.retire("hello") == []
    assert driver.containers["hello"]["running"]


async def test_a_failed_removal_never_breaks_the_update_and_the_sweep_finishes_it(
        manager, driver, catalog, clock, monkeypatch, caplog):
    await installed(manager)
    await idle_on_demand(manager, driver)
    real = driver.retire

    def broken(app_id):
        raise DriverError("docker said no")

    monkeypatch.setattr(driver, "retire", broken)
    await _admin_rebuild(manager, catalog, clock)
    rec = manager.apps["hello"]
    assert rec["status"] == INSTALLED and rec["image"] == NEW
    assert "removing stopped containers failed" in caplog.text
    assert driver.containers["hello"]["image"] == driver.image_id(OLD)  # the leftover, honestly

    # Its next start still runs the record's build (start always makes new containers) ...
    monkeypatch.setattr(driver, "retire", real)
    # ... and the next supervisor start sweeps it even if nothing starts the app.
    again = Manager(manager.cfg, driver, catalog, manager.verifier, clock=clock)
    await again.resume()
    await settle(again)
    assert "hello" not in driver.containers


async def test_the_sweep_leaves_current_running_and_wanted_running_apps_alone(manager, driver, catalog, clock):
    for slot, app_id in enumerate(("a", "b", "c", "d"), start=3):
        await installed(manager, app_id, slot=slot)
    await manager.start("a", wait=False)                      # running, current
    await manager.start("b", wait=False)
    await manager.stop("b", desired=IDLE)                     # stopped, current
    await manager.start("c", wait=False)
    driver.containers["c"]["image"] = "sha256:id-other"       # running on another build: a start's job
    await manager.start("d", wait=False)
    driver.crash("d")
    driver.containers["d"]["image"] = "sha256:id-other"       # wanted running: the reconcile loop restarts it
    await manager.sweep_stale()
    assert set(driver.containers) == {"a", "b", "c", "d"}
    assert not driver.named("retire")


async def test_the_sweep_skips_apps_mid_upgrade_or_without_an_image_id(manager, driver, catalog, clock):
    await installed(manager)
    await idle_on_demand(manager, driver)
    driver.containers["hello"]["image"] = "sha256:id-other"
    rec = manager.apps["hello"]
    rec["upgrade"] = {"version": "1.0.0", "image": NEW, "base": "", "stage": "pending"}
    await manager.sweep_stale()
    rec["upgrade"], image_id = None, rec.pop("image_id")
    await manager.sweep_stale()
    assert not driver.named("retire") and "hello" in driver.containers
    rec["image_id"] = image_id
    await manager.sweep_stale()
    assert "hello" not in driver.containers


async def test_the_sweep_removes_companions_a_partial_retire_left(manager, driver, catalog, clock, monkeypatch):
    """The app's own container went, then removing a companion failed: nothing is left for state() to
    see, but the companion still names the old build until the sweep removes it."""
    await installed(manager)
    await idle_on_demand(manager, driver)
    real = driver.retire

    def partial(app_id):
        driver.containers.pop(app_id)                 # the app's container was removed...
        driver.orphans[app_id] = ["go2rtc"]           # ...its companion wasn't
        raise DriverError("cannot remove bdh-app-hello-go2rtc")

    monkeypatch.setattr(driver, "retire", partial)
    await _admin_rebuild(manager, catalog, clock)
    assert "hello" not in driver.containers and driver.has_containers("hello")
    monkeypatch.setattr(driver, "retire", real)
    await manager.sweep_stale()
    assert not driver.has_containers("hello"), "a companion of the old build was left"
    # An app with no containers at all is left alone (nothing to retire).
    driver.calls.clear()
    await manager.sweep_stale()
    assert not driver.named("retire")


async def test_one_apps_docker_error_never_stops_the_sweep(manager, driver, catalog, clock, monkeypatch, caplog):
    from docker.errors import APIError

    for slot, app_id in enumerate(("a", "b"), start=3):
        await installed(manager, app_id, slot=slot)
        await manager.start(app_id, wait=False)
        await manager.stop(app_id, desired=IDLE)
        driver.containers[app_id]["image"] = "sha256:id-other"       # both are stale
    real_state = driver.state

    def state(app_id, plan=None):
        if app_id == "a":
            raise APIError("500 Server Error: daemon hiccup")       # not NotFound, not a DriverError
        return real_state(app_id, plan)

    monkeypatch.setattr(driver, "state", state)
    await manager.sweep_stale()
    assert "b" not in driver.containers, "the app after the failing one wasn't swept"
    assert "a" in driver.containers and "sweeping stale containers failed" in caplog.text


# -- the guard: a new path that changes the record's build must be in the matrix above -------------

# Function -> why it's covered. ``_sync`` only renames the registry prefix of the same digest (its
# containers are the same build); ``_upgrade`` and ``_roll_back`` retire stopped containers.
COVERED = {"_sync": "same digest under another prefix", "_upgrade": "PATHS", "_roll_back": "PATHS"}


def _writes_image(node):
    """True if ``node`` writes the key "image" into ``rec`` (``rec["image"] = ...`` or
    ``rec.update({"image": ...})``)."""
    if isinstance(node, ast.Assign):
        return any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == "rec"
                   and isinstance(t.slice, ast.Constant) and t.slice.value == "image" for t in node.targets)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "update"
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "rec"):
        return any(isinstance(a, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "image"
                                                   for k in a.keys) for a in node.args)
    return False


def test_every_function_that_changes_the_build_is_covered():
    tree = ast.parse(inspect.getsource(manager_module))
    writers = set()
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            if any(_writes_image(n) for n in ast.walk(fn)):
                writers.add(fn.name)
    assert writers == set(COVERED), (
        f"functions that set rec['image']: {sorted(writers)}; a new one must retire the stopped "
        f"containers of the build it replaces and be added to PATHS in this file")
    src = {n.name: ast.get_source_segment(inspect.getsource(manager_module), n)
           for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
    for name in ("_upgrade", "_roll_back"):
        assert "self._retire(" in src[name], f"{name} no longer retires stopped containers"


def test_the_guard_sees_both_write_forms():
    for code in ('rec["image"] = x', 'rec.update({"image": x})', 'rec.update({"a": 1, "image": x})'):
        assert any(_writes_image(n) for n in ast.walk(ast.parse(code))), code
    for code in ('up["image"] = x', 'rec.update(up)', 'rec["base"] = x', 'other.update({"image": x})'):
        assert not any(_writes_image(n) for n in ast.walk(ast.parse(code))), code
