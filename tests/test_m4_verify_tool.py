"""tools/m4_verify: the categories m4_verify reports per app and the driver that runs it on a host
(fixtures and mocks; no Docker, no ssh, no hub)."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

from bdh_supervisor import templates as T

TOOLS = Path(__file__).resolve().parents[1] / "tools" / "m4_verify"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = _load("m4_verify_host")
D = _load("m4_verify")

IMG = "ghcr.io/x/bdh-app-{}@sha256:{}"


def digest(tag):
    return (tag.encode().hex() * 64)[:64]


def img(app, tag):
    return IMG.format(app, digest(tag))


def test_the_tool_reads_the_supervisors_dns_label():
    assert (M.DNS_LABEL, M.DNS_ISOLATED, M.HARDENED_DNS) == (T.DNS_LABEL, T.DNS_ISOLATED, T.DNS_ISOLATED_SERVERS)


# -- categories ------------------------------------------------------------------------------------

def rec(app, image="new", catalog=None, network="outbound", status="installed", desired="idle", stage=None,
        behind=False, seen=None, tz="America/Vancouver"):
    """``seen``: catalog_image_seen; None leaves the field out (a supervisor from before it)."""
    out = {"app_id": app, "image": img(app, image), "catalog_image": img(app, catalog or image),
           "network": network, "status": status, "desired": desired, "upgrade_stage": stage,
           "rebuild_available": behind, "time_zone": tz}
    if seen is not None:
        out["catalog_image_seen"] = seen
    return out


def ctr(app, image="new", running=True, dns=("127.0.0.1",)):
    return {M.APP_PREFIX + app: {"id": app[:12], "name": M.APP_PREFIX + app, "config_image": img(app, image),
                                 "running": running, "status": "running" if running else "exited",
                                 "dns": list(dns)}}


def skip(code, at, to=None):
    return {"code": code, "at": at, "to": to, "deferred": False, "widened": []}


def attempt(result, at, to):
    return {"op": "0" * 12, "from": None, "to": to, "result": result, "kind": "", "error_class": None,
            "started": at, "at": at}


def window(apps, polls=(), end=0, tz="America/Vancouver"):
    """``apps``: app id -> {"last_skip", "attempts", "detected"} (missing keys default empty);
    ``polls``: (at, outcome[, trigger]) tuples (trigger defaults to "scheduled")."""
    return {"time_zone": tz, "end": end,
            "polls": [{"at": p[0], "outcome": p[1], "trigger": p[2] if len(p) > 2 else "scheduled"} for p in polls],
            "apps": {a: {"version": None, "from": None, "detected": e.get("detected"),
                         "last_skip": e.get("last_skip"), "attempts": e.get("attempts", [])}
                     for a, e in apps.items()}}


def run(records, containers, windows=(), labelled=True, resolves=False, now=10_000):
    labels = (lambda image: {M.DNS_LABEL: M.DNS_ISOLATED}) if labelled is True else (
        (lambda image: {}) if labelled is False else (lambda image: None))
    return M.categorise(records, containers, {"windows": list(windows)}, labels, lambda cid: resolves, now=now)


def cat(rows, app):
    return rows[app]["category"], rows[app]["detail"]


def test_running_current_isolated_app_is_verified():
    rows, counts = run([rec("a", desired="running")], ctr("a"))
    assert cat(rows, "a") == (M.VERIFIED, "names don't resolve") and counts == {M.VERIFIED: 1}


def test_unlabelled_base_still_verified_if_names_dont_resolve():
    rows, _ = run([rec("a")], ctr("a", dns=()), labelled=False)
    assert cat(rows, "a")[0] == M.VERIFIED and "without the DNS label" in cat(rows, "a")[1]


def test_stopped_app_is_not_yet_verified_never_a_pass():
    rows, counts = run([rec("a")], ctr("a", image="old", running=False))
    assert cat(rows, "a") == (M.NOT_YET, "stopped: hasn't run the installed build yet")
    assert rows["a"]["container_build"] == img("a", "old")      # a stale container is shown, not hidden
    assert counts == {"not yet verified: stopped": 1}
    rows, _ = run([rec("b")], {})                                # retired: no container at all
    assert cat(rows, "b")[0] == M.NOT_YET and rows["b"]["container"] == "missing"


def test_a_skip_of_the_catalog_build_is_not_yet_verified_with_its_code():
    w = window({"a": {"last_skip": skip("auto_update_off", 100, to=img("a", "newer"))}})
    rows, counts = run([rec("a", catalog="newer", behind=True)], ctr("a"), [w])
    assert cat(rows, "a") == (M.NOT_YET, "skipped (auto_update_off)")
    assert counts == {"not yet verified: skipped": 1}


def test_a_skip_naming_no_build_counts_for_the_build_its_window_detected():
    w = window({"a": {"detected": {"to": img("a", "newer"), "at": 90}, "last_skip": skip("auto_update_off", 100)}})
    assert cat(run([rec("a", catalog="newer", behind=True)], ctr("a"), [w])[0], "a")[0] == M.NOT_YET
    w = window({"a": {"detected": {"to": img("a", "older"), "at": 90}, "last_skip": skip("auto_update_off", 100)}})
    assert cat(run([rec("a", catalog="newer", behind=True)], ctr("a"), [w])[0], "a")[0] == M.PROBLEM


@pytest.mark.parametrize("case", ["older window", "same window"])
def test_an_old_skip_never_masks_a_newer_failure(case):
    old_skip = {"last_skip": skip("auto_update_off", 100, to=img("a", "newer"))}
    failed = {"attempts": [attempt("failed", 200, img("a", "newer"))]}
    windows = [window({"a": failed}), window({"a": old_skip})] if case == "older window" else [
        window({"a": {**old_skip, **failed}})]
    rows, _ = run([rec("a", catalog="newer", behind=True)], ctr("a"), windows)
    assert cat(rows, "a") == (M.PROBLEM, "lagging: the update to the catalog build ended failed")


def test_a_skip_of_another_build_is_no_excuse():
    w = window({"a": {"last_skip": skip("auto_update_off", 100, to=img("a", "middle"))}})
    rows, _ = run([rec("a", catalog="newer", behind=True)], ctr("a"), [w])
    assert cat(rows, "a")[0] == M.PROBLEM and "another build" in cat(rows, "a")[1]


def test_a_newer_skip_after_an_old_failure_is_not_yet_verified():
    w = window({"a": {"attempts": [attempt("failed", 100, img("a", "newer"))],
                      "last_skip": skip("auto_update_off", 200, to=img("a", "newer"))}})
    assert cat(run([rec("a", catalog="newer", behind=True)], ctr("a"), [w])[0], "a")[0] == M.NOT_YET


def test_lagging_with_nothing_recorded_is_a_problem():
    rows, _ = run([rec("a", catalog="newer", behind=True)], ctr("a"))
    assert cat(rows, "a")[0] == M.PROBLEM and cat(rows, "a")[1].startswith("lagging")


# -- a build no update window has seen yet (catalog_image_seen) ---------------------------------------
# The morning after a window: the window (polls 100-160) skipped the build it knew of; the catalog
# was rebuilt at 500. No window has run since, so the app waits for one: not a problem.
EARLIER = window({"a": {"last_skip": skip("auto_update_off", 120, to=img("a", "middle"))}},
                 polls=[(100, "no_changes"), (160, "detected")], end=200)


def test_a_build_no_window_has_polled_since_waits_for_the_window():
    rows, counts = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [EARLIER])
    assert cat(rows, "a")[0] == M.NOT_YET and cat(rows, "a")[1].startswith("waiting for update window")
    assert counts == {"not yet verified: waiting for update window": 1}
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [])  # no window ever
    assert cat(rows, "a")[0] == M.NOT_YET
    # The same history from a supervisor without the field: no way to tell, so still a problem.
    rows, _ = run([rec("a", catalog="newer", behind=True)], ctr("a"), [EARLIER])
    assert cat(rows, "a")[0] == M.PROBLEM and "another build" in cat(rows, "a")[1]


def test_a_window_that_polled_after_the_sighting_and_did_nothing_is_a_problem():
    later = window({}, polls=[(3600, "detected"), (3700, "no_changes")], end=4000)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [EARLIER, later], now=5000)
    assert cat(rows, "a")[0] == M.PROBLEM and "recorded neither an update nor a skip" in cat(rows, "a")[1]


def test_a_window_still_open_is_still_waiting():
    open_now = window({}, polls=[(3600, "detected")], end=7200)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [open_now], now=4000)
    assert cat(rows, "a")[0] == M.NOT_YET and "open" in cat(rows, "a")[1]
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [open_now], now=8000)
    assert cat(rows, "a")[0] == M.PROBLEM  # the same window once it has closed


def test_only_a_poll_that_read_the_catalog_in_the_apps_own_window_counts():
    failed = window({}, polls=[(3600, "fetch_failed")], end=4000)
    other_tz = window({}, polls=[(3600, "detected")], end=4000, tz="Europe/Paris")
    for w in (failed, other_tz):
        rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [w], now=5000)
        assert cat(rows, "a")[0] == M.NOT_YET, w


def test_a_record_about_the_build_decides_whatever_the_sighting():
    w = window({"a": {"last_skip": skip("auto_update_off", 3650, to=img("a", "newer"))}},
               polls=[(3600, "detected")], end=4000)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [w], now=5000)
    assert cat(rows, "a") == (M.NOT_YET, "skipped (auto_update_off)")
    w = window({"a": {"attempts": [attempt("failed", 3650, img("a", "newer"))]}},
               polls=[(3600, "detected")], end=4000)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [w], now=5000)
    assert cat(rows, "a") == (M.PROBLEM, "lagging: the update to the catalog build ended failed")


def test_only_a_poll_that_could_apply_counts():
    """Startup and refresh polls only detect; a window they alone polled still waits."""
    detect_only = window({}, polls=[(3600, "detected", "startup"), (3650, "no_changes", "refresh")], end=4000)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [detect_only], now=5000)
    assert cat(rows, "a")[0] == M.NOT_YET and cat(rows, "a")[1].startswith("waiting for update window"), rows
    scheduled = window({}, polls=[(3600, "detected", "startup"), (3700, "no_changes")], end=4000)
    rows, _ = run([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), [scheduled], now=5000)
    assert cat(rows, "a")[0] == M.PROBLEM and "polled at" in cat(rows, "a")[1], rows


def test_an_unreadable_history_is_reported_not_waited_on():
    api = {"/apps": {"json": {"apps": []}}, "/rebuilds": {"error": "SupervisorError", "detail": "503"}}
    assert M.rebuilds_from(api) is None
    assert M.rebuilds_from({}) is None and M.rebuilds_from({"/rebuilds": {"json": None}}) is None
    assert M.rebuilds_from({"/rebuilds": {"json": {"windows": []}}}) == {"windows": []}
    labels = lambda image: {M.DNS_LABEL: M.DNS_ISOLATED}  # noqa: E731
    rows, _ = M.categorise([rec("a", catalog="newer", behind=True, seen=500), rec("b", desired="running")],
                           {**ctr("a"), **ctr("b")}, None, labels, lambda cid: False, now=5000)
    assert cat(rows, "a") == (M.PROBLEM, "update history unavailable: /rebuilds couldn't be read")
    assert cat(rows, "b")[0] == M.VERIFIED  # an app that isn't behind doesn't need the history
    rows, _ = M.categorise([rec("a", catalog="newer", behind=True, seen=500)], ctr("a"), {"windows": []},
                           labels, lambda cid: False, now=5000)
    assert cat(rows, "a")[0] == M.NOT_YET  # an empty, readable history: no window yet


async def test_the_poll_that_finds_a_build_has_seen_it(cfg, driver, catalog, verifier, clock):
    """The supervisor's sighting and its poll record share one time, so the window poll that found
    the build counts for it however long the catalog read took."""
    from bdh_supervisor.manager import Manager

    from .test_rebuild import NIGHT, night, rebuilt

    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    try:
        await rebuilt(manager, catalog)
        catalog.clock, catalog.load_delay = clock, 30
        await night(manager, clock, NIGHT)
        assert manager.history.flush(5)
        view = manager.history.view()
        rec = manager.view(manager.apps["hello"])
        (win,) = view["windows"]
        (poll,) = win["polls"]
        assert poll["trigger"] == "scheduled" and rec["catalog_image_seen"] == poll["at"] < clock.now
        polls, _ = M.window_polls_since(view, rec, rec["catalog_image_seen"], clock.now)
        assert polls == [poll["at"]]
    finally:
        manager.history.close(0.5)


def test_running_another_build_or_failed_is_a_problem():
    assert cat(run([rec("a", desired="running")], ctr("a", image="old"))[0], "a")[0] == M.PROBLEM
    rows, _ = run([rec("a", status="failed")], ctr("a", running=False))
    assert cat(rows, "a") == (M.PROBLEM, "the supervisor reports the app failed")


def test_resolving_or_unprobed_or_uninspected_or_unhardened_is_a_problem():
    assert cat(run([rec("a")], ctr("a"), resolves=True)[0], "a")[0] == M.PROBLEM
    assert cat(run([rec("a")], ctr("a"), resolves=None)[0], "a")[0] == M.PROBLEM
    assert cat(run([rec("a")], ctr("a"), labelled=None)[0], "a")[0] == M.PROBLEM
    assert cat(run([rec("a")], ctr("a", dns=()))[0], "a")[1] == "labelled image without dns=127.0.0.1"


def test_lan_and_updating():
    rows, _ = run([rec("l", network="lan"), rec("u", status="installing", stage="pulled")],
                  {**ctr("l"), **ctr("u")})
    assert cat(rows, "l")[0] == M.LAN
    assert cat(rows, "u")[0] == M.NOT_YET and cat(rows, "u")[1].startswith("updating")


# -- the host-side checks ------------------------------------------------------------------------------

@pytest.mark.parametrize("rc,out,want", [
    (0, "NO:gaierror\n", False), (0, "RESOLVES\n", True), (0, "", None), (0, "Traceback", None),
    (1, "NO:gaierror\n", None), (126, "", None), (-1, "", None),
])
def test_the_probe_counts_only_a_clean_known_answer(monkeypatch, rc, out, want):
    monkeypatch.setattr(M, "sh", lambda *a, **k: (rc, out, ""))
    assert M.resolve_probe("abc") is want


@pytest.mark.parametrize("rc,out,want", [
    (1, "", None), (0, "", None), (0, "not json", None),
    (0, json.dumps([{"Config": {"Labels": {"x": "1"}}}]), {"x": "1"}), (0, json.dumps([{"Config": {}}]), {}),
])
def test_an_image_that_cant_be_inspected_is_unknown_not_unlabelled(monkeypatch, rc, out, want):
    monkeypatch.setattr(M, "sh", lambda *a, **k: (rc, out, ""))
    assert M.image_labels("ref") == want


@pytest.mark.parametrize("argv", [[], ["1.2.3.4"], ["1.2.3.4", "a b"], ["1.2.3.4;id", "x"], ["300.1.1.1", "x"],
                                  ["1.2.3.4", "$(id)"], ["1.2.3.4", "x", "y"]])
def test_the_host_script_checks_its_arguments(argv):
    with pytest.raises(SystemExit):
        M.parse_args(argv)
    assert M.parse_args(["10.0.0.1", "after-mi"]) == ("10.0.0.1", "after-mi")


# -- the driver ---------------------------------------------------------------------------------------

GOOD = "mi=hub-a=10.0.0.10;sp=user@hub-b.lan=10.0.1.10=jump-1"


def test_sites_parse():
    assert D.parse_sites(GOOD) == [D.Site("mi", "hub-a", "10.0.0.10"),
                                   D.Site("sp", "user@hub-b.lan", "10.0.1.10", "jump-1")]


@pytest.mark.parametrize("text", [
    "", "mi=hub=10.0.0.1=j=extra", "mi=-oProxyCommand=sh=10.0.0.1", "mi=hub=10.0.0.1=-oProxyCommand=x",
    "mi=hub=10.0.0.1;rm", "mi=hub=10.0.0.256", "mi=hub=1.2.3.4x", "m i=hub=10.0.0.1", "MI=hub=10.0.0.1",
    "mi=hub;id=10.0.0.1", "mi=hub$(id)=10.0.0.1", "mi=us er@hub=10.0.0.1", "mi=hub=10.0.0.1;mi=hub2=10.0.0.2",
    "mi=hub=10.0.0.1=j`id`",
])
def test_bad_sites_are_refused(text):
    with pytest.raises(D.VerifyError):
        D.parse_sites(text)


@pytest.mark.parametrize("label", ["", "a b", "x;id", "$(id)", "a/b", "x" * 33, "it's"])
def test_bad_labels_are_refused(label):
    with pytest.raises(D.VerifyError):
        D.check_label(label)


def test_the_remote_command_is_a_constant_after_double_dash():
    site = D.parse_sites(GOOD)[1]
    argv = D.ssh_argv(site)
    assert argv[-3:] == ["--", "user@hub-b.lan", D.REMOTE] and argv[argv.index("-J") + 1] == "jump-1"
    assert D.REMOTE.startswith("sudo -S -k -p '' python3 -c '") and D.REMOTE.endswith("'")
    assert "'" not in D.BOOT                                   # BOOT stays one single-quoted shell word
    compile(D.BOOT, "boot", "exec")


def test_the_payload_is_the_password_then_the_sentinel_then_runnable_python():
    site = D.parse_sites(GOOD)[0]
    data = D.payload("pw", site, "after", (TOOLS / "m4_verify_host.py").read_text()).decode()
    first, sentinel, rest = data.split("\n", 2)
    assert (first, sentinel) == ("pw", D.SENTINEL)
    compile(rest, "payload", "exec")                          # the script still parses as sent
    header = rest.split("\n", 2)
    assert header[0] == "import sys" and header[1].startswith("sys.argv = ")
    assert json.loads(header[1][len("sys.argv = "):]) == ["m4_verify_host.py", "10.0.0.10", "after-mi"]
    assert header[2].startswith("#!/usr/bin/env python3")
    with pytest.raises(D.VerifyError):
        D.payload("pw\nrm -rf /", site, "after", "")


DUMMY = "dummy-PW_7q'\"$(x);import os"
ECHO = "import json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n"


def boot(data):
    """BOOT as python3 runs it on a host where sudo asked nothing (NOPASSWD): it gets the password line."""
    import sys as _sys
    return subprocess.run([_sys.executable, "-c", D.BOOT], input=data, capture_output=True, timeout=30)


def test_boot_never_runs_the_password_line_as_code():
    site = D.parse_sites(GOOD)[0]
    p = boot(D.payload(DUMMY, site, "after", ECHO))
    assert p.returncode == 0 and json.loads(p.stdout) == {"argv": ["10.0.0.10", "after-mi"]}
    assert DUMMY.encode() not in p.stdout + p.stderr and b"dummy-PW" not in p.stdout + p.stderr


@pytest.mark.parametrize("script,rc,line", [
    ("raise RuntimeError('detail ' + open('/etc/hostname').read())\n", 98, "RuntimeError at line 3"),
    ("def (:\n", 98, "SyntaxError at line"),
    ("import sys\nsys.exit(3)\n", 3, None),
])
def test_boot_reports_only_a_fixed_line(script, rc, line):
    site = D.parse_sites(GOOD)[0]
    p = boot(D.payload(DUMMY, site, "after", script))
    err = p.stderr.decode()
    assert p.returncode == rc and b"dummy-PW" not in p.stdout + p.stderr
    if line:
        assert err.startswith(D.ERR_TAG) and line in err and "detail" not in err and len(err.splitlines()) == 1


def test_boot_without_a_frame_runs_nothing():
    p = boot(f"{DUMMY}\nprint('ran')\n".encode())
    assert p.returncode == 97 and p.stdout == b"" and b"dummy-PW" not in p.stderr


def test_remote_stderr_and_password_bearing_output_never_reach_the_user(tmp_path):
    mi, sp = D.parse_sites(GOOD)
    leak = f"  File \"<stdin>\", line 1\n    s3cret-pw\nSyntaxError: invalid syntax\n{D.ERR_TAG} s3cret-pw x\n"
    runner = Runner((1, b"", leak.encode()), (0, json.dumps(snapshot("after", sp, note="s3cret-pw")).encode(), b""))
    rc, text = go(tmp_path, runner)
    assert rc == 1 and "s3cret-pw" not in text and "<redacted>" in text and "SyntaxError" not in text
    assert "contains the sudo password" in text and not list(tmp_path.iterdir())


def snapshot(label, site, **kw):
    return {"label": f"{label}-{site.key}", "host": site.ip, "taken_utc": "t", "verification": {},
            "summary": {"app_containers": {}, "gateway_ids": []}, **kw}


class Runner:
    """Stands in for subprocess.run: the secret lookup, then one answer per ssh call."""

    def __init__(self, *answers, secret=(0, b"s3cret-pw\n")):
        self.answers, self.secret, self.calls = list(answers), secret, []

    def __call__(self, argv, input=None, capture_output=True, timeout=None):
        self.calls.append((argv, input))
        if argv[0] != "ssh":
            return subprocess.CompletedProcess(argv, self.secret[0], self.secret[1], b"")
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        rc, out, err = answer
        return subprocess.CompletedProcess(argv, rc, out, err)


ENV = {"BDH_VERIFY_SITES": GOOD, "BDH_VERIFY_SUDO": "hub_sudo", "BDH_SECRETS_CMD": "fake-secrets"}


def go(tmp_path, runner, *extra, env=ENV):
    lines = []
    rc = D.main(["--label", "after", "--out-dir", str(tmp_path), *extra], env=env, runner=runner, out=lines.append)
    return rc, "\n".join(lines)


def test_a_clean_run_writes_one_file_per_site(tmp_path):
    mi, sp = D.parse_sites(GOOD)
    runner = Runner((0, json.dumps(snapshot("after", mi)).encode(), b""),
                    (0, json.dumps(snapshot("after", sp)).encode(), b""))
    rc, text = go(tmp_path, runner)
    assert rc == 0 and sorted(p.name for p in tmp_path.iterdir()) == ["m4-after-mi.json", "m4-after-sp.json"]
    assert runner.calls[0][0] == ["fake-secrets", "get", "hub_sudo"]
    for argv, data in runner.calls[1:]:
        assert "s3cret-pw" not in " ".join(argv) and data.startswith(b"s3cret-pw\n")
    assert "s3cret-pw" not in text


@pytest.mark.parametrize("failure", [
    (255, b"", b"ssh: connect to host hub-b.lan port 22: Connection refused"),   # transfer failed
    (1, b"", b"Traceback ..."),                                                   # the script failed
    (1, b"[sudo] password for x: Sorry, try again.", b"sudo: 1 incorrect password attempt"),
    (0, b"half a docu", b""),                                                     # truncated output
    (0, b'{"label": "before-sp", "host": "10.0.1.10", "summary": {}, "verification": {}}', b""),  # stale
    (0, b'{"label": "after-sp", "host": "10.9.9.9", "summary": {}, "verification": {}}', b""),    # wrong host
    subprocess.TimeoutExpired("ssh", 600),
    FileNotFoundError("ssh"),
])
def test_a_failed_site_writes_no_evidence_and_fails_the_run(tmp_path, failure):
    mi, _ = D.parse_sites(GOOD)
    runner = Runner((0, json.dumps(snapshot("after", mi)).encode(), b""), failure)
    rc, text = go(tmp_path, runner)
    assert rc == 1 and "sp FAILED, no evidence written" in text
    assert [p.name for p in tmp_path.iterdir()] == ["m4-after-mi.json"]
    assert "s3cret-pw" not in text and "password for" not in text


def test_a_nonzero_exit_fails_even_after_a_complete_snapshot(tmp_path):
    mi, sp = D.parse_sites(GOOD)
    runner = Runner((0, json.dumps(snapshot("after", mi)).encode(), b""),
                    (1, json.dumps(snapshot("after", sp)).encode(), b"Traceback: died after printing"))
    rc, text = go(tmp_path, runner)
    assert rc == 1 and "sp FAILED, no evidence written: sp: exit 1" in text
    assert [p.name for p in tmp_path.iterdir()] == ["m4-after-mi.json"]


def test_bad_input_or_no_secret_runs_no_ssh(tmp_path):
    for env, args in (({**ENV, "BDH_VERIFY_SITES": "mi=-oProxyCommand=x=10.0.0.1"}, ()),
                      (ENV, ("--compare", "x;id")),
                      ({**ENV, "BDH_VERIFY_SUDO": ""}, ())):
        runner = Runner()
        rc, _ = go(tmp_path, runner, *args, env=env)
        assert rc == 2 and not [c for c in runner.calls if c[0][0] == "ssh"]
    runner = Runner(secret=(1, b""))
    assert go(tmp_path, runner)[0] == 2 and not [c for c in runner.calls if c[0][0] == "ssh"]
    assert not list(tmp_path.iterdir())


def test_compare_lists_changed_containers(tmp_path):
    mi, sp = D.parse_sites(GOOD)
    (tmp_path / "m4-before-mi.json").write_text(json.dumps(
        {"summary": {"app_containers": {"bdh-app-a": "1"}, "gateway_ids": ["g1"]}}))
    after = snapshot("after", mi, summary={"app_containers": {"bdh-app-a": "2"}, "gateway_ids": ["g1"]})
    runner = Runner((0, json.dumps(after).encode(), b""), (0, json.dumps(snapshot("after", sp)).encode(), b""))
    rc, text = go(tmp_path, runner, "--compare", "before")
    assert rc == 0 and "app containers changed: 1" in text and "bdh-app-a 1 -> 2" in text
