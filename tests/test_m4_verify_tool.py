"""tools/m4_verify: the categories m4_verify reports per app (fixtures; no Docker, no hub)."""
import importlib.util
from pathlib import Path

from bdh_supervisor import templates as T

_spec = importlib.util.spec_from_file_location(
    "m4_verify_host", Path(__file__).resolve().parents[1] / "tools" / "m4_verify" / "m4_verify_host.py")
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)

IMG = "ghcr.io/x/bdh-app-{}@sha256:{}"


def test_the_tool_reads_the_supervisors_dns_label():
    assert (M.DNS_LABEL, M.DNS_ISOLATED, M.HARDENED_DNS) == (T.DNS_LABEL, T.DNS_ISOLATED, T.DNS_ISOLATED_SERVERS)


def rec(app, image="new", catalog=None, network="outbound", status="installed", desired="idle", stage=None,
        behind=False):
    return {"app_id": app, "image": IMG.format(app, image), "catalog_image": IMG.format(app, catalog or image),
            "network": network, "status": status, "desired": desired, "upgrade_stage": stage,
            "rebuild_available": behind}


def ctr(app, image="new", running=True, dns=("127.0.0.1",)):
    return {M.APP_PREFIX + app: {"id": app[:12], "name": M.APP_PREFIX + app, "config_image": IMG.format(app, image),
                                 "running": running, "status": "running" if running else "exited",
                                 "dns": list(dns)}}


def run(records, containers, skips=None, labelled=True, resolves=False):
    apps = {a: {"attempts": [], "last_skip": {"code": c}} for a, c in (skips or {}).items()}
    rebuilds = {"windows": [{"apps": apps}]}
    return M.categorise(records, containers, rebuilds,
                        lambda img: {M.DNS_LABEL: M.DNS_ISOLATED} if labelled else {}, lambda cid: resolves)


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
    assert rows["a"]["container_build"].endswith(":old")       # a stale container is shown, not hidden
    assert counts == {"not yet verified: stopped": 1}
    rows, _ = run([rec("b")], {})                                # retired: no container at all
    assert cat(rows, "b")[0] == M.NOT_YET and rows["b"]["container"] == "missing"


def test_skipped_update_is_not_yet_verified_with_its_code():
    rows, counts = run([rec("a", catalog="newer", behind=True)], ctr("a"), skips={"a": "auto_update_off"})
    assert cat(rows, "a") == (M.NOT_YET, "skipped (auto_update_off)")
    assert counts == {"not yet verified: skipped": 1}


def test_lagging_without_a_skip_is_a_problem():
    rows, _ = run([rec("a", catalog="newer", behind=True)], ctr("a"))
    assert cat(rows, "a")[0] == M.PROBLEM and cat(rows, "a")[1].startswith("lagging")


def test_running_another_build_is_a_problem():
    rows, _ = run([rec("a", desired="running")], ctr("a", image="old"))
    assert cat(rows, "a")[0] == M.PROBLEM


def test_resolving_or_unprobed_or_unhardened_is_a_problem():
    assert cat(run([rec("a")], ctr("a"), resolves=True)[0], "a")[0] == M.PROBLEM
    assert cat(run([rec("a")], ctr("a"), resolves=None)[0], "a")[0] == M.PROBLEM
    assert cat(run([rec("a")], ctr("a", dns=()))[0], "a")[1] == "labelled image without dns=127.0.0.1"


def test_lan_and_updating():
    rows, _ = run([rec("l", network="lan"), rec("u", status="installing", stage="pulled")],
                  {**ctr("l"), **ctr("u")})
    assert cat(rows, "l")[0] == M.LAN
    assert cat(rows, "u")[0] == M.NOT_YET and cat(rows, "u")[1].startswith("updating")
