"""DockerDriver.dns_check put together with fake helpers: how helper exit
codes, the sniffer's ending and the layers apps run with decide the verdict.
(The real check against Docker is in tests/test_integration_docker.py.)"""
import json
import os
from unittest import mock

import pytest
from docker.errors import APIError

from bdh_supervisor import dnsprobe as D
from bdh_supervisor import templates as T
from bdh_supervisor.docker_driver import DockerDriver

NONCE_BYTES = bytes.fromhex("a1b2c3d4e5f6")
NONCE = NONCE_BYTES.hex()
REFUSED = {"result": "refused"}


class Container:
    def __init__(self, network_mode, dns):
        self.attrs = {"HostConfig": {"NetworkMode": network_mode, "Dns": dns}}


def _driver(cfg, monkeypatch, *, subject_code=0, sniffer_code=0, gw_exec_code=0, hits=None,
            subject_result=REFUSED, leaky_internal=False, running=(), gw_output=None, list_error=None):
    monkeypatch.setattr(os, "urandom", lambda n: NONCE_BYTES[:n] if n <= 6 else b"\0" * n)
    d = DockerDriver(cfg, client=mock.MagicMock(), sleep=lambda s: None)
    d._ensure_image = lambda ref: None
    d._ensure_network = lambda spec, extra_labels=None: None
    d._remove_container = lambda cid: None
    d._create = lambda spec, start=False, stamp=None: spec["name"]
    d._wait_log = lambda cid, needle, timeout: True
    d.client.containers.list.return_value = [Container(*c) for c in running]
    if list_error is not None:
        d.client.containers.list.side_effect = list_error
    d.client.networks.get.return_value = mock.MagicMock()

    def run_once(spec, timeout):
        tag = spec["command"][spec["command"].index("--tag") + 1]
        if tag == "ctl":
            return 0, json.dumps({"system": {"result": "answered", "address": D.answer_for(NONCE)}})
        result = subject_result
        if leaky_internal and spec["host_config"].get("dns") != list(T.DNS_ISOLATED_SERVERS):
            result = {"result": "answered", "address": "192.0.2.9"}
        attempts = {a: dict(result) for a in D.ATTEMPTS}
        return subject_code, json.dumps(attempts)
    d._run_once = run_once

    d.api.exec_create.return_value = {"Id": "x"}
    d.api.exec_start.return_value = b'{"system": {"result": "refused"}}\n' if gw_output is None else gw_output
    d.api.exec_inspect.return_value = {"ExitCode": gw_exec_code}
    d.api.wait.return_value = {"StatusCode": sniffer_code}

    def logs(cid, stdout=True, stderr=False):
        if cid == "bdh-dnsprobe-sniffer":
            return (json.dumps({"ready": True}) + "\n" + json.dumps({"hits": hits if hits is not None
                                                                     else {"gw": 1}}) + "\n").encode()
        return b""
    d.api.logs.side_effect = logs
    return d


def test_all_refused_is_ok(cfg, monkeypatch):
    got = _driver(cfg, monkeypatch).dns_check()
    assert got["state"] == "ok", got
    assert {k: v["state"] for k, v in got["layers"].items()} == {"internal": "ok", "hardened": "ok"}


def test_a_subject_that_exits_nonzero_is_unknown(cfg, monkeypatch):
    got = _driver(cfg, monkeypatch, subject_code=1).dns_check()
    assert got["state"] == "unknown" and "missing" in json.dumps(got["detail"])


def test_a_sniffer_that_exits_nonzero_is_unknown_even_with_its_hits_printed(cfg, monkeypatch):
    got = _driver(cfg, monkeypatch, sniffer_code=137).dns_check()
    assert got["state"] == "unknown", got


def test_a_getaddrinfo_failure_that_is_not_a_refusal_is_unknown(cfg, monkeypatch):
    got = _driver(cfg, monkeypatch, subject_result={"result": "error", "gai": -4}).dns_check()
    assert got["state"] == "unknown", got


def test_a_gateway_exec_that_fails_returns_nothing(cfg, monkeypatch):
    d = _driver(cfg, monkeypatch, gw_exec_code=1)
    assert d._exec_json(T.GATEWAY_NAME, ["true"]) == {}


@pytest.mark.parametrize(("running", "want"), [
    ([("bdh-app-a", ["127.0.0.1"])], "ok"),                   # every app hardened: internal is diagnostic
    ([("bdh-app-a", ["127.0.0.1"]), ("bdh-app-b", None)], "leak"),
    ([("bdh-app-b", None)], "leak"),
    ([("host", None)], "leak"),                               # lan apps only: no layer in use, so both count
    ([], "leak"),
])
def test_the_effective_verdict_follows_the_layers_apps_run_with(cfg, monkeypatch, running, want):
    got = _driver(cfg, monkeypatch, leaky_internal=True, running=running).dns_check()
    assert got["layers"]["internal"]["state"] == "leak" and got["layers"]["hardened"]["state"] == "ok"
    assert got["state"] == want, got


@pytest.mark.parametrize(("code", "output"), [
    (1, b'{"system": {"result": "refused"}}\n'),   # sent its packet, then exited nonzero
    (137, b""),                                     # killed after sending
    (0, b"Traceback (most recent call last):\n"),  # exited 0 but printed no result
    (0, b'{"system": {}}\n'),                       # a positive capture, but an empty attempt
    (0, b'{"system": {"address": "203.0.113.1"}}\n'),  # a partial attempt: no result
    (0, b'{"system": {"result": "maybe"}}\n'),      # a result that isn't one
    (0, b'{"system": "refused"}\n'),               # not an attempt at all
])
def test_a_gateway_control_that_sent_its_packet_but_failed_is_unknown(cfg, monkeypatch, code, output):
    """The sniffer saw the gateway's lookup, but the gateway helper didn't
    finish cleanly: the upstream control is not proven, so never ok."""
    got = _driver(cfg, monkeypatch, gw_exec_code=code, gw_output=output, hits={"gw": 1}).dns_check()
    assert got["state"] == "unknown", got
    assert got["detail"]["internal"]["upstream_control"] is False


def test_a_gateway_control_seen_and_finished_is_ok(cfg, monkeypatch):
    assert _driver(cfg, monkeypatch, hits={"gw": 1}).dns_check()["state"] == "ok"
    assert _driver(cfg, monkeypatch, hits={}).dns_check()["state"] == "unknown"
    for result in D.RESULTS:   # any completed lookup proves the packet's helper finished
        out = json.dumps({"system": {"result": result}}).encode()
        assert _driver(cfg, monkeypatch, gw_output=out, hits={"gw": 1}).dns_check()["state"] == "ok", result


@pytest.mark.parametrize("error", [OSError("socket gone"), APIError("500")])
def test_failing_to_list_apps_is_unknown_not_no_apps(cfg, monkeypatch, error):
    """Docker discovery failing is not "no isolated apps": the verdict is
    unknown even when every layer is ok, and it says why."""
    got = _driver(cfg, monkeypatch, list_error=error).dns_check()
    assert {v["state"] for v in got["layers"].values()} == {"ok"}
    assert got["state"] == "unknown" and got["detail"] == {"discovery": "failed"}, got
    assert got["effective"] == []
    # No isolated apps running (Docker answered, with nothing) still counts every layer.
    assert _driver(cfg, monkeypatch, running=()).dns_check()["state"] == "ok"
