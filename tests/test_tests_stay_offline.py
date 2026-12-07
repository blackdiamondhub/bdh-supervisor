"""The Docker tests talk only to this machine.

A public service in a test turns its outages, rate limits and the runner's
network into test failures (speed.cloudflare.com refused GitHub runners; a
slow apk mirror looked like a slow tunnel). Images are pulled and built before
the tests start (scripts/build.sh, scripts/integration.sh); during them,
nothing is fetched. Two guards:

- this file, a static scan of the Docker test sources for package installs
  and for URLs or CONNECT targets naming a host that could be public;
- ``_off_machine`` in test_integration_docker.py, which fails the run when
  the gateway's own reports show it connected to a public address that is
  not the test's bridge.
"""
import importlib.util
import ipaddress
import re
from pathlib import Path

import pytest

TESTS = Path(__file__).parent
DOCKER_TESTS = ("test_integration_docker.py", "test_rehearsal_old_hub.py")

# Installing a package at test time fetches from a mirror.
INSTALL = re.compile(r"\b(apk add|apt-get install|apt install|pip install|npm install|curl |wget )")
# A host in a URL. Names under these suffixes can't be public (RFC 2606/6761)
# or are this machine.
URL_HOST = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9.-]+)")
OFFLINE = re.compile(r"(^localhost$|^\d+\.\d+\.\d+\.\d+$|\.invalid$|\.example$|\.test$|\.localhost$|^\{)")
# A quoted address literal: public ones are someone else's machine, except the
# test's own bridge (SLOW_SUBNET in test_integration_docker.py).
IP_LITERAL = re.compile(r"""["'](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})["']""")
BRIDGE = ipaddress.ip_network("11.213.77.0/24")


def _public(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_global and ip not in BRIDGE


def problems(source):
    """(line number, text) of each line that would reach outside the machine."""
    found = []
    for n, line in enumerate(source.splitlines(), 1):
        hosts = URL_HOST.findall(line)
        if (INSTALL.search(line) or any(not OFFLINE.search(h) or _public(h) for h in hosts)
                or any(_public(a) for a in IP_LITERAL.findall(line))):
            found.append((n, line.strip()))
    return found


@pytest.mark.parametrize("name", DOCKER_TESTS)
def test_the_docker_tests_fetch_nothing_from_outside(name):
    assert problems((TESTS / name).read_text()) == []


@pytest.mark.parametrize("line", [
    'for i in 1 2 3; do apk add -q iproute2-tc iputils; done',
    'pip install requests',
    'FETCH % "https://speed.cloudflare.com/__down?bytes=1000"',
    'url = "http://example.com/x"',
    'ws://api.github.com/socket',
    'remotes = [("1.1.1.1", 443, 100)]',
    'url = "http://8.8.8.8/"',
])
def test_the_scan_catches_each_kind(line):
    assert problems(line), line


@pytest.mark.parametrize("line", [
    'FETCH % "https://api.m4fixture.example/__down?bytes=1000"',
    'url = "http://127.0.0.1:8000/healthz"',
    'connect("http://none.m4fixture.invalid/")',
    'f"http://{ip}:{port}/hello/"',
    'url = "http://localhost:5000/v2/"',
    'SLOW_BLACKHOLE = "11.213.77.250"',
    'BROKER_HOST = "172.17.0.1"',
])
def test_the_scan_passes_local_targets(line):
    assert problems(line) == [], line


def _integration():
    spec = importlib.util.spec_from_file_location("_itest", TESTS / "test_integration_docker.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _post(*rows):
    return {"body": {"rows": [{"host": h, "addrs": a} for h, a in rows]}}


def test_off_machine_names_public_addresses_off_the_bridge():
    off = _integration()._off_machine([
        _post(("api.m4fixture.example", ["11.213.77.2"]),   # the test's bridge
              ("probe", ["172.17.0.1"]),                     # private
              ("refused.invalid", [])),
        _post(("dl-cdn.alpinelinux.org", ["151.101.2.132"]),
              ("one.one.one.one", ["1.1.1.1", "11.213.77.3"])),
    ])
    assert off == [("dl-cdn.alpinelinux.org", "151.101.2.132"), ("one.one.one.one", "1.1.1.1")]


def test_off_machine_is_empty_for_local_traffic():
    assert _integration()._off_machine([_post(("api.m4fixture.example", ["11.213.77.2"]))]) == []
