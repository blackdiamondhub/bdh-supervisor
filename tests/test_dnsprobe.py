"""The DNS isolation check's wire helpers and verdict (dnsprobe.py)."""
import errno
import socket

import pytest

from bdh_supervisor import dnsprobe as D

NONCE = "a1b2c3d4e5f6"
REFUSED = {"result": "refused"}


def _subjects(result=REFUSED, tags=("sn", "so", "sh", "sf")):
    return {t: {"system": dict(result), "embedded": dict(result), "fixture_udp": dict(result),
                "fixture_tcp": dict(result)} for t in tags}


def _control():
    return {"system": {"result": "answered", "address": D.answer_for(NONCE)}}


def test_query_answer_round_trip():
    name = D.probe_name("sn", NONCE)
    q = D.build_query(name, qid=77)
    qid, _flags, qname, _end = D.parse_question(q)
    assert (qid, qname) == (77, name)
    reply = D.build_answer(q, NONCE)
    assert D.rcode(reply) == 0 and D.first_a(reply) == D.answer_for(NONCE)
    assert D.classify_response(reply)["result"] == "answered"


def test_the_fixture_refuses_names_that_are_not_its_own():
    reply = D.build_answer(D.build_query("example.com"), NONCE)
    assert reply is None or D.rcode(reply) != 0


@pytest.mark.parametrize(("code", "result"), [(2, "refused"), (5, "refused"), (3, "answered"), (0, "answered")])
def test_rcodes(code, result):
    msg = bytearray(D.build_query("x." + NONCE + "." + D.SUFFIX))
    msg[3] = (msg[3] & 0xF0) | code
    msg[2] |= 0x80
    assert D.classify_response(bytes(msg))["result"] == result


@pytest.mark.parametrize(("exc", "result"), [
    (TimeoutError(), "timeout"),
    (OSError(errno.ECONNREFUSED, "x"), "refused"), (OSError(errno.ENETUNREACH, "x"), "refused"),
    (OSError(errno.EPERM, "x"), "error"),
])
def test_os_errors(exc, result):
    assert D.classify_oserror(exc)["result"] == result


@pytest.mark.parametrize(("code", "result"), [
    (socket.EAI_AGAIN, "refused"),
    (socket.EAI_FAIL, "error"), (socket.EAI_NONAME, "error"), (getattr(socket, "EAI_SYSTEM", -11), "error"),
    (None, "error"),
])
def test_only_a_resolver_refusal_counts_as_refused(code, result):
    assert D.classify_gaierror(socket.gaierror(code, "x"))["result"] == result


def test_a_getaddrinfo_failure_that_is_not_a_refusal_is_unknown(monkeypatch):
    def fail(*a, **k):
        raise socket.gaierror(socket.EAI_FAIL, "Non-recoverable failure in name resolution")
    monkeypatch.setattr(D.socket, "getaddrinfo", fail)
    got = D.ask_system("x." + NONCE + "." + D.SUFFIX)
    assert got["result"] == "error"
    subjects = _subjects()
    subjects["sn"]["system"] = got
    assert D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)[0] == "unknown"


def test_the_effective_verdict_ignores_layers_apps_do_not_use():
    layers = {"internal": {"state": "leak", "detail": {"answered": ["so/system"]}},
              "hardened": {"state": "ok", "detail": {}}}
    assert D.effective(layers, ["hardened"]) == ("ok", {})
    assert D.effective(layers, ["internal", "hardened"])[0] == "leak"
    assert D.effective(layers, ["internal"])[0] == "leak"


def test_the_effective_verdict_is_unknown_without_a_result_or_a_layer():
    layers = {"internal": {"state": "ok", "detail": {}}}
    assert D.effective(layers, ["hardened"])[0] == "unknown"
    assert D.effective(layers, [])[0] == "unknown"


def test_tag_of_finds_a_probe_name_in_a_packet():
    pkt = b"\x00" * 42 + D.build_query(D.probe_name("sou", NONCE))
    assert D.tag_of(pkt, NONCE, ["so", "sou", "ctl"]) == "sou"
    assert D.tag_of(b"\x00" * 60, NONCE, ["so"]) is None


def test_all_refused_with_both_controls_is_ok():
    state, _ = D.verdict(_subjects(), {"gw": 1}, [], _control(), True, NONCE)
    assert state == "ok"


def test_an_answer_is_a_leak():
    subjects = _subjects()
    subjects["so"]["embedded"] = {"result": "answered", "rcode": 3}
    state, why = D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)
    assert state == "leak" and why["answered"] == ["so/embedded"]


def test_a_sniffed_subject_name_is_a_leak_even_if_refused():
    state, why = D.verdict(_subjects(), {"gw": 1, "soe": 2}, [], _control(), True, NONCE)
    assert state == "leak" and why["sniffed"] == ["soe"]


def test_the_fixture_being_asked_is_a_leak():
    state, _ = D.verdict(_subjects(), {"gw": 1}, [D.probe_name("sfu", NONCE)], _control(), True, NONCE)
    assert state == "leak"


def test_timeouts_are_unknown_not_ok():
    state, why = D.verdict(_subjects({"result": "timeout"}), {"gw": 1}, [], _control(), True, NONCE)
    assert state == "unknown" and why["not_refused"]


def test_without_the_upstream_control_it_is_unknown():
    """If the sniffer can't see the gateway's own forwarded lookup, it can't
    vouch for the subjects either."""
    assert D.verdict(_subjects(), {}, [], _control(), False, NONCE)[0] == "unknown"


def test_without_the_fixture_control_it_is_unknown():
    assert D.verdict(_subjects(), {"gw": 1}, [], {"system": {"result": "timeout"}}, True, NONCE)[0] == "unknown"


def test_a_dead_sniffer_is_unknown():
    assert D.verdict(_subjects(), None, [], _control(), True, NONCE)[0] == "unknown"


# -- a missing result is never ok -------------------------------------------------------

def test_a_missing_subject_is_unknown():
    subjects = _subjects()
    del subjects["sh"]
    state, why = D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE, expected=["sn", "so", "sh", "sf"])
    assert state == "unknown" and why["missing"] == [f"sh/{a}" for a in sorted(D.ATTEMPTS)]


@pytest.mark.parametrize("attempt", D.ATTEMPTS)
def test_a_missing_attempt_is_unknown(attempt):
    subjects = _subjects()
    del subjects["so"][attempt]
    state, why = D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)
    assert state == "unknown" and why["missing"] == [f"so/{attempt}"]


def test_a_probe_that_printed_nothing_is_unknown():
    subjects = _subjects()
    subjects["sf"] = {}
    assert D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)[0] == "unknown"
    subjects["sf"] = None
    assert D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)[0] == "unknown"


def test_no_subjects_at_all_is_unknown():
    assert D.verdict({}, {"gw": 1}, [], _control(), True, NONCE)[0] == "unknown"


def test_a_leak_is_reported_even_when_other_results_are_missing():
    subjects = _subjects()
    subjects["so"]["embedded"] = {"result": "answered"}
    del subjects["sh"]["system"]
    assert D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)[0] == "leak"


def test_refusal_and_timeout_are_told_apart():
    subjects = _subjects()
    subjects["sn"]["fixture_tcp"] = {"result": "timeout"}
    state, why = D.verdict(subjects, {"gw": 1}, [], _control(), True, NONCE)
    assert state == "unknown" and why["not_refused"] == ["sn/fixture_tcp"]


# -- hardened and unhardened are reported apart -------------------------------------------

GROUPS = {"internal": ["sn", "so", "sf"], "hardened": ["sh"]}


def test_both_layers_ok():
    state, _, layers = D.layered(GROUPS, _subjects(), {"gw": 1}, [], _control(), True, NONCE)
    assert state == "ok" and {k: v["state"] for k, v in layers.items()} == {"internal": "ok", "hardened": "ok"}


def test_an_unhardened_leak_is_not_hidden_by_a_hardened_pass():
    subjects = _subjects()
    subjects["so"]["embedded"] = {"result": "answered"}
    state, detail, layers = D.layered(GROUPS, subjects, {"gw": 1}, [], _control(), True, NONCE)
    assert state == "leak"
    assert layers["internal"]["state"] == "leak" and layers["hardened"]["state"] == "ok"
    assert detail["internal"]["answered"] == ["so/embedded"]


def test_a_hardened_subject_that_did_not_report_is_unknown_on_its_own_layer():
    subjects = _subjects()
    del subjects["sh"]
    state, _, layers = D.layered(GROUPS, subjects, {"gw": 1}, [], _control(), True, NONCE)
    assert state == "unknown" and layers["internal"]["state"] == "ok" and layers["hardened"]["state"] == "unknown"


def test_the_synthetic_red_proof_reports_each_layer():
    """dns_check(leaky=True): one unhardened and one hardened subject on a
    normal bridge. The unhardened one leaks; the hardened one (dns=127.0.0.1)
    is reported on its own line, whatever it does."""
    subjects = {"sl": _subjects(tags=("sl",))["sl"], "sk": _subjects(tags=("sk",))["sk"]}
    subjects["sl"]["system"] = {"result": "answered"}
    state, _, layers = D.layered({"internal": ["sl"], "hardened": ["sk"]}, subjects, {"gw": 1}, [], _control(),
                                 True, NONCE)
    assert state == "leak" and layers["internal"]["state"] == "leak" and layers["hardened"]["state"] == "ok"
