import json

import pytest

from bdh_supervisor import templates as T
from bdh_supervisor.models import AppPlan

TOKEN = "ab" * 32
IMAGE = "ghcr.io/blackdiamondhub/bdh-app-hello@sha256:" + "c" * 64


def plan(network="none", companions=(), memory_mb=96, slot=7):
    return AppPlan(app_id="hello", version="1.0.0", image=IMAGE, slot=slot, network=network,
                   memory_mb=memory_mb, token=TOKEN, companions=companions)


def all_specs(cfg):
    specs = []
    for net in ("none", "outbound", "lan"):
        p = plan(net, companions=("go2rtc",))
        specs.append(T.app_container(cfg, p))
        specs.append(T.companion_container(cfg, p, "go2rtc"))
    specs.append(T.companion_container(cfg, plan("lan", companions=("go2rtc", "aec")), "aec"))
    specs.append(T.data_copy_container("hello", IMAGE, "snapshot"))
    specs.append(T.data_copy_container("hello", IMAGE, "restore"))
    specs.append(T.manifest_probe("hello", IMAGE))
    specs.append(T.gateway_container(cfg, "supervisor"))
    specs.append(T.gateway_container(cfg, "supervisor", candidate=True))
    return specs


def test_every_unprivileged_container_is_hardened(cfg):
    for spec in all_specs(cfg):
        host = spec["host_config"]
        assert spec["user"] == "10001:10001", spec["name"]
        assert host["read_only"] is True, spec["name"]
        assert host["cap_drop"] == ["ALL"], spec["name"]
        assert "cap_add" not in host, spec["name"]
        assert host["security_opt"] == ["no-new-privileges:true"], spec["name"]
        assert host["pids_limit"] > 0, spec["name"]
        assert host["mem_limit"] == host["memswap_limit"], spec["name"]
        assert "/tmp" in host["tmpfs"], spec["name"]
        for key in ("privileged", "devices", "binds", "volumes_from", "pid_mode", "userns_mode"):
            assert key not in host, (spec["name"], key)
        for mount in spec["mounts"]:
            assert mount["type"] == "volume", spec["name"]
            assert mount["source"].startswith("bdh-app-hello-"), spec["name"]
            assert not mount["source"].startswith("/"), spec["name"]


def test_firewall_helper_only_gets_net_admin(cfg):
    spec = T.firewall_container(cfg, "supervisor")
    host = spec["host_config"]
    assert host["cap_drop"] == ["ALL"]
    assert host["cap_add"] == ["NET_ADMIN", "NET_RAW"]
    assert host["read_only"] is True
    assert spec["mounts"] == []
    assert "--apps" in spec["command"] and cfg.apps_cidr in spec["command"]


def test_app_container_none(cfg):
    spec = T.app_container(cfg, plan("none"))
    assert spec["image"] == IMAGE
    # The supervisor, not the image, decides how the app runs.
    assert spec["entrypoint"] == ["python", "-m", "bdh_sdk.runtime"] and spec["command"] == []
    assert spec["user"] == "10001:10001" and spec["working_dir"] == "/tmp"
    assert spec["healthcheck"] == {"test": ["NONE"]}
    assert spec["host_config"]["network_mode"] == "bdh-app-hello"
    assert spec["ipv4_address"] == "10.213.7.2"
    assert spec["host_config"]["mem_limit"] == "96m"
    env = spec["environment"]
    assert env["BDH_BROKER_URL"] == "http://10.213.7.253:8099/_broker"
    assert "HTTP_PROXY" not in env and "HTTPS_PROXY" not in env
    assert env["BDH_APP_TOKEN"] == TOKEN
    assert env["BDH_HOST"] == "0.0.0.0" and env["BDH_PORT"] == "8000"
    [data] = spec["mounts"]
    assert (data["source"], data["target"], data["read_only"]) == ("bdh-app-hello-data", "/data", False)


def test_app_container_outbound_uses_proxy(cfg):
    env = T.app_container(cfg, plan("outbound"))["environment"]
    assert env["HTTPS_PROXY"] == "http://10.213.7.254:3128"
    assert env["BDH_BROKER_URL"] == "http://10.213.7.254:8099/_broker"
    assert "10.213.7.254" in env["NO_PROXY"]


def test_app_container_lan_uses_host_network(cfg):
    p = plan("lan")
    spec = T.app_container(cfg, p)
    assert spec["host_config"]["network_mode"] == "host"
    assert spec["network"] is None
    env = spec["environment"]
    assert env["BDH_HOST"] == "127.0.0.1"
    assert env["BDH_PORT"] == "9207"
    assert env["BDH_BROKER_URL"] == "http://172.17.0.1:8099/_broker"
    assert T.upstream(cfg, p) == "http://127.0.0.1:9207"
    assert T.network_spec(cfg, p) is None


def test_upstream_and_network(cfg):
    p = plan("outbound")
    assert T.upstream(cfg, p) == "http://10.213.7.2:8000"
    net = T.network_spec(cfg, p)
    assert net["internal"] is True
    assert net["subnet"] == "10.213.7.0/24"
    assert T.gateway_ip(cfg, 7, "outbound") == "10.213.7.254"
    assert T.gateway_ip(cfg, 7, "none") == "10.213.7.253"


def test_memory_limit_follows_plan(cfg):
    assert T.app_container(cfg, plan(memory_mb=256))["host_config"]["mem_limit"] == "256m"


def test_data_copy_helpers(cfg):
    snap = T.data_copy_container("hello", IMAGE, "snapshot")
    restore = T.data_copy_container("hello", IMAGE, "restore")
    for spec in (snap, restore):
        assert spec["host_config"]["network_mode"] == "none" and spec["network"] is None
        assert spec["entrypoint"] == ["sh", "-c"]
        # The writable side is always /data so a new volume gets the app uid.
        assert [(m["target"], m["read_only"]) for m in spec["mounts"]] == [("/src", True), ("/data", False)]
    assert [m["source"] for m in snap["mounts"]] == ["bdh-app-hello-data", "bdh-app-hello-data-snap"]
    assert [m["source"] for m in restore["mounts"]] == ["bdh-app-hello-data-snap", "bdh-app-hello-data"]
    assert "find /data -mindepth 1 -delete" in restore["command"][0]
    with pytest.raises(ValueError):
        T.data_copy_container("hello", IMAGE, "shell")

def _go2rtc_args(cfg, p):
    spec = T.companion_container(cfg, p, "go2rtc")
    return spec, json.loads(spec["command"][1])


def test_go2rtc_lan_api_is_loopback_only(cfg):
    """Browsers reach go2rtc through the app, which checks who may watch."""
    p = plan("lan", companions=("go2rtc",))
    spec, conf = _go2rtc_args(cfg, p)
    assert spec["host_config"]["network_mode"] == "host"
    assert conf["api"] == {"listen": "127.0.0.1:11907"}
    assert conf["webrtc"] == {"listen": ":8555"}
    assert conf["rtsp"] == {"listen": ""}
    assert T.app_env(cfg, p)["BDH_GO2RTC_URL"] == "http://127.0.0.1:11907"


def test_go2rtc_gc_soft_limit_below_cgroup_limit(cfg):
    spec, _ = _go2rtc_args(cfg, plan("lan", companions=("go2rtc",)))
    soft = int(spec["environment"]["GOMEMLIMIT"].removesuffix("MiB"))
    hard = int(spec["host_config"]["mem_limit"].removesuffix("m"))
    assert 0 < soft < hard


def test_go2rtc_lan_candidates_and_port(cfg):
    import dataclasses

    cfg = dataclasses.replace(cfg, go2rtc_webrtc_port=8556,
                              go2rtc_candidates=("192.168.10.216:8556",))
    _, conf = _go2rtc_args(cfg, plan("lan", companions=("go2rtc",)))
    assert conf["webrtc"] == {"listen": ":8556", "candidates": ["192.168.10.216:8556"]}


def test_go2rtc_bridged_has_no_webrtc(cfg):
    spec, conf = _go2rtc_args(cfg, plan("none", companions=("go2rtc",)))
    assert spec["ipv4_address"] == "10.213.7.3" or spec["ipv4_address"]
    assert conf["api"] == {"listen": ":1984"}
    assert conf["webrtc"] == {"listen": ""}


def test_config_reads_go2rtc_env(monkeypatch):
    from bdh_supervisor.config import Config

    monkeypatch.setenv("BDH_GO2RTC_WEBRTC_PORT", "8600")
    monkeypatch.setenv("BDH_GO2RTC_CANDIDATES", "10.0.0.5:8600, stun:8600")
    cfg = Config.from_env()
    assert cfg.go2rtc_webrtc_port == 8600
    assert cfg.go2rtc_candidates == ("10.0.0.5:8600", "stun:8600")


def test_aec_lan_sits_beside_go2rtc(cfg):
    p = plan("lan", companions=("go2rtc", "aec"))
    spec = T.companion_container(cfg, p, "aec")
    assert spec["name"] == "bdh-app-hello-aec"
    assert spec["image"] == cfg.aec_image
    assert spec["host_config"]["network_mode"] == "host"
    assert spec["environment"]["GO2RTC"] == "http://127.0.0.1:11907"
    # Loopback only: the app relays the kiosk's talk websocket after checking it.
    assert spec["environment"]["HTTP_HOST"] == "127.0.0.1"
    http, talk = int(spec["environment"]["HTTP_PORT"]), int(spec["environment"]["TALK_PORT"])
    env = T.app_env(cfg, p)
    assert env["BDH_AEC_URL"] == f"http://127.0.0.1:{http}"
    # Every host port of every slot stays distinct from the app and go2rtc ports.
    ports = set()
    for slot in range(254):
        for base in (cfg.lan_port_base, cfg.lan_go2rtc_port_base, cfg.lan_aec_port_base,
                     cfg.lan_aec_talk_port_base):
            ports.add(base + slot)
    assert len(ports) == 4 * 254
    assert {http, talk} == {cfg.lan_aec_port_base + 7, cfg.lan_aec_talk_port_base + 7}
    # AEC is far lighter than go2rtc, which keeps its larger limit for WebRTC.
    go2rtc, _ = _go2rtc_args(cfg, p)
    assert spec["host_config"]["mem_limit"] == "128m"
    assert go2rtc["host_config"]["mem_limit"] == "192m"


@pytest.mark.parametrize("network,companions", [("none", ("go2rtc", "aec")), ("lan", ("aec",))])
def test_aec_needs_lan_and_go2rtc(cfg, network, companions):
    with pytest.raises(ValueError):
        T.companion_container(cfg, plan(network, companions=companions), "aec")


def test_no_aec_url_without_the_companion(cfg):
    assert "BDH_AEC_URL" not in T.app_env(cfg, plan("lan", companions=("go2rtc",)))


def test_unknown_companion_is_refused(cfg):
    with pytest.raises(ValueError):
        T.companion_container(cfg, plan(), "socat")


def test_labels_opt_out_of_watchtower():
    assert T.labels("hello")["com.centurylinklabs.watchtower.enable"] == "false"


def test_gateway_candidate_differs_only_in_name_and_address(cfg):
    final = T.gateway_container(cfg, "gw@sha256:" + "a" * 64)
    cand = T.gateway_container(cfg, "gw@sha256:" + "a" * 64, candidate=True)
    assert (final["name"], final["ipv4_address"]) == (T.GATEWAY_NAME, f"{cfg.subnet_prefix}.255.254")
    assert (cand["name"], cand["ipv4_address"]) == (T.GATEWAY_NEXT_NAME, f"{cfg.subnet_prefix}.255.250")
    same = {k: v for k, v in cand.items() if k not in ("name", "ipv4_address")}
    assert same == {k: v for k, v in final.items() if k not in ("name", "ipv4_address")}
    env = final["environment"]
    assert env["BDH_GATEWAY_CONTROL_PORT"] == str(T.GATEWAY_CONTROL_PORT)
    assert env["BDH_GATEWAY_CONTROL_NET"] == cfg.egress_cidr


# -- DNS isolation (M4) ----------------------------------------------------------------

@pytest.mark.parametrize("network", ["none", "outbound", "lan"])
def test_an_unlabelled_image_keeps_its_exact_spec(cfg, network):
    p = plan(network, companions=("go2rtc",))
    assert T.app_container(cfg, p) == T._app_container(cfg, p)
    assert T.spec_hash(T.app_container(cfg, p, dns_isolated=False)) == T.spec_hash(T._app_container(cfg, p))
    assert T.companion_container(cfg, p, "go2rtc") == T._companion_container(cfg, p, "go2rtc")


@pytest.mark.parametrize("network", ["none", "outbound"])
def test_a_labelled_image_gets_no_resolver(cfg, network):
    p = plan(network, companions=("go2rtc",))
    for spec in (T.app_container(cfg, p, dns_isolated=True), T.companion_container(cfg, p, "go2rtc", True)):
        assert spec["host_config"]["dns"] == ["127.0.0.1"], spec["name"]


def test_lan_apps_are_never_isolated(cfg):
    p = plan("lan", companions=("go2rtc", "aec"))
    assert "dns" not in T.app_container(cfg, p, dns_isolated=True)["host_config"]
    assert "dns" not in T.companion_container(cfg, p, "aec", True)["host_config"]


def test_the_dns_probe_subject_is_an_app_container(cfg):
    """The check runs the real app host config, so it tests what apps get."""
    for network, isolated in (("none", False), ("outbound", False), ("outbound", True)):
        subject = T.dnsprobe_subject(cfg, "img", "n" * 12, "sx", network, isolated, None, T.DNSPROBE_SUBJECT_NET)
        app = T.app_container(cfg, plan(network), dns_isolated=isolated)["host_config"]
        for key in ("read_only", "cap_drop", "security_opt", "dns"):
            assert subject["host_config"].get(key) == app.get(key), key
        assert subject["network"] == T.DNSPROBE_SUBJECT_NET and subject["user"] == "10001:10001"


def test_the_dns_probe_networks(cfg):
    probe, subject = T.dnsprobe_networks(cfg)
    assert probe["internal"] is False and subject["internal"] is True
    assert T.dnsprobe_fixture_ip(cfg).startswith(cfg.subnet_prefix + ".254.")


def test_the_gateway_token_is_in_env_but_not_in_the_stamp(cfg):
    a = T.gateway_container(cfg, "img", token="bdhgw1_" + "a" * 43)
    assert a["environment"][T.GATEWAY_TOKEN_ENV] == "bdhgw1_" + "a" * 43
    assert a["labels"][T.TOKEN_VERIFIER_LABEL] == T.token_verifier("bdhgw1_" + "a" * 43)
    assert "bdhgw1_" not in json.dumps(a["labels"])
    assert "bdhgw1_" + "a" * 43 not in T.spec_hash(a)
    no_token = T.gateway_container(cfg, "img")
    assert T.GATEWAY_TOKEN_ENV not in no_token["environment"] and T.TOKEN_VERIFIER_LABEL not in no_token["labels"]

# -- BDH_IMAGE_DIGEST (the S4 fence) ---------------------------------------------------------------------

def test_image_digest_is_the_pinned_manifest_digest_or_nothing():
    good = "sha256:" + "0123456789abcdef" * 4
    assert T.image_digest("ghcr.io/blackdiamondhub/bdh-app-hello@" + good) == good
    assert T.image_digest("localhost:5000/bdh-app-hello@" + good) == good  # a registry port isn't a digest
    for bad in ("", None, "ghcr.io/blackdiamondhub/bdh-app-hello:1.0.0",  # a tag: fail closed
                "ghcr.io/blackdiamondhub/bdh-app-hello@sha256:" + "c" * 63,
                "ghcr.io/blackdiamondhub/bdh-app-hello@sha256:" + "C" * 64,
                "ghcr.io/blackdiamondhub/bdh-app-hello@sha512:" + "c" * 64,
                "ghcr.io/blackdiamondhub/bdh-app-hello@" + good + "\n",
                "ghcr.io/blackdiamondhub/bdh-app-hello@" + good + "@x",
                "sha256:" + "c" * 64):  # no '@': not an image pinned by digest
        assert T.image_digest(bad) == "", bad


@pytest.mark.parametrize("network", ["none", "outbound", "lan"])
@pytest.mark.parametrize("companions", [(), ("go2rtc",), ("go2rtc", "aec")])
def test_every_app_container_names_its_own_digest(cfg, network, companions):
    if "aec" in companions and network != "lan":
        pytest.skip("aec is lan-only")
    p = plan(network, companions=companions)
    env = T.app_container(cfg, p)["environment"]
    assert env["BDH_IMAGE_DIGEST"] == IMAGE.split("@", 1)[1]
    assert env["BDH_APP_VERSION"] == p.version  # the other half of the fence
    # A rebuild (same version, new digest) changes it, so the spec, so the container.
    import dataclasses

    rebuilt = dataclasses.replace(p, image=IMAGE.replace("c" * 64, "d" * 64))
    assert T.app_container(cfg, rebuilt)["environment"]["BDH_IMAGE_DIGEST"] == "sha256:" + "d" * 64
    assert T.spec_hash(T.app_container(cfg, rebuilt)) != T.spec_hash(T.app_container(cfg, p))


def test_a_tag_gives_an_empty_digest_never_the_tag(cfg):
    import dataclasses

    p = dataclasses.replace(plan(), image="ghcr.io/blackdiamondhub/bdh-app-hello:latest")
    assert T.app_container(cfg, p)["environment"]["BDH_IMAGE_DIGEST"] == ""


def test_only_app_containers_get_the_digest(cfg):
    """Companions, helpers and the gateway run other images: the variable would name the wrong one."""
    for spec in all_specs(cfg):
        if spec["name"] == "bdh-app-hello":
            assert "BDH_IMAGE_DIGEST" in spec["environment"]
        else:
            assert "BDH_IMAGE_DIGEST" not in (spec.get("environment") or {}), spec["name"]


def test_without_image_digest_is_the_previous_spec(cfg):
    spec = T.app_container(cfg, plan())
    old = T.without_image_digest(spec)
    assert "BDH_IMAGE_DIGEST" not in old["environment"]
    assert {k: v for k, v in spec["environment"].items() if k != "BDH_IMAGE_DIGEST"} == old["environment"]
    assert {k: v for k, v in spec.items() if k != "environment"} == {k: v for k, v in old.items() if k != "environment"}
    assert "BDH_IMAGE_DIGEST" in spec["environment"], "the input is left alone"
