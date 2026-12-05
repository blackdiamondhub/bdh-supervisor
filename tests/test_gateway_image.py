"""The gateway image's inputs and identity (gateway/Dockerfile, scripts/gateway_rev.py)."""
import importlib.util
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gateway_rev", ROOT / "scripts" / "gateway_rev.py")
gateway_rev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway_rev)


def test_every_copied_file_is_part_of_the_rev():
    dockerfile = (ROOT / "gateway" / "Dockerfile").read_text()
    copied = re.findall(r"^COPY\s+(?:--\S+\s+)*(\S+)\s+\S+\s*$", dockerfile, re.M)
    assert copied, "no COPY lines"
    listed = set(gateway_rev.sources(ROOT))
    assert "gateway/Dockerfile" in listed
    assert set(copied) <= listed, set(copied) - listed
    for rel in listed:
        assert (ROOT / rel).is_file(), rel


def test_the_base_image_is_pinned_by_digest():
    froms = re.findall(r"^FROM\s+(\S+)", (ROOT / "gateway" / "Dockerfile").read_text(), re.M)
    assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms), froms


def test_the_gateway_needs_only_the_standard_library():
    """It runs from a bare python image: no third-party or sibling imports."""
    src = (ROOT / "supervisor" / "bdh_supervisor" / "gateway.py").read_text()
    imports = set(re.findall(r"^(?:from|import)\s+([\w.]+)", src, re.M))
    assert not {i for i in imports if i.startswith((".", "bdh_supervisor", "docker", "fastapi"))}, imports
    assert "from ." not in src


def test_rev_changes_with_the_inputs_but_not_line_endings(tmp_path):
    for rel in gateway_rev.sources(ROOT) + ["gateway/sources.txt"]:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    base = gateway_rev.rev(tmp_path)
    assert base == gateway_rev.rev(ROOT) and re.fullmatch(r"[0-9a-f]{64}", base)
    gw = tmp_path / "supervisor" / "bdh_supervisor" / "gateway.py"
    gw.write_bytes(gw.read_bytes().replace(b"\n", b"\r\n"))
    assert gateway_rev.rev(tmp_path) == base
    gw.write_bytes(gw.read_bytes() + b"# change\r\n")
    assert gateway_rev.rev(tmp_path) != base


def test_the_supervisor_image_carries_the_gateway_ref():
    dockerfile = (ROOT / "supervisor" / "Dockerfile").read_text()
    assert "ARG GATEWAY_REF" in dockerfile and "/opt/bdh/gateway.ref" in dockerfile
    publish = (ROOT / ".github" / "workflows" / "publish.yml").read_text()
    # The gateway is published before the supervisor, and latest moves last.
    order = [publish.index(s) for s in ("name: bdh-gateway", "name: bdh-supervisor", "name: Move latest")]
    assert order == sorted(order)
    assert "bdh-supervisor:latest" not in publish.split("name: Move latest")[0]
