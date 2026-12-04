import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sdk_channel  # noqa: E402

PIN = "bdh-sdk[runtime] @ https://github.com/blackdiamondhub/bdh-sdk/releases/download/v{v}/bdh_sdk-{v}-py3-none-any.whl\n"


@pytest.mark.parametrize("version", ["0.62.0b2", "1.0a1", "1.0rc1", "1.0.0.dev3", "1.0c2", "1.0.0-beta.1",
                                     "2.0.0b1.post1", "1.0.post1.dev0", "1!2.0rc3+local.1"])
def test_prereleases(version):
    assert sdk_channel.is_prerelease(version)


@pytest.mark.parametrize("version", ["0.61.0", "1.0", "1.0.post1", "1.0-1", "2.0.0+local", "1!1.0", "v3.1.4"])
def test_final_releases(version):
    assert not sdk_channel.is_prerelease(version)


def test_garbage_is_rejected():
    for bad in ("", "latest", "1.0.0-banana"):
        with pytest.raises(ValueError):
            sdk_channel.is_prerelease(bad)


def test_reads_the_pin(tmp_path, capsys):
    req = tmp_path / "requirements.in"
    req.write_text("# comment\n" + PIN.format(v="0.62.0b2") + "Django~=5.2.0\n", encoding="utf-8")
    sdk_channel.main([str(req)])
    assert capsys.readouterr().out.split() == ["version=0.62.0b2", "prerelease=true"]
    req.write_text(PIN.format(v="0.61.0"), encoding="utf-8")
    sdk_channel.main([str(req)])
    assert capsys.readouterr().out.split() == ["version=0.61.0", "prerelease=false"]
    req.write_text("Django~=5.2.0\n", encoding="utf-8")
    with pytest.raises(ValueError):
        sdk_channel.main([str(req)])


def test_the_repo_pin_parses():
    version = sdk_channel.pinned_sdk((ROOT / "runtime" / "requirements.in").read_text(encoding="utf-8"))
    sdk_channel.is_prerelease(version)
