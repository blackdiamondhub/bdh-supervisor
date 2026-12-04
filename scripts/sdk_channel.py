"""The bdh-sdk pinned in runtime/requirements.in and the base channel it allows.

    python scripts/sdk_channel.py [runtime/requirements.in]

prints ``version=<v>`` and ``prerelease=true|false`` (GitHub output lines).
publish.yml always pushes ``bdh-app-runtime:hub-api-N-beta``, and moves the
stable ``hub-api-N`` only when the SDK is a final release, so stable hubs never
get a pre-release SDK. retag.yml uses ``prerelease`` the same way.
"""
import re
import sys
from pathlib import Path

PIN = re.compile(r"^bdh-sdk\b[^#\n]*?/bdh_sdk-([^-/\s]+)-py3[^\s]*\.whl", re.MULTILINE)
# PEP 440: [N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local], with the spec's spelling variants.
VERSION = re.compile(
    r"^v?(?:\d+!)?\d+(?:\.\d+)*"
    r"(?P<pre>[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?"
    r"(?:-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?"
    r"(?P<dev>[-_.]?dev[-_.]?\d*)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$",
    re.IGNORECASE,
)


def pinned_sdk(text):
    m = PIN.search(text)
    if not m:
        raise ValueError("no bdh-sdk wheel pin found")
    return m.group(1)


def is_prerelease(version):
    m = VERSION.match(version.strip())
    if not m:
        raise ValueError(f"not a PEP 440 version: {version!r}")
    return bool(m.group("pre") or m.group("dev"))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path = Path(argv[0] if argv else Path(__file__).resolve().parent.parent / "runtime" / "requirements.in")
    version = pinned_sdk(path.read_text(encoding="utf-8"))
    print(f"version={version}")
    print(f"prerelease={'true' if is_prerelease(version) else 'false'}")


if __name__ == "__main__":
    main()
