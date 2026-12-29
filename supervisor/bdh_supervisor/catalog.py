"""The app catalog: which image is an app version.

The hub only names an app and version; the supervisor looks the image up in
the catalog itself (``BDH_CATALOG_URL``, normally
``https://raw.githubusercontent.com/blackdiamondhub/bdh-app-catalog/main/catalog.json``),
so nothing the hub sends ends up in an image reference. Format (schema 1, see
blackdiamondhub/bdh-app-catalog)::

    {"schema": 1,
     "apps": {"hello": {"repo": "blackdiamondhub/bdh-app-hello",
                        "versions": [{"version": "1.0.0", "hub_api": 2, "kind": "image",
                                      "image": "ghcr.io/blackdiamondhub/bdh-app-hello@sha256:<hex>",
                                      "base": "ghcr.io/blackdiamondhub/bdh-app-runtime@sha256:<hex>",
                                      "build": "<builder run>", ...}]}}}

Images come only from ``<prefix>bdh-app-<id>`` for an accepted prefix
(``BDH_IMAGE_PREFIXES``, default ``ghcr.io/blackdiamondhub/``) and are always
pinned by digest; ``base`` must
be a digest of ``<prefix>bdh-app-runtime`` (its prefix may differ from the
image's). Wheel entries (``kind: wheel``, hub API 1) are not runnable here.

GHCR keeps digests when an org is renamed, so the same digest under two
accepted prefixes is the same image (see :func:`same_image`).
"""
import json
import re
import time
import urllib.parse
import urllib.request

from packaging.version import InvalidVersion, Version

from .config import NEW_ORG, OLD_ORG
from .models import DIGEST_RE, ImageRef

MAX_CATALOG_BYTES = 4 * 1024 * 1024
CACHE_SECONDS = 60
SCHEMA = 1
BUILD_RE = re.compile(r"^[0-9A-Za-z._:+-]{0,128}$")


class CatalogError(Exception):
    pass


class NeedsNewerHub(CatalogError):
    """An entry or image whose ``min_hub`` is above the level of the hub that runs now."""


def _check_url(url, allow_http):
    parts = urllib.parse.urlsplit(url or "")
    if parts.scheme != "https" and not (allow_http and parts.scheme == "http"):
        raise CatalogError(f"catalog URLs must be https: {url!r}")
    if not parts.netloc:
        raise CatalogError(f"bad URL: {url!r}")
    return url


def app_repo(prefix, app_id):
    return f"{prefix}bdh-app-{app_id}"


def base_repo(prefix):
    return f"{prefix}bdh-app-runtime"


def _prefixes(prefix):
    return (prefix,) if isinstance(prefix, str) else tuple(prefix)


def _pinned(ref, repos, what):
    if not isinstance(ref, str) or "@" not in ref:
        raise CatalogError(f"{what} must be pinned by digest: {ref!r}")
    name, digest = ref.rsplit("@", 1)
    if name not in repos or not DIGEST_RE.match(digest):
        raise CatalogError(f"{what} must be {' or '.join(repos)}@sha256:<digest>, not {ref!r}")
    return ref


def unprefixed(ref, prefixes):
    """``ref`` without its accepted registry prefix, or None if it has none."""
    for prefix in _prefixes(prefixes):
        if isinstance(ref, str) and ref.startswith(prefix):
            return ref[len(prefix):]
    return None


# Known registry moves, for comparison only: an image recorded under the old
# org is the same image as the new org's ref with the same name and digest,
# whether or not the old prefix is still accepted for pulls.
RENAMED = {f"ghcr.io/{OLD_ORG}/": f"ghcr.io/{NEW_ORG}/"}


def _renamed(ref):
    if isinstance(ref, str):
        for old, new in RENAMED.items():
            if ref.startswith(old):
                return new + ref[len(old):]
    return ref


def same_image(a, b, prefixes):
    """True if ``a`` and ``b`` are the same name and digest under accepted
    prefixes (an image recorded before the org rename counts under the new one)."""
    if a == b:
        return True
    prefixes = _prefixes(prefixes)
    prefixes = (*prefixes, *(RENAMED.get(p, p) for p in prefixes))
    rest = unprefixed(_renamed(a), prefixes)
    return rest is not None and "@" in rest and rest == unprefixed(_renamed(b), prefixes)


def image_ref(entry, app_id, prefix):
    """``prefix`` is one accepted registry prefix or a sequence of them."""
    prefixes = _prefixes(prefix)
    if entry.get("kind") != "image":
        raise CatalogError(f"{app_id} {entry.get('version')} is not an image (kind {entry.get('kind')!r})")
    build = entry.get("build", "")
    if not isinstance(build, str) or not BUILD_RE.match(build):
        raise CatalogError("catalog entry has a bad build")
    return ImageRef(
        version=entry["version"],
        image=_pinned(entry.get("image"), [app_repo(p, app_id) for p in prefixes], "image"),
        base=_pinned(entry.get("base"), [base_repo(p) for p in prefixes], "base"),
        build=build,
        min_hub=min_hub(entry),
    )


# The largest min_hub a well-formed entry or manifest can state.
MAX_HUB_LEVEL = 10_000


def min_hub(doc):
    """The hub level ``doc`` (a catalog entry or an app manifest) needs: 0 when
    it says nothing, and more than any hub has when the value is malformed, so
    a bad value refuses rather than admits."""
    level = (doc or {}).get("min_hub", 0) if isinstance(doc, dict) else 0
    if level is None:
        return 0
    if not isinstance(level, int) or isinstance(level, bool) or not 0 <= level <= MAX_HUB_LEVEL:
        return MAX_HUB_LEVEL + 1
    return level


def asks_unlimited_ha(manifest):
    """Whether ``manifest`` asks for an unlimited Home Assistant call grant
    (``ha.call:<service>`` with no ``@`` target list): a version the hub may
    refuse to let run once its HA limits are on."""
    perms = (manifest or {}).get("permissions") if isinstance(manifest, dict) else None
    if not isinstance(perms, list):
        return False
    return any(isinstance(p, str) and p.startswith("ha.call:") and "@" not in p for p in perms)


class _Level:
    """A hub level given as an int or a callable (the live probe), asked at
    most once and only when an entry actually states a ``min_hub``."""

    def __init__(self, value):
        self.value = value
        self._got = None

    def get(self):
        if isinstance(self.value, _Level):
            return self.value.get()
        if self._got is None:
            got = self.value() if callable(self.value) else self.value
            self._got = got if isinstance(got, int) and not isinstance(got, bool) else 0
        return self._got

    def below(self, need):
        """Whether the hub is below ``need`` (never asked when ``need`` is 0)."""
        return need > 0 and need > self.get()


def find_version(catalog, app_id, version, hub_api, prefix, hub_level=0):
    """The :class:`ImageRef` of ``app_id`` ``version``.

    ``hub_level`` is the hub's level as read live from the hub (an int, or a
    callable asked only if the entry states ``min_hub``; a hub that can't
    say counts as 0); an entry whose ``min_hub`` is above it is refused.
    """
    level = hub_level if isinstance(hub_level, _Level) else _Level(hub_level)
    if not isinstance(catalog, dict) or catalog.get("schema") != SCHEMA:
        raise CatalogError(f"unknown catalog schema {catalog.get('schema') if isinstance(catalog, dict) else None!r}")
    apps = catalog.get("apps")
    app = apps.get(app_id) if isinstance(apps, dict) else None
    if not isinstance(app, dict):
        raise CatalogError(f"{app_id} is not in the catalog")
    for entry in app.get("versions") or []:
        if not isinstance(entry, dict) or entry.get("version") != version:
            continue
        if entry.get("yanked"):
            raise CatalogError(f"{app_id} {version} was yanked: {entry['yanked']}")
        if entry.get("hub_api") != hub_api:
            raise CatalogError(f"{app_id} {version} targets hub API {entry.get('hub_api')}, "
                               f"this supervisor runs {hub_api}")
        if level.below(min_hub(entry)):
            raise NeedsNewerHub(f"{app_id} {version} needs a newer hub")
        return image_ref(entry, app_id, prefix)
    raise CatalogError(f"{app_id} {version} is not in the catalog")


NETWORK_RANK = {"none": 0, "outbound": 1, "lan": 2}
# A newer version on a channel at least this stable blocks a nightly rebuild
# of the installed one (it wins; the hub offers it as a version update).
CHANNEL_RANK = {"beta": 0, "stable": 1}


def _entries(catalog, app_id):
    if not isinstance(catalog, dict) or catalog.get("schema") != SCHEMA:
        raise CatalogError(f"unknown catalog schema {catalog.get('schema') if isinstance(catalog, dict) else None!r}")
    apps = catalog.get("apps")
    app = apps.get(app_id) if isinstance(apps, dict) else None
    if not isinstance(app, dict):
        raise CatalogError(f"{app_id} is not in the catalog")
    return [e for e in app.get("versions") or [] if isinstance(e, dict)]


def _parse(version):
    try:
        return Version(str(version))
    except InvalidVersion:
        return None


def widened(manifest, entry):
    """What ``entry`` asks for beyond the installed ``manifest`` (empty: nothing).

    Only fields the installed manifest states are compared, so an old record
    without them can't block a rebuild by itself.
    """
    out = []
    if "permissions" in manifest and set(entry.get("permissions") or []) - set(manifest.get("permissions") or []):
        out.append("permissions")
    if "network" in manifest and (NETWORK_RANK.get(entry.get("network") or "none", 3)
                                  > NETWORK_RANK.get(manifest.get("network") or "none", 0)):
        out.append("network")
    if "companions" in manifest and set(entry.get("companions") or []) - set(manifest.get("companions") or []):
        out.append("companions")
    if "memory_mb" in manifest:
        try:
            if int(entry.get("memory_mb") or 0) > int(manifest.get("memory_mb") or 0):
                out.append("memory")
        except (TypeError, ValueError):
            out.append("memory")
    return out


def rebuild_check(catalog, app_id, version, hub_api, prefix, manifest, hub_level=0):
    """What the catalog has for the installed ``version``, for a same-version rebuild.

    Returns ``{"ref", "newer", "blocked", "widened"}``: ``newer`` is True when a
    newer, non-yanked image of this hub API is on a channel at least as stable
    as the installed entry's; ``blocked`` is ``"needs_approval"`` when the
    entry asks for more than the installed manifest. Raises CatalogError when
    the version can't be run (missing, yanked, another hub API, bad pin).
    """
    level = _Level(hub_level)
    ref = find_version(catalog, app_id, version, hub_api, prefix, level)
    entries = _entries(catalog, app_id)
    entry = next(e for e in entries if e.get("version") == version)
    rank = CHANNEL_RANK.get(entry.get("channel") or "stable", 1)
    current = _parse(version)
    newer = False
    for e in entries:
        if (e.get("yanked") or e.get("kind") != "image" or e.get("hub_api") != hub_api
                or level.below(min_hub(e))):  # the hub can't offer one it can't take
            continue
        v = _parse(e.get("version"))
        if current is None or v is None or v <= current:
            continue
        if CHANNEL_RANK.get(e.get("channel") or "stable", 1) >= rank:
            newer = True
            break
    wider = widened(manifest or {}, entry)
    return {"ref": ref, "newer": newer, "blocked": "needs_approval" if wider else "", "widened": wider}


class Catalog:
    def __init__(self, url, prefix=("ghcr.io/blackdiamondhub/",), allow_http=False,
                 opener=None):
        self.url = url
        self.prefix = _prefixes(prefix)
        self.allow_http = allow_http
        self.opener = opener or urllib.request.urlopen
        self._cached = None
        self._fetched = 0.0

    def load(self, force=False):
        if not self.url:
            raise CatalogError("BDH_CATALOG_URL is not set")
        if not force and self._cached is not None and time.monotonic() - self._fetched < CACHE_SECONDS:
            return self._cached
        _check_url(self.url, self.allow_http)
        try:
            with self.opener(self.url, timeout=20) as resp:
                raw = resp.read(MAX_CATALOG_BYTES + 1)
        except OSError as exc:
            raise CatalogError(f"cannot fetch the catalog: {exc}") from exc
        if len(raw) > MAX_CATALOG_BYTES:
            raise CatalogError("catalog is too large")
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise CatalogError("catalog is not JSON") from exc
        self._cached, self._fetched = data, time.monotonic()
        return data

    def image(self, app_id, version, hub_api, force=True, hub_level=0):
        return find_version(self.load(force=force), app_id, version, hub_api, self.prefix, hub_level)

    def check(self, data, app_id, version, hub_api, manifest, hub_level=0):
        """:func:`rebuild_check` on ``data`` from :meth:`load` (no fetch)."""
        return rebuild_check(data, app_id, version, hub_api, self.prefix, manifest, hub_level)
