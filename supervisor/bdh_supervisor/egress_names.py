"""Canonical host names for the connection (egress) report.

One stdlib-only module, vendored byte-for-byte into the gateway
(bdh-supervisor ``bdh_supervisor/egress_names.py``), the hub
(``egress/names.py``) and the catalog (``scripts/egress_names.py``). Each copy
is checked against the shared vectors in ``egress_names_vectors.json``; a CI
test in each repo pins this file's sha256 (``SHA`` is not part of the hash:
see ``digest()``).

The same function is used for a CONNECT target, an absolute URL's
authority, a Host header, a TLS server_name and a catalog baseline entry, so
the gateway, the hub and the baseline agree on what "the same host" is.
"""
import encodings.idna  # noqa: F401 - registers the "idna" codec
import hashlib
import ipaddress
import re

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Sentinels the gateway may record instead of a name.
INVALID, OTHER, NONE, UNKNOWN = "(invalid)", "(other)", "", "?"
SENTINELS = frozenset({INVALID, OTHER, NONE, UNKNOWN})
APP_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
APP_SENTINELS = frozenset({"(unmapped)", "(other)"})


def canonical_ip(value):
    """The canonical text of an IP literal (v4-mapped v6 -> v4), else None.
    Zone ids (``fe80::1%eth0``) are not accepted."""
    if "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def canonical_host(value):
    """A canonical host (lowercase A-label name, or IP literal), or None.

    Names: one trailing dot stripped; U-labels converted to A-labels
    (IDNA 2003, the stdlib codec); 1-253 characters; 2+ labels of 1-63
    ``[a-z0-9-]`` without a leading or trailing hyphen; ``xn--`` labels must
    round-trip. Something that looks like a dotted number but isn't a valid
    IPv4 address (``1.2.3``) is invalid, not a name.
    """
    if not isinstance(value, str) or not value or len(value) > 1024:
        return None
    v = value.strip()
    if v != value or not v:
        return None
    if v.startswith("[") and v.endswith("]"):
        return canonical_ip(v[1:-1]) if ":" in v else None
    if ":" in v:
        return canonical_ip(v)
    ip = canonical_ip(v)
    if ip:
        return ip
    if v.endswith("."):
        v = v[:-1]
    if not v or v.endswith(".") or ".." in v:
        return None
    if all(part.isdigit() for part in v.split(".")):
        return None  # 1.2.3, 999.1.1.1: not an address, and not a name either
    try:
        if v.isascii():
            name = v.lower()
        else:
            name = v.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if len(name) > 253:
        return None
    labels = name.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not LABEL.match(label):
            return None
        if label.startswith("xn--"):
            try:
                if label.encode("ascii").decode("idna").encode("idna").decode("ascii").lower() != label:
                    return None
            except (UnicodeError, ValueError):
                return None
        elif label[2:4] == "--":
            return None  # reserved "??--" labels other than xn--
    if labels[-1].isdigit():
        return None  # a numeric TLD would make 1.2.3.4-like names ambiguous
    return name


def split_authority(value, default_port):
    """``host[:port]`` / ``[v6]:port`` -> (canonical host, port), or None.

    Userinfo, an empty or non-numeric port (ASCII digits only) and ports
    outside 1-65535 are rejected."""
    if not isinstance(value, str) or not value or "@" in value or any(c.isspace() for c in value):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        host, rest = value[:end + 1], value[end + 1:]
        if rest and not rest.startswith(":"):
            return None
        port = rest[1:] if rest else None
    elif value.count(":") == 1:
        host, port = value.split(":")
    elif ":" in value:
        return None  # a bare IPv6 literal needs brackets in an authority
    else:
        host, port = value, None
    if port is not None:
        # ASCII digits only: str.isdigit() and int() also take other scripts' digits.
        if not (port.isascii() and port.isdigit()) or len(port) > 5:
            return None
        port = int(port)
    else:
        port = default_port
    if not 1 <= port <= 65535:
        return None
    host = canonical_host(host)
    return (host, port) if host else None


def is_ip(host):
    return canonical_ip(host) == host


def valid_recorded(value):
    """A host or SNI value the hub accepts in a report row."""
    return value in SENTINELS or canonical_host(value) == value


def valid_app(value):
    return value in APP_SENTINELS or bool(isinstance(value, str) and APP_ID.match(value))


def digest(text=None):
    """sha256 of this module's source with the ``SHA = ...`` line removed."""
    if text is None:
        with open(__file__, encoding="utf-8") as fh:
            text = fh.read()
    body = "".join(line for line in text.replace("\r\n", "\n").splitlines(keepends=True)
                   if not line.startswith("SHA = "))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


SHA = "238e0fb35847146325a97b8390dc2c2da24c0b125df1a189d763280a5c98c938"
