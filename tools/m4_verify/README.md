# m4_verify

A read-only snapshot of a hub host, made to verify a supervisor, gateway or runtime rollout (M4 egress
report, `docs/apps-and-connectors-design.md` §12 on the hub repo). Use it before and after a rollout and
compare.

## What it reports

- the supervisor and gateway containers, their images, and whether the gateway runs the image the
  supervisor's `gateway.ref` names; the gateway's memory (cgroup) and CPU throttling
- the supervisor's `/healthz`, `/gateway` (DNS isolation self-check), `/apps` and `/rebuilds`, read
  through the hub's own supervisor client
- which addresses reach the broker, the host's NAT rules, memory and disk headroom
- **one category per installed app** (`verification`, with counts in `summary.verification_counts`):

| Category | Meaning |
|---|---|
| `verified` | runs the installed build, and a name lookup inside it fails (and, for an image with the DNS label, it has `dns=127.0.0.1`) |
| `not yet verified: stopped` | not running, so it hasn't run the installed build yet (idle on-demand, or stopped) |
| `not yet verified: skipped` | the newest `/rebuilds` record for the app is a skip of the very build the catalog offers; its code is shown (e.g. `auto_update_off`) |
| `not yet verified: updating` | an install or update is in progress |
| `not yet verified` (waiting for update window) | the catalog offers a newer build than the app runs, and no update window has read the catalog in a poll that could apply it (a `scheduled` poll; startup and refresh polls only detect) since the supervisor first saw that build (`catalog_image_seen`, stamped with the time of the poll that found it), or that window is still open |
| `problem` | runs another build, failed, lags (an update window read the catalog after the build was first seen and recorded neither an update nor a skip; on a supervisor without `catalog_image_seen`, any lag with no skip as the newest record), the update to it failed, resolves a name, lacks `dns=127.0.0.1` on a labelled image, or a check couldn't run (probe exit, image inspect, or `/rebuilds` unreadable for an app behind the catalog: "update history unavailable") |
| `lan` | host network: the DNS checks don't apply |

Only `verified` is a pass. `not yet verified` is neither a pass nor a problem.

## Read-only

On the host, as root, it runs only `docker ps`, `docker inspect`, `docker image inspect`, `docker logs`,
`iptables -S`, reads cgroup and `/proc` files, `cat`s `gateway.ref` in the supervisor, makes GET requests
through the hub container, and in each running none/outbound app runs one `python -c` that calls
`getaddrinfo` (it changes nothing). It never prints container environments or tokens; only the
gateway's token verifier (a sha256 the supervisor already publishes).

## Running it

From a PC with ssh access to the hubs and a secret store (the `secrets` skill by default; set
`BDH_SECRETS_CMD` to any command that prints a secret for `get <name>`):

```powershell
$env:BDH_VERIFY_SITES = "mi=<ssh-dest>=<hub-lan-ipv4>;sp=<ssh-dest>=<hub-lan-ipv4>=<jump-host>"
$env:BDH_VERIFY_SUDO  = "<name of the secret with the hosts' sudo password>"
python tools/m4_verify/m4_verify.py --label before --out-dir C:\somewhere\evidence
# ... rollout ...
python tools/m4_verify/m4_verify.py --label after --compare before --out-dir C:\somewhere\evidence
```

How it reaches a host:
- Every field is checked first: site key `[a-z0-9_-]`, ssh destination and jump host as
  `[user@]hostname`, the hub address as IPv4, labels `[A-Za-z0-9_-]`. Anything else stops the run.
- The remote command is a constant, after `--`: `sudo -S -k -p '' python3 -c '<BOOT>'`. Down ssh's stdin
  go the password line, a fixed sentinel line, then the host script (with its two checked arguments set
  at the top). Nothing is uploaded. `-k` makes sudo always read the password line, even with cached
  credentials; where sudo asks for nothing (NOPASSWD) the line reaches python, and BOOT (a constant)
  drops everything before the sentinel, so the password is never run as code.
- Remote stderr is never shown. A failure prints the exit code and only BOOT's fixed
  `M4VERIFY-ERROR: <type> at line <n>` line (password redacted). Output containing the password is refused.
- A site whose ssh or script exits non-zero, or whose output isn't the JSON snapshot for that label
  and address, gets **no** evidence file, and the run exits 1. Files are written whole (temp + rename).

Or on one host directly: `sudo python3 m4_verify_host.py <hub-lan-ipv4> <label>` (one JSON document on stdout).

Hosts and credentials are never stored here: they come from the environment and the secret store.
The output contains container ids, image digests and LAN addresses, so keep it out of the repo.

Tests: `tests/test_m4_verify_tool.py` (the categories, the driver's input checks, framing, transfer and
exit failures; runs in CI, no ssh or Docker). `tests/test_m4_verify_sudo.py` runs the real remote
command under real sudo (password required, NOPASSWD, cached credentials, wrong password) and checks
the password never reaches stdout, stderr or evidence; it needs root and sudo, so run it in a
throwaway container: `sh tools/m4_verify/sudo_check.sh` (Docker).
