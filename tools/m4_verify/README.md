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
| `not yet verified: skipped` | a newer build wasn't applied on purpose; the skip code from `/rebuilds` is shown (e.g. `auto_update_off`) |
| `not yet verified: updating` | an install or update is in progress |
| `problem` | runs another build, lags with no skip recorded, resolves a name, lacks `dns=127.0.0.1` on a labelled image, or the probe couldn't run |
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
`BDH_SECRETS_CMD` to any script that prints a secret for `get <name>`):

```powershell
$env:BDH_VERIFY_SITES = "mi=<ssh-dest>=<hub-lan-ip>;sp=<ssh-dest>=<hub-lan-ip>=<jump-host>"
$env:BDH_VERIFY_SUDO  = "<name of the secret with the hosts' sudo password>"
.\tools\m4_verify\m4_verify.ps1 -Label before -OutDir C:\somewhere\evidence
# ... rollout ...
.\tools\m4_verify\m4_verify.ps1 -Label after -Compare before -OutDir C:\somewhere\evidence
```

Or on one host directly: `sudo python3 m4_verify_host.py <hub-lan-ip> <label>` (one JSON document on stdout).

Hosts and credentials are never stored here: they come from the environment and the secret store.
The output contains container ids, image digests and LAN addresses, so keep it out of the repo.

Tests: `tests/test_m4_verify_tool.py` (the categories, with fixtures; runs in CI).
