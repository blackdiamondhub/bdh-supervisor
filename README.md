# bdh-supervisor

Runs Black Diamond Hub apps, each in its own hardened container built from its own image. The repo builds two images:

| Image | Tags | What it is |
|---|---|---|
| `ghcr.io/blackdiamondhub/bdh-app-runtime` | `hub-api-2`, `hub-api-2-beta`, `sha-<commit>` | The **base** every app image is built `FROM`. It contains only the common runtime: Python 3.13, Django, uvicorn (one worker), whitenoise, requests, websocket-client, channels, websockets and the pinned `bdh-sdk`. It also ships `/opt/bdh/constraints.txt` (its exact pins), `/opt/bdh/check.py` and `/opt/bdh/hub_api`, and is labelled `org.blackdiamondlodge.bdh.runtime=1`, `org.blackdiamondlodge.bdh.hub_api=2` and `org.blackdiamondlodge.bdh.sdk=<bdh-sdk version>`. App libraries are **not** in the base. |
| `ghcr.io/blackdiamondhub/bdh-supervisor` | `latest`, `sha-<commit>` | The supervisor: a small FastAPI service and the **only** process with the Docker socket. The same image also provides the one-shot firewall helper. |
| `ghcr.io/blackdiamondhub/bdh-gateway` | `rev-<rev12>`, `sha-<commit>` | The shared app gateway (broker relay, egress proxy). Built from `gateway/Dockerfile`; each supervisor release names one gateway digest (below). |

`publish.yml` pushes the images on every push to `main`, attests them (`actions/attest-build-provenance` with `push-to-registry`), and writes the base digest to the run summary. All three GHCR packages are public (a new package starts private: make `bdh-gateway` public once after its first publish, or hubs keep their running gateway and report it `stale`), so hubs pull them without credentials.

**The gateway image.** The gateway is a shared process every app goes through, so a supervisor release must not restart it. Its image is identified by a *rev*, the hash of the files in [`gateway/sources.txt`](gateway/sources.txt) ([`scripts/gateway_rev.py`](scripts/gateway_rev.py)). `publish.yml` reuses `bdh-gateway:rev-<rev12>` when it exists and builds it otherwise, then builds the supervisor with that digest baked in (`/opt/bdh/gateway.ref`), and moves `bdh-supervisor:latest` last. On the hub the supervisor compares the running gateway's image ID and spec stamp with that ref: unchanged means no recreate. A changed gateway is replaced verify-first: the new one starts as `bdh-gateway-next` at `10.213.255.250` and must answer `GET /ready` on its control port (`:3129`, answered only on its `bdh-egress` address) before the old one is removed; it is then renamed and moved to `.254` and attached to every app network, without a second recreate. If it can't be attached, the supervisor recreates it, then falls back to the previous image (`/state/gateway.prev`). A fallback is held only once the previous image is confirmed answering at `.254`: the supervisor then doesn't touch the gateway again until the gateway ref or the set of app networks changes, or `POST /gateway/retry` asks it to (no timed retry, since each retry stops and recreates the gateway every app goes through). The hold is kept in `/state/gateway.hold`, so a supervisor restart doesn't release it, and a network list Docker can't answer counts as unknown, not as a change. The hold lasts only while the fallback is healthy (running, answering at `.254`, on the committed token); a stopped, silent or wrong-token fallback loses it and is recovered by the timed path, and a deadline set by a later failure is never cut short. Any other failed recovery (no previous image, or a fallback that doesn't answer) keeps the timed retry. App networks are created and removed under the same lock as gateway verification. Attachment is checked by address only. The supervisor asks Docker for a fixed MAC per app network, but some Docker versions pick their own (`02:42:` plus the IP bytes), so the slot map the gateway uses to attribute traffic takes the MAC Docker reports for each attachment. A pull that fails, or a candidate that never answers, keeps the running gateway and retries after 1, 2, 5, 15 and then every 60 minutes; the deadline is checked where the retry happens, so the hourly pass doesn't retry early. `/healthz` reports `gateway` (`state` `ok`, `stale`, `degraded` or `down`, with the ref and rev). A rollback is a supervisor rollback: the older supervisor names the older gateway digest. Builds without a baked ref (local, CI candidates) run the gateway from the supervisor image as before.

The base has two channel tags. `hub-api-N-beta` always follows `main`. The stable `hub-api-N` moves only when the `bdh-sdk` pinned in `runtime/requirements.in` is a final release ([`scripts/sdk_channel.py`](scripts/sdk_channel.py) does the PEP 440 check). The catalog builds stable app versions on `hub-api-N` and beta versions on `hub-api-N-beta`, so a pre-release SDK never reaches stable hubs; ship it to beta first and let the final SDK release move both tags. To point a tag at an already-published base (a rollback, say), run `retag.yml`: `gh workflow run retag.yml -f source=sha-<commit> -f channel=stable` (or `channel=beta`, or `source=sha256:<digest>`). It refuses to put a pre-release SDK on the stable tag.

The hub never talks to Docker. It tells the supervisor *which app and which version*, plus what the admin approved. The image comes from the catalog. Mounts, users, capabilities, limits and networking come from platform templates in [`templates.py`](supervisor/bdh_supervisor/templates.py) and are never taken from the request or the image.

## App images

Apps don't build images. An app repo publishes a GitHub release with a wheel, a hash-locked lockfile and its manifest (the SDK's `app-release.yml`). The catalog repo's builder workflow (`bdh-app-catalog/.github/workflows/build.yml`) then, for each app:

1. builds `ghcr.io/blackdiamondhub/bdh-app-<id>` from the SDK template, `FROM bdh-app-runtime@sha256:…` (the digest of `hub-api-2` for a stable version, `hub-api-2-beta` for a beta);
2. installs the wheel and its locked dependencies with `pip install --require-hashes -c /opt/bdh/constraints.txt`, runs `pip check`, and fails if any base-owned distribution changed;
3. runs `compileall` on the app layer and resets `USER` to the non-root user;
4. smoke-tests the image (imports, migrations, `/_bdh/health`);
5. pushes the image, attests it, and opens one catalog PR with the new entries.

A base bump rebuilds the apps of that channel in one matrix run and one catalog PR. Only apps marked `custom_base: true` in the catalog may add raw Dockerfile steps.

A catalog version entry for an image looks like this:

```json
{
  "version": "2.1.0",
  "hub_api": 2,
  "kind": "image",
  "image": "ghcr.io/blackdiamondhub/bdh-app-cameras@sha256:<64 hex>",
  "base": "ghcr.io/blackdiamondhub/bdh-app-runtime@sha256:<64 hex>",
  "build": "<builder run id>",
  "permissions": ["…"], "network": "lan", "lifecycle": "always", "memory_mb": 96, "companions": ["go2rtc", "aec"]
}
```

The supervisor only accepts `kind: "image"` entries whose `hub_api` equals its own. `image` must be `<prefix>bdh-app-<same id>@sha256:…` and `base` must be `<prefix>bdh-app-runtime@sha256:…`, each under one of the accepted prefixes (`BDH_IMAGE_PREFIX` plus `BDH_IMAGE_PREFIXES`; image and base may use different ones). Tags are refused.

The GitHub org moved from `blackdiamondlodge` to `blackdiamondhub`. Only `ghcr.io/blackdiamondhub/` is accepted by default now (the old prefix was dropped once every hub had moved). If several prefixes are configured, a catalog change that only moves an installed app's image (or base) to another accepted prefix with the same digest is not an upgrade: the supervisor updates the recorded name and leaves the app running (no pull, re-verification, snapshot or restart).

### What the supervisor checks before running an image

1. **Attestation (trust).** Before pulling, the supervisor gets the image digest's attestations from the GitHub API (`/repos/<org>/bdh-app-catalog/attestations/sha256:…`, from `blackdiamondhub`, which also serves the bundles made before the rename; if several repositories are configured, a 404 or an empty list falls through to the next). It verifies each Sigstore bundle (certificate chain, transparency log and signature) with the signer identity pinned to `https://github.com/<org>/bdh-app-catalog/.github/workflows/build.yml@refs/heads/main` for either org (bundles made before the rename stay signed by the old one), then checks that the signed statement is SLSA provenance for exactly that digest. If no bundle vouches for the image, it is refused. This is the equivalent of `cosign verify-attestation --type slsaprovenance --certificate-identity … --certificate-oidc-issuer https://token.actions.githubusercontent.com`. It is on by default (`BDH_ATTESTATION=required`); `off` exists only for the integration tests, which build images locally.
2. **Compatibility (not security).** After pulling the image and its base by digest:
   * the base must carry the runtime and `hub_api` labels for this supervisor;
   * the app image's rootfs `diff_ids` must start with the base's `diff_ids`, so it really was built `FROM` that base;
   * the image must not declare `VOLUME`s or change the base's `ENV`.

   The manifest (`PluginSpec`) the builder wrote into the image is copied out of a created, never-started container. Its id and version must match the catalog entry.
3. **Run template.** The supervisor always sets the user (`10001`), entrypoint (`python -m bdh_sdk.runtime`), command, working directory, environment and mounts itself. It disables the image's `HEALTHCHECK`. The only mount is the app's `/data` volume, so no anonymous volumes are created.

## How an app runs

```
 browser ─► hub (djangoapp, host network) ──HTTP──► http://10.213.<slot>.2:8000   bdh-app-<id>
              │      ▲  unix socket                                              (its own image)
              │      └──────────── bdh-supervisor ── docker.sock                     │
              │                                                                      │ BDH_BROKER_URL
              └── broker 172.17.0.1:8099/_broker ◄── relay :8099 ── bdh-gateway ◄────┘
                                                      proxy :3128 (outbound apps only) ──► internet :80/:443
```

* **Run**: the app container
  * runs the app image as uid `10001` with a read-only rootfs and `cap_drop: ALL`;
  * sets `no-new-privileges`, `pids_limit` 128, 1 CPU, and `mem_limit` = `memory_mb` from the manifest (default 96 MB, clamped to 48–256 MB, no swap);
  * uses `init`, a private IPC namespace and no host mounts;
  * mounts the data volume `bdh-app-<id>-data` at `/data` (SQLite `app.sqlite3`, media) and a `noexec` tmpfs at `/tmp`.

  The entrypoint runs the migrations and then starts uvicorn.
* **Networks.** The admin approves a network. The effective network is the less privileged of what the admin approved and what the manifest asks for.

  | Network | What the app gets |
  |---|---|
  | `none` (default) | Its own internal bridge `10.213.<slot>.0/24`, with no route out. It can reach only the gateway's broker relay (`.253:8099`). |
  | `outbound` | The same, plus `HTTP(S)_PROXY=http://10.213.<slot>.254:3128`. The gateway's CONNECT/HTTP proxy allows only ports 80/443 (`BDH_EGRESS_PORTS`) to public addresses. Private, loopback, link-local and metadata addresses are refused, after DNS resolution. |
  | `lan` | Host networking, bound to `127.0.0.1:9200+slot`. This needs **both** `network: lan` and `allow_lan: true` in the request; without `allow_lan` it drops to `outbound`. |

  In every mode:
  * Host firewall rules (chain `BDH-APPS`, installed by a short-lived `NET_ADMIN` helper) stop app subnets from reaching the host itself, other than the hub's proxy traffic flowing back.
  * The gateway is the only container attached to the egress bridge `bdh-egress` (`10.213.255.0/24`).
  * Apps cannot reach each other, the LAN, the Docker host or the cloud metadata address.
  * **DNS.** Apps on `none` and `outbound` don't resolve names themselves: the gateway resolves the proxy's targets. Docker's embedded resolver on an internal network refuses external names, and an app image built on a runtime labelled `org.blackdiamondhub.bdh.dns=isolated` also gets `dns=127.0.0.1`, so nothing is forwarded even if Docker changes. The label is on the image, so a supervisor release changes no installed app's spec; each app picks it up with its rebuild on that runtime. A **DNS self-check** runs at start and every 24 h (`BDH_DNS_CHECK`): throwaway containers shaped like apps (each network mode, with and without the label) ask for a one-time name under a known-answer resolver the supervisor runs on a scratch network, while a sniffer watches for the query leaving. Any answer, or the query seen leaving, is `leak`; every subject refused with the controls working is `ok`; anything else (a timeout, a control that failed) is `unknown`. `/healthz` and `GET /gateway` report it.
* **Connection reports.** For each `outbound` app the gateway records, per hour, every host it was asked to reach: the CONNECT or absolute-URL host, the TLS SNI from the ClientHello (no other payload is read), port, resolved addresses, first and last seen, connections, bytes each way and the outcome (`ok`, `blocked_port`, `private_addr`, `unresolved`, ...). A CONNECT host that differs from the SNI is flagged as a mismatch. Host names are validated against DNS label grammar and stored in one canonical form (`bdh_supervisor/egress_names.py`, shared byte-for-byte with the hub and the catalog, SHA-pinned); anything else is stored as `(invalid)`. Rollups are attributed by the app's network (the supervisor pushes the slot map to the gateway's control port), sealed every minute and at each hour, and posted to the hub's broker op `gateway.egress_report` with the gateway's own token, which no app has. While the hub is down they are kept in memory (bounded; what is dropped is counted and reported) and sent once it is back; each chunk has a sequence number, so a retry is never counted twice. A gateway restart loses what wasn't sent yet, and the next report says so. `lan` apps use host networking and don't go through the gateway: the hub shows them as not visible.
  * The control port (`3129`) answers only connections that arrived on the gateway's `bdh-egress` address (the supervisor's side); one that arrived on an app network address is closed unread. Except `GET /ready`, it needs a bearer derived from the gateway token.
  * The gateway token is minted by the supervisor, kept in its state dir, passed to the gateway as `BDH_GATEWAY_TOKEN`; the hub reads only its sha256 (`GET /gateway`) to check reports. `POST /gateway/rotate` replaces it: the replacement gateway is checked at a spare egress address, then moved to `.254`, and the hub accepts only the new token once it has re-read the hash.
* **Companions** such as `go2rtc` are started from a platform template on the app's network at `.3`, with the same hardening and a 64 MB limit. The app receives the companion's address as `BDH_GO2RTC_URL`.
  For a `lan` app, go2rtc runs on the host network: its API listens on loopback only at `11900+slot`. Browsers never reach it directly: the app serves the player script and relays its websocket after checking who may watch. WebRTC listens on `8555` UDP+TCP. WebRTC over UDP can't go through Docker's port proxy, so this is a host-wide port: only one `lan` app per host can have a go2rtc companion, and the hub's own go2rtc must be removed first. Set `BDH_GO2RTC_CANDIDATES` to the host's LAN `ip:8555` so browsers get a reachable candidate.
  `aec` ([bdh-aec](https://github.com/blackdiamondhub/bdh-aec), doorbell echo cancellation) is for `lan` apps that also declare `go2rtc`. It runs on the host network as the same unprivileged user with a 128 MB limit. Its HTTP port, `12200+slot`, listens on loopback only. It serves `/aec.ts` to go2rtc and the `/api/talk` websocket, which the app relays from the kiosk after checking who may talk. It relays talk audio through a loopback-only port at `12500+slot` to go2rtc. The app receives its address as `BDH_AEC_URL`.
  Companion images are tags (`BDH_GO2RTC_IMAGE`, `BDH_AEC_IMAGE`). The supervisor re-pulls them every 10 minutes (`BDH_COMPANION_REFRESH_INTERVAL`), and restarts a running app whose companion is on an older image. Stopped apps pick up the new image on their next start. Likewise, each container the supervisor creates is labelled with a hash of its generated spec (`bdh.spec`: image, command, env, go2rtc config, ports, mounts). When a supervisor update changes what it would generate, running apps are recreated once on the next reconcile; containers from before the label existed are recreated once.
* **Lifecycle**
  * `on_demand` (default): the app is stopped after 10 minutes without activity (`BDH_IDLE_TIMEOUT`). The supervisor has no per-app idle rules: an app that needs to stay up reports it with a hold.
    * **Holds** keep it up past that, e.g. while a timer runs. Each hold has a key, an end time (at most 24 h ahead; renew to keep it longer) and a reason; up to 20 per app. Ending or clearing a hold leaves a full idle window from then.
    * **Scheduled wakes** start an idle app at a set time (at most 30 days ahead, up to 20 per app), e.g. 2 h before a tracked flight. A wake doesn't start an app an admin stopped.
    * Holds and wakes are saved, so they survive a supervisor restart.
  * `always`: the app is kept running.
  * Crashed apps are restarted with exponential backoff from 5 s to 300 s. The failure count resets after 10 minutes of stable running.

### Installs, upgrades and rollback

* An install or upgrade to another version happens only when the hub PUTs that version (the hub decides when: its own 03:00 window and each app's auto-update setting).
* **New builds of the installed version** (a new `image` digest for the same `version`, for example after a base rebuild) are reported, and applied only:
  * by the **nightly pass**: the catalog poll (every 30 minutes, `BDH_CATALOG_POLL_INTERVAL`) applies a new build to an app when the time in the app's `time_zone` is inside the window (`BDH_REBUILD_WINDOW_START`, default 03:00, for `BDH_REBUILD_WINDOW_HOURS`, default 1), the app's `auto_update` is on, it isn't pinned after a rollback, the hub wants the version that is installed, no newer version is offered on a channel at least as stable, the new build asks for no more access than the installed manifest (`permissions`, `network`, `companions`, `memory_mb`; otherwise `rebuild_blocked: needs_approval`) and it isn't the build that failed last time (`rebuild_failed`). An app without a usable time zone is skipped, never treated as UTC. Image comparisons treat the old org's prefix (`ghcr.io/blackdiamondlodge/`) as the new one's, without accepting it for pulls. Every condition is checked again under the app's lock just before the build is staged, and a catalog read older than 60 s (including time spent waiting for the lock) is fetched again under the lock first; if that fetch fails, the pass stops and the rest waits for the next window. The supervisor's first poll after it starts only detects;
  * or by an admin: `PUT /apps/{id}` with `mode: rebuild` (below), at any time, whatever `auto_update` says. It may also retry a build that failed, and it clears a rollback pin.

  `POST /catalog/refresh` and every poll record `rebuild_available`, `catalog_image`, `rebuild_blocked` and `last_catalog_poll` in each app's view; refresh never applies anything. A staged build (`rebuild_target`) survives a restart and resumes that exact image.
* Upgrades are staged and saved after every step, in this order:
  1. `pending`
  2. `verified` (attestation)
  3. `pulled` (image and base pulled and checked)
  4. `snapshot` (the app is stopped and `/data` is copied to `bdh-app-<id>-data-snap`)
  5. the switch to the new image

  Every step is idempotent. If the supervisor restarts mid-upgrade (for example when Watchtower updates it), it resumes from the last saved stage. A failure before the switch leaves the old version untouched and running.
* The previous image (N-1) is kept, with its manifest, as `previous`. `POST /apps/{id}/rollback` stops the app, restores `/data` from the snapshot, switches back to N-1, and **pins** the app. While an app is pinned, the nightly pass doesn't apply new builds to it. A PUT that moves it to another version, or an admin's `mode: rebuild`, clears the pin; a `settings` PUT, or an `install` PUT of the installed version, keeps it.
* **Image GC** runs after every upgrade and on uninstall. It only looks at images in the app's own repository (`bdh-app-<id>`), and it keeps:
  * the current image;
  * the N-1 image;
  * anything that is also tagged in another repository, such as a shared base.

  It removes images by explicit id, never with `prune -a`, and never removes images that are in use.
* **Offline.** Running apps, restarts, idle stops and on-demand starts need no network: images are local. Installs, upgrades and the catalog poll need the catalog, the GitHub attestation API and GHCR. If they are unreachable, the installed version keeps running and the poll is retried later.

### Memory budget

The CI `integration` job builds the base and the `examples/hello` app image with the SDK builder, installs it through the supervisor, and sends it 25 requests. It fails if the container's working set (cgroup `memory.current` minus inactive file pages) is over **70 MB**. Last measurement:

| | Working set | RSS | PSS |
|---|---|---|---|
| hello | 44.8 MB | 58.9 MB | 48.9 MB |

The figures are published in the job summary and in the `rss` artifact. Image sizes: base 279 MB (61.8 MB compressed); hello adds only the app wheel.

## Supervisor API

The API is served over HTTP on the unix socket `BDH_SUPERVISOR_SOCKET` (default `/run/bdh-supervisor/supervisor.sock`). Every request needs `Authorization: Bearer $BDH_SUPERVISOR_TOKEN`. OpenAPI and docs are disabled.

| Method and path | Body / query | Returns |
|---|---|---|
| `GET /healthz` | | `{ok, prepared, error, firewall, hub_api, attestation, last_catalog_poll, rebuild_window, rebuild_window_hours, last_rebuild_window, apps}`. `rebuild_window: 1` says this supervisor takes `mode` and `auto_update` and applies new builds only in the window. `last_rebuild_window` summarises the latest window in the rebuild history (below), or `null`. |
| `GET /rebuilds` | | The rebuild history: what the last nightly windows did (below). |
| `GET /apps` | | `{apps: [view…]}` |
| `PUT /apps/{id}` | `{version, token, slot, network, allow_lan, time_zone, hub_brand, mode?, auto_update?, expect_image?}` | `202` + view. `mode` is `install` (default): records the desired state and installs or moves to `version` in the background (another version clears a rollback pin). `settings`: runtime settings only, `version` is ignored and the pin kept; `409 not_installed` if the app isn't installed. `rebuild`: stages the catalog's current build of the installed version before replying; refusals carry `{detail, kind}`: `409 version_mismatch` (`version` isn't the installed one), `409 upgrading` (an upgrade is staged or an install PUT is pending), `409 version_pending` (the hub has asked for another version that is still being installed; a version install that failed doesn't block the rebuild of the retained version), `409 not_in_catalog`, `409 needs_approval`, `409 digest_changed` (`expect_image`, the build the hub checked, isn't the catalog's current build; `expect_image` is only compared, never pulled, and only allowed with `rebuild`), `409 current`, `503 catalog_unavailable`. `auto_update` left out keeps the stored value. `409` if another app already has the slot. |
| `GET /apps/{id}` | | view + `running`, `container_status` |
| `DELETE /apps/{id}` | `?purge_data=true` also deletes the data volume and its snapshot | `{deleted, purged_data}` |
| `POST /apps/{id}/start` | `?wait=true` (default) waits for `/_bdh/health` | `{running, healthy, upstream, …}` |
| `POST /apps/{id}/stop` | | |
| `POST /apps/{id}/restart` | `?wait=true` | |
| `POST /apps/{id}/activity` | | `{running, desired}`. Resets the idle timer and does **not** start the app. |
| `PUT /apps/{id}/holds/{key}` | `{until, reason}` (Unix time; a past time clears it) | view. Keeps an on-demand app from idling. `409` past 20 holds. |
| `DELETE /apps/{id}/holds/{key}` | | view |
| `PUT /apps/{id}/wakes/{key}` | `{at, reason}` (Unix time; a past time cancels it) | view. Starts the app at `at` if it's idle then. `409` past 20 wakes. |
| `DELETE /apps/{id}/wakes/{key}` | | view |
| `POST /apps/{id}/rollback` | | view. Restores N-1 and the pre-upgrade `/data` snapshot, and pins the app. `409` if there is nothing to roll back to or an upgrade is in progress. |
| `GET /apps/{id}/health` | | `{running, healthy, status, exit_code, oom_killed, failures}` |
| `GET /apps/{id}/logs` | `?lines=200` (max 1000) | text/plain, the last N lines of the app and its companions |
| `GET /apps/{id}/stats` | | `{memory_bytes, memory_limit_bytes, working_set_bytes, anon_bytes, pids, …}` |
| `POST /catalog/refresh` | | Re-reads the catalog now and records which apps have a new build of their installed version. Applies nothing. Returns `{rebuild_available: [ids]}` (plus `error` if the catalog was unreachable; the last values are kept). |
| `GET /data` | | `{supported: 1, leftovers: [{app_id, generation, state, volumes: [{name, role}]}]}`. Data that uninstalled apps left behind (see below). |
| `DELETE /data/{id}` | `{generation}` from `GET /data` | `{deleted: [names]}`. Deletes an uninstalled app's data and snapshot volumes (snapshot first). Errors below. |

Request fields:
* `token` is the app's broker token, 64 hex characters. The hub computes it as `app_token(SECRET_KEY, id, gen)`.
* `slot` (0–253) is the app's hub port minus 9100 (`AppInstall.port - APP_PORT_BASE`). It picks the subnet `10.213.<slot>.0/24`.
* `network` is one of `none`, `outbound` or `lan`.
* `time_zone` is an IANA name, or empty. Left out, the stored zone is kept (a new app has none, never UTC). It also places the app's rebuild window; zones come from the pinned `tzdata` package.
* `auto_update` (bool) lets the nightly pass apply new builds of the installed version. Defaults to on for apps installed by an older hub.
* `hub_brand` is a JSON object of at most 4 KB.

View fields:
* Identity and state: `app_id`, `version`, `installed_version`, `slot`, `approved_network`, `allow_lan`, `status` (`installing`, `installed` or `failed`), `error`, `upgrade_stage`.
* Image: `image`, `build`, `pinned`.
* Runtime: `desired` (`running`, `stopped` or `idle`), `failures`, `last_exit`, `last_activity`.
* `manifest`: the validated PluginSpec, including `network`, `lifecycle`, `memory_mb` and `companions`.
* Effective values: `network`, `lifecycle` and `memory_mb`, together with **`upstream`**, the URL the hub proxies to (`http://10.213.<slot>.2:8000`, or `http://127.0.0.1:<9200+slot>` for `lan`).
* `holds` (`{key: {until, reason}}`, live ones only) and `wakes` (`{key: {at, reason}}`).
* Keys are `[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`; reasons are at most 120 characters.

Apps are identified by catalog id (`[a-z0-9][a-z0-9_-]{0,63}`).

### Rebuild history

The supervisor logs to its container's json-file, which goes with the container when Watchtower replaces it. So the outcome of each nightly window is also kept in `$BDH_STATE_DIR/rebuilds.json` (mode 0600, written atomically). It is read with `GET /rebuilds`, which needs the same socket and token as the rest of the API. It's a diagnostic record, not a ledger.

`GET /rebuilds` returns `{supported: 1, state, reason, window, dropped, write_errors, windows: [...]}`.
* **`state`:** `ok`, or `disabled` with a `reason`:
  * `unsupported_schema`: the file is from another supervisor version. It is left as it is.
  * `unreadable`
* **`dropped`, `write_errors`:** events lost to a full queue, and failed writes, since the supervisor started.
* **Windows** are newest first by `start`, at most 7. With apps in more than one time zone, 7 windows can be fewer than 7 nights. Each window has:
  * `key`: `<zone>|<local date it started>|<HH>+<N>h`. A window that spans midnight or a DST change keeps its start date. Changing the window configuration starts a new key.
  * `time_zone`, `window`, and `start` and `end` (Unix time).
  * `first_poll`, `last_poll` and `polls_total`.
  * `polls`: the last 12 polls, `{at, trigger: startup|refresh|scheduled, outcome: no_changes|detected|applied|fetch_failed|stopped}`. The outcome is for that window only: `applied` means a rebuild was started there, `detected` means something new was found but nothing started (for example, every candidate was skipped), and `stopped` means a failed catalog re-read left some of its apps for the next poll.
  * `apps` (at most 48; `apps_dropped` counts the rest).
* **App entries:** `{id: {version, from, detected, last_skip, attempts}}`.
  * `from`: the image the app ran.
  * `detected: {to, at}`: a new build seen in the window.
  * `last_skip: {code, to, at, deferred, widened}`. `code` is one of `auto_update_off`, `pinned`, `install_in_progress`, `not_installed`, `version_change`, `uninstalled`, `window_closed`, `no_time_zone`, `blocked_permissions`, `newer_version`, `already_current`, `failed_before`, `catalog_entry` or `catalog_unavailable`. `deferred: true` means it is left for the next poll, not refused.
  * `attempts`: up to 3 nightly rebuilds, `{op, from, to, result, kind, error_class, started, at}`.
    * `result` is `started` (in progress), `rebuilt`, `failed` (`kind` `verify` or `download`), `superseded` (another install or an uninstall replaced it) or `interrupted` (the supervisor went away and `apps.json` shows no outcome).
    * `rebuilt` means the new image was committed. It doesn't mean the app restarted healthy.
    * Errors are stored as the exception class only. The text stays in the log and in the app's `rebuild_failed`.
* **Only nightly rebuilds** are recorded. An admin's `mode: rebuild` never is, even to the same build.
* **Polls** are recorded only while an installed app's window is open.
* **Loss:** events are queued and written by one background thread. Shutdown waits at most 2 s for it, and a write still pending then is abandoned. Nightly outcomes are also kept in `apps.json` (`upgrade.nightly`, `nightly_last`) and recovered into the history at startup. Skips and polls that were still queued are lost.
* **Bad files:** a corrupt or oversized (over 1 MiB) file, or a schema-1 file holding a number a float can't represent (an integer too large for a float, NaN or Infinity), is kept as `rebuilds.json.corrupt` and the history starts empty. Single invalid entries are dropped.

### Leftover data

`DELETE /apps/{id}` keeps the app's data volume and snapshot unless `purge_data` is set. `GET /data` lists them while the app has no record; `DELETE /data/{id}` deletes them later.

* **Ownership.** A volume is an app's data only if its name is exactly `bdh-app-<id>-data` or `bdh-app-<id>-data-snap` *and* it is labelled `bdh.managed=1`, `bdh.app=<id>` and `bdh.role` `data` or `snapshot` to match. Anything else is never listed or deleted.
* **Generation.** An opaque 32-hex token. It covers a *claim*, minted (and saved in `apps.json` under `data`) by every install that creates a record, even one that reuses the volumes, and each volume's creation nonce (the `bdh.volume_id` label the supervisor stamps on every volume it creates). So a delete confirmed before a reinstall, or before a volume was replaced, matches nothing. Volumes from before this label use their `CreatedAt` instead, and are adopted with a new claim the first time they are listed.
* **`state`** is `partly_deleted` only right after a delete that removed one volume and kept the other, while what's left is unchanged; otherwise `not_installed`.

`DELETE /data/{id}` errors are JSON with a `kind` and never carry Docker's text:

| Status | `kind` | Meaning |
|---|---|---|
| 422 | | No or malformed `generation`, or a bad id |
| 409 | `installed` | The app has a record (installed, installing or failed) |
| 404 | `no_data` | Nothing left to delete |
| 409 | `changed` | The generation doesn't match; nothing was touched |
| 409 | `in_use` | A container (running or stopped) mounts one of the volumes, found before anything was removed; nothing was touched |
| 500 | `partial` | `{deleted, kept: [{name, reason_code}], generation}`: the snapshot went (Docker confirmed it), then Docker refused the data volume (`reason_code` `in_use` or `driver`) and it is still there. Retry with the new `generation` |
| 502 | `driver` | Docker refused the first volume, nothing was removed; `kept` lists the volumes (`reason_code` `driver`, or `not_tried` for one after it) |
| 502 | `unknown` | What happened can't be attributed to this call: Docker didn't answer; after a refusal, what's left isn't exactly the volumes listed minus the ones removed (one is gone, or a same-name volume replaced it, with a different nonce, labels or creation time); a volume vanished after another was removed; or Docker couldn't be re-read. No names are given and nothing is recorded; list again |

The volumes are removed one at a time, snapshot first, and the first reply other than "removed" stops the delete. A volume Docker reports as already gone before anything was removed is `changed`. Once the first removal starts, the app's lock is held until Docker and the saved state agree, even if the caller goes away. The same holds for every Docker call that changes an app (pull, stop, snapshot, restore, start, uninstall, image GC): a cancelled request or task keeps the per-app lock until Docker is done, so the next install, delete or restart never overlaps it.

A start the app needs (after an install or upgrade of a running or `always` app, a rollback, a scheduled wake, or a runtime change) is saved as `start_pending` together with the state that calls for it. A start saves that intent before calling Docker and saves the outcome with the call. So when a cancel or a supervisor restart cuts it short, the next reconcile pass finishes it. On shutdown, the app's lifespan waits for every Docker call that changes anything before the event loop cancels its tasks. That includes the shared ones: firewall, networks and gateway (`prepare`), and companion image pulls. Background syncs are cancelled, no new Docker work starts, and the stage and start records resume it on the next boot. Compose's stop timeout and SIGKILL stay the hard limit.

An older supervisor answers `GET /data` with a 404 that has no `kind`. Known limit: replacing a pre-nonce volume by hand with the Docker CLI, copying its labels, within the same second as its creation time isn't detected.

## Environment contract

### Supervisor (`bdh-supervisor` container)

| Variable | Default | |
|---|---|---|
| `BDH_SUPERVISOR_TOKEN` | — (required, ≥ 32 chars) | Shared secret with the hub. |
| `BDH_CATALOG_URL` | — (required) | e.g. `https://raw.githubusercontent.com/blackdiamondhub/bdh-app-catalog/main/catalog.json` |
| `BDH_SUPERVISOR_SOCKET` | `/run/bdh-supervisor/supervisor.sock` | |
| `BDH_STATE_DIR` | `/state` | Holds `apps.json`, the desired state and upgrade stages (mode 0600). Mount a volume here. |
| `BDH_IMAGE_PREFIX` | `ghcr.io/blackdiamondhub/` | The primary image prefix: always accepted, and the one used to name images. |
| `BDH_IMAGE_PREFIXES` | `ghcr.io/blackdiamondhub/` | Comma list of further prefixes app and base images may live under. |
| `BDH_ATTESTATION` | `required` | `off` is for tests only. |
| `BDH_ATTESTATION_REPOS` | `blackdiamondhub/bdh-app-catalog` | Comma list of repositories whose attestations API is queried, in order. |
| `BDH_ATTESTATION_REPO` | — | Legacy single repository; if set, it is queried first. |
| `BDH_ATTESTATION_IDENTITIES` | `https://github.com/blackdiamondhub/bdh-app-catalog/.github/workflows/build.yml@refs/heads/main,https://github.com/blackdiamondlodge/bdh-app-catalog/.github/workflows/build.yml@refs/heads/main` | Comma list of accepted signers. |
| `BDH_ATTESTATION_IDENTITY` | — | Legacy single signer; if set, it is accepted too. |
| `BDH_GITHUB_TOKEN` | — | Optional. Any read-only token; it only raises the GitHub API rate limit (60/hour without one). |
| `BDH_SUPERVISOR_IMAGE` | `ghcr.io/blackdiamondhub/bdh-supervisor:latest` | Used for the firewall helper, and for the gateway when the image has no baked-in gateway ref. |
| `BDH_GATEWAY_IMAGE` | the release's `/opt/bdh/gateway.ref` | Overrides the gateway image. For tests and builder rehearsals only; hubs use the baked-in ref. |
| `BDH_GO2RTC_IMAGE` | `ghcr.io/blackdiamondhub/go2rtc-nack:latest` | |
| `BDH_AEC_IMAGE` | `ghcr.io/blackdiamondhub/bdh-aec:latest` | |
| `BDH_HUB_API` | `2` | |
| `BDH_BROKER_HOST` / `BDH_BROKER_PORT` / `BDH_BROKER_PATH` | `172.17.0.1` / `8099` / `/_broker` | Where the hub's broker listens (`BROKER_BIND`/`BROKER_PORT`). |
| `BDH_SUBNET_PREFIX` | `10.213` | A private `/16` reserved for apps. |
| `BDH_LAN_PORT_BASE` | `9200` | |
| `BDH_LAN_GO2RTC_PORT_BASE` | `11900` | The API port of a `lan` app's go2rtc is this plus the slot. |
| `BDH_GO2RTC_WEBRTC_PORT` | `8555` | WebRTC port of a `lan` app's go2rtc (host-wide). |
| `BDH_GO2RTC_CANDIDATES` | — | Comma-separated WebRTC candidates for a `lan` go2rtc, e.g. `192.168.10.216:8555`. |
| `BDH_LAN_AEC_PORT_BASE` / `BDH_LAN_AEC_TALK_PORT_BASE` | `12200` / `12500` | The HTTP port and the loopback talk port of a `lan` app's aec are these plus the slot. |
| `BDH_FIREWALL` | `required` | `off` is for development only. Apps are not started if the firewall could not be applied. |
| `BDH_EGRESS_PORTS` | `80,443` | |
| `BDH_DNS_CHECK` | `1` | `0` turns the DNS self-check off (unit tests only). |
| `BDH_IDLE_TIMEOUT` | `600` | Seconds. |
| `BDH_START_TIMEOUT` | `30` | Seconds to wait for health. |
| `BDH_CATALOG_POLL_INTERVAL` | `1800` | Seconds. Short enough to land in every app's window. |
| `BDH_REBUILD_WINDOW_START` | `3` | Hour (0-23, app-local) the nightly rebuild window opens. |
| `BDH_REBUILD_WINDOW_HOURS` | `1` | Window length in hours (1-24). |
| `BDH_COMPANION_REFRESH_INTERVAL` | `600` | Seconds between companion image re-pulls. |
| `BDH_LOG_LEVEL` | `INFO` | |

### App containers (set by the supervisor; read by `bdh_sdk.runtime`)

The supervisor passes only these variables. The image's own `ENV` must equal the base's, and the base's environment is fixed (`HOME=/tmp`, `MALLOC_ARENA_MAX=2`, `BDH_HUB_API=2`, `PYTHONUNBUFFERED=1`, …).

| Variable | Value |
|---|---|
| `BDH_APP_ID` | Catalog id. |
| `BDH_APP_VERSION` | Installed version. |
| `BDH_IMAGE_DIGEST` | The manifest digest (`sha256:…`) of the image the container runs, from its digest-pinned reference (`""` if it has none). With `BDH_APP_VERSION` it is the fence the SDK checks on every appliance command the hub sends (`/_bdh/appliances/execute`); a mismatch or an empty value is refused. A container made before this variable existed isn't restarted to add it: it gets it at its next create (start after idle, update, rebuild, rollback). |
| `BDH_APP_TOKEN` | Broker token. It is also the HMAC key for the identity headers the hub signs (`bdh_sdk.identity`). |
| `BDH_BROKER_URL` | `http://10.213.<slot>.253:8099/_broker` (`.254` for outbound; the host broker URL for `lan`) |
| `BDH_HOST` / `BDH_PORT` | `0.0.0.0` / `8000` (`127.0.0.1` / `9200+slot` for `lan`) |
| `BDH_DATA_DIR` | `/data` |
| `BDH_TIME_ZONE`, `BDH_HUB_BRAND` | From the hub. |
| `HTTP(S)_PROXY`, `NO_PROXY` | Outbound apps only. |
| `BDH_GO2RTC_URL` | When a go2rtc companion is declared. |
| `BDH_AEC_URL` | When an aec companion is declared (`lan` only). |

## Hub compose

```yaml
services:
  bdh-supervisor:
    image: ghcr.io/blackdiamondhub/bdh-supervisor:latest
    container_name: bdh-supervisor
    restart: unless-stopped
    network_mode: host            # needed for the BDH-APPS firewall helper and the 10.213/16 routes
    labels:
      com.centurylinklabs.watchtower.enable: "true"
    environment:
      BDH_SUPERVISOR_TOKEN: ${BDH_SUPERVISOR_TOKEN}
      BDH_CATALOG_URL: https://raw.githubusercontent.com/blackdiamondhub/bdh-app-catalog/main/catalog.json
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - bdh-supervisor-socket:/run/bdh-supervisor
      - bdh-supervisor-state:/state

  djangoapp:
    # …existing…
    labels:
      com.centurylinklabs.watchtower.enable: "true"
    environment:
      BDH_SUPERVISOR_SOCKET: /run/bdh-supervisor/supervisor.sock
      BDH_SUPERVISOR_TOKEN: ${BDH_SUPERVISOR_TOKEN}
    volumes:
      - bdh-supervisor-socket:/run/bdh-supervisor

volumes:
  bdh-supervisor-socket:
  bdh-supervisor-state:
```

### Watchtower

Watchtower must update **only** the hub, the supervisor and the hub's go2rtc. It must never touch app containers, which are pinned by digest and upgraded only through the supervisor. Run it in label mode:

```diff
   watchtower:
     image: containrrr/watchtower
     environment:
+      WATCHTOWER_LABEL_ENABLE: "true"
-    command: ["BlackDiamondHub", "go2rtc"]
```

Then add `com.centurylinklabs.watchtower.enable: "true"` to the `djangoapp`, `bdh-supervisor` and `go2rtc` services, as shown above. The supervisor labels everything it creates with `bdh.managed=1` and never sets the Watchtower label. This covers the `bdh-gateway` container, the `bdh-egress` and `bdh-app-<id>` networks, and the app and companion containers and volumes, so Watchtower ignores them. Don't add them to compose.

Watchtower restarting the supervisor in the middle of an upgrade is safe, because upgrades resume (see above).

## Security notes and limits

* The supervisor runs as root because it holds the Docker socket. That makes it the trust boundary, so it only accepts ids and versions; everything privileged is decided by the templates.
* The trust root for app code is the builder workflow's Sigstore identity (see "What the supervisor checks"). The catalog is only an index; a tampered catalog can't point at an image the builder didn't attest. The `diff_ids` base check is only a compatibility check.
* The catalog repo's CI rejects PRs that:
  * touch more than one app (except builder base bumps);
  * use an image repository other than `bdh-app-<id>`;
  * change `permissions`, `network` or `custom_base` without a human-review label.
* The broker relay on the gateway is a plain TCP relay to the hub's dedicated broker listener. The broker authenticates every call with the app token, so the relay does not filter paths.
* Attestation lookups use the unauthenticated GitHub API (60 requests/hour per IP) unless `BDH_GITHUB_TOKEN` is set. One install or upgrade costs one request plus a bundle download.

## Development

**Docker versions.** The hubs don't run the same Docker: Sun Peaks has 27.5.1 (API 1.47) and Mercer Island 29.x. Docker 27 ignores a requested MAC on `network connect` and 29 honours it, which a gateway check that compared MACs missed until it reached Sun Peaks. Don't assume behaviour of the newest Docker: the `integration-docker27` CI job runs the integration suite on Docker 27.5.1, and unit fakes should model the older behaviour too (`tests/test_gateway_docker_mac.py`).

```sh
pip install --require-hashes -r requirements-dev.txt
pip install --no-deps "$(grep -o 'https://[^ ]*bdh_sdk[^ ]*\.whl' runtime/requirements.in)"
ruff check . && pytest --deselect tests/test_integration_docker.py   # unit tests, fake driver
BDH_SDK=../bdh-sdk sh scripts/build.sh && sh scripts/integration.sh   # real Docker: local registry, base + hello via the SDK builder, upgrade/rollback/GC, sandbox probes, RSS gate
sh scripts/lock.sh                                                    # re-pin the *.txt lock files from *.in
```

`RuntimeDriver` ([`driver.py`](supervisor/bdh_supervisor/driver.py)) is the interface the manager uses. `DockerDriver` is the only implementation; the tests use a `FakeDriver`.
