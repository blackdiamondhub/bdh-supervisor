"""The supervisor's HTTP API (served on a unix socket shared only with the hub).

Every request needs ``Authorization: Bearer <BDH_SUPERVISOR_TOKEN>``. The hub
names apps by id and version; image, mounts, capabilities and networking come
from the platform templates, never from the request.
"""
import asyncio
import base64
import binascii
import hmac
import json
import math
import re
import time
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from . import attest
from .catalog import Catalog
from .driver import DriverError
from .manager import OP_RE, ConflictError, DataError, Manager, NotFoundError, RequestError, StateUnknown
from .models import HOLD_KEY_RE, MAX_REASON, MAX_SLOT, NETWORKS, TOKEN_RE, valid_app_id, valid_version

TZ_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")
MAX_BRAND_BYTES = 4096
#: How far ahead a conditional start's ``not_after`` may be (seconds).
MAX_WAKE_AHEAD = 60
MAX_LOG_LINES = 1000


# A digest-pinned image reference; the registry host may carry a port (`localhost:5000/...`).
IMAGE_PIN = r"^[a-z0-9][a-z0-9.:/_-]*@sha256:[0-9a-f]{64}$"

class InstallRequest(BaseModel):
    model_config = {"extra": "forbid"}

    version: str
    token: str = Field(description="The app's broker token (64 hex chars).")
    slot: int = Field(ge=0, le=MAX_SLOT, description="The app's hub port minus APP_PORT_BASE.")
    network: Literal[NETWORKS] = "none"
    allow_lan: bool = False
    time_zone: str | None = Field(None, description="IANA zone; '' = unknown (no nightly rebuilds); "
                                                    "left out keeps the stored zone (none for a new app).")
    hub_brand: dict = Field(default_factory=dict)
    mode: Literal["install", "settings", "rebuild"] = Field(
        "install", description="install: install or move to version; settings: runtime settings only "
                               "(version ignored); rebuild: the live version's current catalog build.")
    auto_update: bool | None = Field(None, description="Nightly rebuilds on/off; None keeps the stored value.")
    hub_level: int | None = Field(
        None, ge=0, le=10_000,
        description="Ignored (accepted so a hub that sends it isn't refused): the hub's level is read "
                    "live from the hub before every start, install, rebuild and rollback.")
    expect_image: str | None = Field(
        None, max_length=512, pattern=IMAGE_PIN,
        description="The build the hub checked and minted the request's token for (install, rebuild, and "
                    "settings that change the token or generation). "
                    "Resolved and compared before anything changes, never pulled by this name: a "
                    "mismatch is refused with image_mismatch.")
    generation: int | None = Field(None, ge=1, le=2 ** 31 - 1,
                                   description="The hub's token generation for the token sent (recorded).")
    hub_builds: bool | None = Field(
        None, description="The hub drives this app's builds (an appliance connector): the nightly pass "
                          "only reports a new build, and every build change must name expect_image. "
                          "None keeps the stored value.")
    op: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{8,64}$",
                           description="The hub's operation id (hub M2): its outcome is kept, GET /ops/{op}.")

    @field_validator("version")
    @classmethod
    def _version(cls, v):
        if not valid_version(v):
            raise ValueError("bad version")
        return v

    @field_validator("token")
    @classmethod
    def _token(cls, v):
        if not TOKEN_RE.match(v):
            raise ValueError("token must be 64 lowercase hex characters")
        return v

    @field_validator("time_zone")
    @classmethod
    def _tz(cls, v):
        if v and not TZ_RE.match(v):
            raise ValueError("bad time zone")
        return v

    @field_validator("hub_brand")
    @classmethod
    def _brand(cls, v):
        if len(json.dumps(v)) > MAX_BRAND_BYTES:
            raise ValueError("hub_brand is too large")
        return v


class ConditionalStart(BaseModel):
    model_config = {"extra": "forbid"}

    if_desired: Literal["idle", "stopped", "running"] = Field(
        description="Start only if the app's desired state is this one (409 desired_changed otherwise).")
    not_after: float = Field(
        description="Unix time: start only if the supervisor decides by then (409 deadline_passed otherwise). "
                    "Required, so an older hub's request is refused rather than started late.")

    @field_validator("not_after")
    @classmethod
    def _near(cls, v):
        if not math.isfinite(v) or v > time.time() + MAX_WAKE_AHEAD:
            raise ValueError(f"not_after must be within {MAX_WAKE_AHEAD:.0f} s")
        return v


class HoldRequest(BaseModel):
    model_config = {"extra": "forbid"}

    until: float = Field(description="Unix time; a past time clears the hold.")
    reason: str = Field("", max_length=MAX_REASON)


class WakeRequest(BaseModel):
    model_config = {"extra": "forbid"}

    at: float = Field(description="Unix time; a past time cancels the wake.")
    reason: str = Field("", max_length=MAX_REASON)


# A path on the app itself: no scheme, host, "//", "..", whitespace or control characters.
DISPATCH_PATH_RE = re.compile(r"^/(?!/)[A-Za-z0-9_\-./~%?=&+,:;@]{0,2047}$")
DISPATCH_HEADER_RE = re.compile(r"^(x-bdh-[a-z0-9-]{1,40}|content-type)$")
MAX_DISPATCH_BODY = 1 << 20


class DispatchRequest(BaseModel):
    """One hub → app call the supervisor forwards only to the build named (``Manager.dispatch``)."""
    model_config = {"extra": "forbid"}

    image: str = Field(min_length=8, max_length=300, description="The build (by digest) the hub admitted.")
    method: Literal["GET", "POST"]
    path: str
    headers: dict[str, str] = Field(default_factory=dict, max_length=16)
    body: str = Field("", max_length=(MAX_DISPATCH_BODY * 4) // 3 + 4, description="Base64.")
    timeout: float = Field(15.0, ge=1.0, le=30.0)

    @field_validator("path")
    @classmethod
    def _path(cls, v):
        if not DISPATCH_PATH_RE.match(v) or ".." in v:
            raise ValueError("not a path on the app")
        return v

    @field_validator("headers")
    @classmethod
    def _headers(cls, v):
        out = {}
        for name, value in v.items():
            if not DISPATCH_HEADER_RE.match(name.lower()) or len(value) > 4096 or any(
                    c in value for c in "\r\n\0"):
                raise ValueError(f"header {name[:40]!r} isn't forwarded")
            out[name.lower()] = value
        return out

    def raw_body(self):
        try:
            return base64.b64decode(self.body, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(422, "body isn't base64") from exc


class DataDeleteRequest(BaseModel):
    model_config = {"extra": "forbid"}

    generation: str = Field(pattern=r"^[0-9a-f]{32}$",
                            description="The generation from GET /data the user confirmed.")


def _dns_summary(info):
    """The DNS isolation check for /healthz: state and when, no detail."""
    dns = (info or {}).get("dns_isolation") or {}
    return {"state": dns.get("state", "unknown"), "checked": dns.get("checked")}


class RollbackRequest(BaseModel):
    """Hub M2: the previous build the hub paired ``token`` with; the token is switched with the image."""
    model_config = {"extra": "forbid"}

    expect_image: str = Field(max_length=512, pattern=IMAGE_PIN)
    token: str
    generation: int | None = Field(None, ge=1, le=2 ** 31 - 1)
    op: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{8,64}$",
                           description="The hub's operation id (hub M2): its outcome is kept, GET /ops/{op}.")

    @field_validator("token")
    @classmethod
    def _token(cls, v):
        if not TOKEN_RE.match(v):
            raise ValueError("token must be 64 lowercase hex characters")
        return v


def create_app(cfg, driver, catalog=None, verifier=None, run_background=True):
    catalog = catalog or Catalog(cfg.catalog_url, cfg.accepted_prefixes, cfg.allow_http)
    manager = Manager(cfg, driver, catalog, verifier or attest.from_config(cfg))
    expected = f"Bearer {cfg.token}".encode()

    def auth(request: Request):
        got = request.headers.get("authorization", "").encode()
        if not cfg.token or not hmac.compare_digest(got, expected):
            raise HTTPException(401, "unauthorized")

    def app_id_param(app_id: str):
        if not valid_app_id(app_id):
            raise HTTPException(422, "bad app id")
        return app_id

    def key_param(key: str):
        if not HOLD_KEY_RE.match(key):
            raise HTTPException(422, "bad key")
        return key

    @asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(manager.run_forever()) if run_background else None
        try:
            yield
        finally:
            if task:
                task.cancel()
            # Before the loop's cancel-all: let Docker work in flight finish.
            await manager.shutdown()

    app = FastAPI(title="bdh-supervisor", lifespan=lifespan, dependencies=[Depends(auth)],
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.manager = manager

    @app.exception_handler(NotFoundError)
    async def _not_found(_request, exc):
        # The explicit body names the app the supervisor doesn't know (hub M2): only this answer
        # confirms an app is gone, so it is given only when Docker has no container of it either
        # (Manager.absent). Any other 404 (a missing route, a proxy) confirms nothing.
        app_id = str(exc)
        try:
            await manager.absent(app_id)
        except StateUnknown as unknown:
            return _state_unknown(unknown)
        return JSONResponse({"error": "app_not_found", "app": app_id, "detail": f"unknown app {app_id}"},
                            status_code=404)

    def _state_unknown(exc):
        # Not "gone": a container with no record (a lost or corrupt state file), or Docker unreachable.
        return JSONResponse({"error": "app_state_unknown", "app": exc.app_id,
                             "detail": f"{exc.app_id}: {exc.why}"}, status_code=503)

    @app.exception_handler(StateUnknown)
    async def _unknown(_request, exc):
        return _state_unknown(exc)

    @app.exception_handler(ConflictError)
    async def _conflict(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(RequestError)
    async def _request(_request, exc):
        return JSONResponse(exc.body(), status_code=exc.status)

    @app.exception_handler(DriverError)
    async def _driver(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=502)

    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "prepared": manager.prepared, "error": manager.prepare_error,
                "firewall": manager.prepare_info.get("firewall"), "hub_api": cfg.hub_api,
                "gateway": manager.prepare_info.get("gateway") or {},
                "attestation": cfg.attestation, "last_catalog_poll": manager.last_poll,
                "apps": len(manager.apps),
                # Capability flag (#505): PUT modes, auto_update, nightly rebuild window.
                "rebuild_window": 1, "rebuild_window_hours": manager.window_label(),
                # What the last nightly window did (#81); details at /rebuilds.
                "last_rebuild_window": manager.history.summary(),
                "dns_isolation": _dns_summary(await manager.gateway_info()),
                # Capability flag (hub M2): POST /apps/{id}/dispatch.
                "dispatch": 1,
                # Capability flag (hub M2): 1 = expect_image/generation on install and rollback, hub_builds;
                # 2 = also on settings (a token write names its build), and a connector refuses any
                # image or token write that doesn't name its build and generation;
                # 3 = a connector's container starts only with the token paired with its build, a
                # version change waits for a pending stage (409 stage_pending), and every write
                # carries an operation id whose outcome GET /ops/{op} tells (POST .../dead gives one up).
                "paired_builds": 3,
                # Informational (hub M8): POST /apps/{id}/wake {"if_desired": ...} starts an app only
                # if its desired state matches, compared under the app's lock (409 desired_changed).
                # The hub doesn't rely on this flag: a supervisor without the route answers 404, so
                # a rollback fails closed.
                # 2: /wake requires not_after (a deadline the start is decided by, 409 deadline_passed).
                "conditional_start": 2,
                # Capability flags: min_hub checked against the hub's level, read
                # live from the hub, on every install, rebuild, rollback, start and
                # health pass; token_id in app views.
                "min_hub": True, "hub_level_live": True, "token_id": True,
                # GET /apps/<id>: running, container_image and container_token_id
                # from one inspection (the hub's HA fence needs this to be True).
                "container_evidence": True}

    @app.get("/ops/{op}")
    async def op_status(op: str):
        """What became of a hub operation: applied, refused, unknown, pending, dead or not_seen."""
        if not OP_RE.match(op):
            raise HTTPException(422, "bad op")
        return manager.op_status(op)

    @app.post("/ops/{op}/dead")
    async def op_dead(op: str):
        """Give up an operation the supervisor never saw: a late arrival of it is refused (op_dead).
        One it did see keeps its outcome, which is returned."""
        if not OP_RE.match(op):
            raise HTTPException(422, "bad op")
        return manager.op_dead(op)

    @app.get("/rebuilds")
    async def rebuilds():
        """The last nightly rebuild windows, newest first (#81). Read-only."""
        return manager.history.view()

    @app.get("/gateway")
    async def gateway():
        """The gateway's verifier (sha256 of its token, never the token),
        epoch, address, image and the DNS isolation check (M4)."""
        return await manager.gateway_info()

    @app.post("/gateway/rotate")
    async def gateway_rotate():
        return await manager.rotate_gateway_token()

    @app.post("/gateway/retry")
    async def gateway_retry():
        """Retry a held gateway update now (one that fell back to the previous
        image waits for this, a new gateway image or a change of app networks)."""
        return await manager.retry_gateway()

    @app.get("/apps")
    async def list_apps():
        return {"apps": [manager.view(rec) for rec in manager.apps.values()]}

    @app.get("/apps/{app_id}")
    async def get_app(app_id: str = Depends(app_id_param), settled: bool = False):
        return await manager.status(app_id, settled)

    @app.put("/apps/{app_id}", status_code=202)
    async def put_app(body: InstallRequest, app_id: str = Depends(app_id_param)):
        return await manager.put(app_id, body.model_dump())

    @app.delete("/apps/{app_id}")
    async def delete_app(app_id: str = Depends(app_id_param), purge_data: bool = False):
        await manager.delete(app_id, purge_data)
        return {"deleted": app_id, "purged_data": purge_data}

    @app.exception_handler(DataError)
    async def _data(_request, exc):
        return JSONResponse(exc.body(), status_code=exc.status)

    @app.get("/data")
    async def list_data():
        """Data volumes that uninstalled apps left behind (never an installed app's)."""
        try:
            leftovers = await manager.leftovers()
        except DriverError as exc:
            raise DataError(502, "driver") from exc
        return {"supported": 1, "leftovers": leftovers}

    @app.delete("/data/{app_id}")
    async def delete_data(body: DataDeleteRequest, app_id: str = Depends(app_id_param)):
        return await manager.delete_data(app_id, body.generation)

    @app.post("/apps/{app_id}/start")
    async def start(app_id: str = Depends(app_id_param), wait: bool = True):
        return await manager.start(app_id, wait=wait)

    @app.post("/apps/{app_id}/wake")
    async def wake_now(body: ConditionalStart, app_id: str = Depends(app_id_param), wait: bool = True):
        """A conditional start (its own route, so a supervisor without it refuses with 404 rather than
        starting unconditionally)."""
        return await manager.start(app_id, wait=wait, if_desired=body.if_desired, not_after=body.not_after)

    @app.post("/apps/{app_id}/stop")
    async def stop(app_id: str = Depends(app_id_param)):
        return await manager.stop(app_id)

    @app.post("/apps/{app_id}/restart")
    async def restart(app_id: str = Depends(app_id_param), wait: bool = True):
        return await manager.start(app_id, wait=wait)

    @app.post("/apps/{app_id}/activity")
    async def activity(app_id: str = Depends(app_id_param)):
        return await manager.activity(app_id)

    @app.put("/apps/{app_id}/holds/{key}")
    async def hold(body: HoldRequest, app_id: str = Depends(app_id_param), key: str = Depends(key_param)):
        return manager.hold(app_id, key, body.until, body.reason)

    @app.delete("/apps/{app_id}/holds/{key}")
    async def release(app_id: str = Depends(app_id_param), key: str = Depends(key_param)):
        return manager.release(app_id, key)

    @app.put("/apps/{app_id}/wakes/{key}")
    async def wake_at(body: WakeRequest, app_id: str = Depends(app_id_param), key: str = Depends(key_param)):
        return manager.wake_at(app_id, key, body.at, body.reason)

    @app.delete("/apps/{app_id}/wakes/{key}")
    async def cancel_wake(app_id: str = Depends(app_id_param), key: str = Depends(key_param)):
        return manager.cancel_wake(app_id, key)

    @app.get("/apps/{app_id}/health")
    async def health(app_id: str = Depends(app_id_param)):
        return await manager.health(app_id)

    @app.post("/apps/{app_id}/dispatch")
    async def dispatch(body: DispatchRequest, app_id: str = Depends(app_id_param)):
        """A hub → app call, forwarded only while the app runs ``body.image`` (409 otherwise:
        ``kind`` is ``image_mismatch`` or ``not_running``; 502 when the app didn't answer)."""
        out = await manager.dispatch(app_id, body.image, body.method, body.path, body.headers,
                                     body.raw_body(), body.timeout)
        return {**out, "body": base64.b64encode(out["body"]).decode()}

    @app.get("/apps/{app_id}/logs", response_class=PlainTextResponse)
    async def logs(app_id: str = Depends(app_id_param), lines: int = Query(200, ge=1, le=MAX_LOG_LINES)):
        manager.get(app_id)
        return await asyncio.to_thread(driver.logs, app_id, lines)

    @app.get("/apps/{app_id}/stats")
    async def stats(app_id: str = Depends(app_id_param)):
        manager.get(app_id)
        return {"app_id": app_id, **await asyncio.to_thread(driver.stats, app_id)}

    @app.post("/apps/{app_id}/rollback")
    async def rollback(body: RollbackRequest | None = None, app_id: str = Depends(app_id_param)):
        if body is None:
            return await manager.rollback(app_id)
        return await manager.rollback(app_id, body.expect_image, body.generation, body.token, body.op)

    @app.post("/catalog/refresh")
    async def refresh():
        """Check the catalog for new builds now; reports only, never applies."""
        return await manager.poll_catalog(apply=False)

    return app
