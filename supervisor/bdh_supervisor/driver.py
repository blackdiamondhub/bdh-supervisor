"""The seam between the supervisor and a container runtime.

The manager only talks to a :class:`RuntimeDriver`; :class:`DockerDriver`
(in :mod:`bdh_supervisor.docker_driver`) is the one real implementation, and
tests use a fake. Drivers are blocking; the manager calls them from threads.
"""
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class DriverError(Exception):
    pass


def token_fingerprint(token):
    """A one-way fingerprint of an app token (hub M2): the dispatch reply names the token the
    container that answered runs, without the token. The hub computes the same from its own tokens
    (``broker.tokens.fingerprint``). "" for no token."""
    if not token:
        return ""
    return hashlib.sha256(b"bdh-token-fp:" + token.encode()).hexdigest()[:32]


@dataclass
class ContainerState:
    exists: bool = False
    running: bool = False
    exit_code: int | None = None
    oom_killed: bool = False
    started_at: str = ""
    image_id: str = ""
    # From the same inspection: the image reference the app container was
    # created from and the fingerprint of the token it was handed (never
    # the token): the evidence the hub's HA fence checks.
    image_ref: str = ""
    token_id: str | None = None
    status: str = "missing"
    # The fingerprint of the app token the container was started with (token_fingerprint), "" if
    # unknown.
    token_fp: str = ""
    # Companion name -> running, for the companions that exist.
    companions: dict = field(default_factory=dict)
    # Companions whose container runs an older image than their tag now points at.
    stale_companions: list = field(default_factory=list)
    # Containers ("app" or a companion name) created from a different spec
    # than the plan now asks for, or companions the plan no longer has.
    # Only filled in when ``state`` is given the plan.
    outdated: list = field(default_factory=list)


class RuntimeDriver(ABC):
    @abstractmethod
    def prepare(self):
        """Pull images (re-pulling companion tags) and set up shared pieces
        (egress network, firewall, gateway).

        Returns ``{"firewall": bool, ...}``. Called at startup and periodically.
        """

    def refresh_companions(self):
        """Re-pull the companion image tags (`prepare` does this too); running
        companions on an older image then show up in `state().stale_companions`."""
        return None

    def gateway_tick(self):
        """Retry a failed gateway update once its backoff has passed (called
        every reconcile pass; cheap when nothing is due). Returns the gateway's
        health, ``{"state": "ok"|"stale"|"degraded"|"down"|"unknown", ...}``,
        or ``{}`` for drivers without a gateway."""
        return {}

    def gateway_info(self):
        """What the hub needs to authenticate gateway reports: the token's
        sha256 (never the token), its epoch, the gateway's address, image and
        rev, its state and the DNS isolation check. ``{}`` without a gateway."""
        return {}

    def retry_gateway(self):
        """Retry a held or backing-off gateway update now; returns gateway_health()."""
        return {}

    def rotate_gateway_token(self):
        """Move the gateway to a new token (verify-first swap); ``{"epoch": n}``."""
        raise DriverError("this driver has no gateway")

    @abstractmethod
    def pull(self, app_id, ref):
        """Pull ``ref`` (an :class:`~bdh_supervisor.models.ImageRef`) by digest and
        check it can run here: built on ``ref.base`` (its layers extend the
        base's), no ``VOLUME``s, no ``ENV`` beyond the base's, and its
        ``/opt/bdh/app.json`` names this app and version. Return
        ``{"manifest": {...}, "image_id": "sha256:..."}``."""

    @abstractmethod
    def snapshot(self, app_id, image):
        """Copy the app's data volume into its snapshot volume (using ``image``)."""

    @abstractmethod
    def restore(self, app_id, image):
        """Replace the app's data volume contents with its snapshot."""

    @abstractmethod
    def gc(self, app_id, keep):
        """Remove local images of the app that are not in ``keep`` (image ids);
        never prunes, never touches other repositories."""

    @abstractmethod
    def start(self, plan):
        """(Re)create and start the app's container(s) for ``plan``."""

    @abstractmethod
    def stop(self, app_id):
        """Stop the app's containers (they are recreated on the next start)."""

    @abstractmethod
    def remove(self, app_id, purge_data=False):
        """Remove the app's containers and network (and its data and snapshot
        volumes when ``purge_data``)."""

    @abstractmethod
    def retire(self, app_id):
        """Remove the app's stopped containers (the app's and its companions'), keeping its network
        and volumes: after an update of an app that isn't running, so no container is left naming a
        build that isn't installed (its next start creates new ones from the record anyway). Removes
        nothing if any of them runs. Returns the names removed."""

    def has_containers(self, app_id):
        """Whether Docker has any container of ``app_id`` (by its label), running or stopped. Raises
        DriverError when Docker can't be asked. A driver that can't tell raises it too: the app's
        absence is then never confirmed (``Manager.absent``)."""
        raise DriverError("this driver can't list an app's containers")

    @abstractmethod
    def state(self, app_id, plan=None) -> ContainerState:
        """The app container's state (and whether its companions run).

        With ``plan``, also which containers differ from what ``start(plan)``
        would create now (``outdated``)."""

    @abstractmethod
    def logs(self, app_id, lines):
        """The last ``lines`` lines of the app container's output."""

    @abstractmethod
    def stats(self, app_id):
        """``{"memory_bytes", "memory_limit_bytes", "working_set_bytes", ...}`` or {}."""

    @abstractmethod
    def health(self, plan, timeout=2.0):
        """True if the app answers its health check."""

    @abstractmethod
    def forward(self, plan, method, path, headers, body, timeout, deadline=None):
        """One HTTP request to the app's upstream (no redirects followed):
        ``(status, content_type, body bytes)``. Raises DriverError when no
        answer came (unreachable, timeout) or the answer is too big.
        ``deadline`` (``time.monotonic()``) bounds the whole call, connect
        included: nothing is sent once it has passed."""

    # -- leftover data (see templates.owned_volume) ----------------------

    @abstractmethod
    def data_volumes(self, app_id=None):
        """Owned data and snapshot volumes (of ``app_id``, or of every app):
        ``[{"app_id", "name", "role", "labels", "created"}]``. Raises DriverError."""

    @abstractmethod
    def volumes_in_use(self, names):
        """The ``names`` that any container, running or stopped, mounts. Raises DriverError."""

    @abstractmethod
    def remove_volume(self, name):
        """Remove one volume. Returns ``"removed"``, ``"not_found"``, ``"in_use"``,
        ``"driver"`` (Docker answered with another error) or ``"lost"`` (no answer,
        so it may or may not be gone); never raises."""
