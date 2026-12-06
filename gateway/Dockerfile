# bdh-gateway: the shared app gateway (broker relay + egress proxy), as its
# own image so a supervisor release doesn't recreate it. Its identity is
# GATEWAY_REV = sha256 of the files in gateway/sources.txt (this one included;
# scripts/gateway_rev.py). publish.yml builds it only when no image with that
# rev exists, and bakes its digest into the supervisor (/opt/bdh/gateway.ref).
# The base is pinned by digest, so a base bump changes the rev.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ARG GATEWAY_REV=dev
LABEL org.opencontainers.image.source="https://github.com/blackdiamondhub/bdh-supervisor" \
      org.opencontainers.image.description="Black Diamond Hub app gateway" \
      org.opencontainers.image.licenses="MIT" \
      org.blackdiamondhub.bdh.gateway_rev="${GATEWAY_REV}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MALLOC_ARENA_MAX=2 \
    PYTHONPATH=/opt/bdh/gateway \
    BDH_GATEWAY_REV="${GATEWAY_REV}"

# Same module path as in the supervisor image, so `python -m
# bdh_supervisor.gateway` runs from either (the supervisor image is the
# fallback for builds without a gateway.ref, e.g. CI candidates).
COPY supervisor/bdh_supervisor/gateway.py /opt/bdh/gateway/bdh_supervisor/gateway.py
COPY supervisor/bdh_supervisor/egress.py /opt/bdh/gateway/bdh_supervisor/egress.py
COPY supervisor/bdh_supervisor/egress_names.py /opt/bdh/gateway/bdh_supervisor/egress_names.py
COPY supervisor/bdh_supervisor/dnsprobe.py /opt/bdh/gateway/bdh_supervisor/dnsprobe.py
RUN : > /opt/bdh/gateway/bdh_supervisor/__init__.py \
    && python -m compileall -q /opt/bdh/gateway

USER 10001:10001
ENTRYPOINT ["python", "-m", "bdh_supervisor.gateway"]
