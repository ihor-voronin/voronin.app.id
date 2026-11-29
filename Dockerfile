# id.voronin.app: the image of this repository, `id:local` on the server.
#
# One image, two jobs (docs/superpowers/plans/2026-11-29-stage-1.md):
#   id-bridge   the Actions v2 targets (the default CMD; container id-bridge)
#   id-migrate  the platform's migrate step: `zitadel init schema` + `zitadel setup` + grants,
#               run once per deploy as the owner role (vps-infra deploy_app.py, step 4)
# ZITADEL itself runs from the upstream images (deploy/compose.yml); the binary is copied here
# only so that migrate can run it, at the same pinned version.
ARG ZITADEL_VERSION=v4.20.0

FROM ghcr.io/zitadel/zitadel:${ZITADEL_VERSION} AS zitadel

FROM python:3.12-slim AS deps
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src/ src/
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim AS runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH=/opt/venv/bin:$PATH
COPY --from=zitadel /app/zitadel /usr/local/bin/zitadel
COPY deploy/zitadel.yaml /etc/zitadel/zitadel.yaml
COPY --from=deps /opt/venv /opt/venv
RUN useradd --create-home --uid 10001 app
USER app
WORKDIR /home/app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=6 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"
CMD ["id-bridge"]
