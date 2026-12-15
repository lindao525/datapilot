FROM ghcr.io/astral-sh/uv:0.12.3@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc AS uv
FROM python:3.13.17-slim@sha256:d98cc29d3266e535dd9da1099688d9cb3ca4753813571e071763d17725460962 AS builder
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /build
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_CACHE_DIR=/tmp/uv-cache
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY evals/retail-v1.json evals/retail-acceptance-v24.json ./evals/
RUN uv sync --locked --no-dev --no-editable --python /usr/local/bin/python \
    && .venv/bin/python -c "from importlib.resources import files; p=files('datapilot'); assert (p/'web'/'index.html').is_file(); assert (p/'evaluation'/'retail-v1.json').is_file(); assert (p/'acceptance'/'retail-acceptance-v24.json').is_file()"

FROM python:3.13.17-slim@sha256:d98cc29d3266e535dd9da1099688d9cb3ca4753813571e071763d17725460962 AS runtime
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /app
RUN groupadd --gid 10001 datapilot \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin datapilot \
    && mkdir -p /app/data && chown 10001:10001 /app/data
COPY --from=builder /build/.venv /opt/venv
# Executable console-script shebangs point at the build venv; use python -m in production.
USER 10001:10001
ENTRYPOINT ["python", "-m", "datapilot.deployment"]
CMD ["api"]
