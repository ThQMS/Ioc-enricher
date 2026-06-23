FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN pip install --no-cache-dir uv

# Copy metadata + source, then install. (Source is copied before the install
# because the project is installed from source — hatchling needs the package.)
COPY pyproject.toml README.md ./
COPY ioc_enricher/ ioc_enricher/
RUN uv pip install --system --no-cache .

# Persist history + cache in a mounted volume.
ENV DB_PATH=/data/history.db \
    CACHE_DB_PATH=/data/cache.db
VOLUME ["/data"]

ENTRYPOINT ["python", "-m", "ioc_enricher"]
CMD ["--help"]
