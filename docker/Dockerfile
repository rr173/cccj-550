# Image for every ingest component (gateway, archive store, capture client).
# The same image runs all roles; the compose file picks the command.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

RUN pip install --no-cache-dir six

COPY warcio /app/warcio
COPY warc_ingest /app/warc_ingest

WORKDIR /app
