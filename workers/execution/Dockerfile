# Stage 1: Build reproducible version-pinned Go security CLI tools (P2-DOC)
FROM golang:1.23-bookworm AS toolbuilder

ENV CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7
RUN CGO_ENABLED=1 go install -v github.com/projectdiscovery/katana/cmd/katana@v1.1.3
RUN go install -v github.com/ffuf/ffuf/v2@v2.1.0
RUN go install -v github.com/owasp-amass/amass/v4/...@v4.2.0

# Stage 2: Hardened non-root Linux execution worker
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/apps/api \
    HOME=/tmp/poleaxe_home

RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Install SQLmap pinned to release tag 1.8.12 (reproducible build)
RUN git clone --depth 1 --branch 1.8.12 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap && \
    chmod +x /opt/sqlmap/sqlmap.py

COPY --from=toolbuilder /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=toolbuilder /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=toolbuilder /go/bin/katana /usr/local/bin/katana
COPY --from=toolbuilder /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=toolbuilder /go/bin/amass /usr/local/bin/amass

RUN useradd -m -u 10001 -s /usr/sbin/nologin poleaxe

WORKDIR /app
COPY apps/api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY packages /app/packages
COPY apps/api /app/apps/api

RUN mkdir -p /data/storage /data/repositories /tmp/poleaxe_jobs /tmp/poleaxe_home \
    && chown -R poleaxe:poleaxe /app /data /tmp/poleaxe_jobs /tmp/poleaxe_home

USER poleaxe

CMD ["celery", "-A", "app.workers.celery_app:celery_app", "worker", "--loglevel=info", "--concurrency=2"]
