# Stage 1: Build reproducible version-pinned Go security CLI tools (v1.0.5)
FROM golang:1.23-bookworm AS toolbuilder

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7
RUN CGO_ENABLED=1 go install -v github.com/projectdiscovery/katana/cmd/katana@v1.1.3
RUN go install -v github.com/ffuf/ffuf/v2@v2.1.0
RUN go install -v github.com/owasp-amass/amass/v4/...@v4.2.0
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10
RUN CGO_ENABLED=1 go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.3
RUN go install -v github.com/lc/gau/v2/cmd/gau@v2.2.4
RUN go install -v github.com/hahwul/dalfox/v2@v2.9.3

# Stage 2: Hardened non-root Linux execution worker
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/apps/api \
    HOME=/tmp/poleaxe_home

RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates dnsutils libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# Install SQLmap pinned to release tag 1.8.12 (reproducible build)
RUN git clone --depth 1 --branch 1.8.12 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap && \
    chmod +x /opt/sqlmap/sqlmap.py

RUN useradd -m -u 10001 -s /usr/sbin/nologin poleaxe

WORKDIR /app
COPY apps/api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy Go binaries AFTER pip install so Python httpx CLI stub cannot overwrite ProjectDiscovery httpx
COPY --from=toolbuilder /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=toolbuilder /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=toolbuilder /go/bin/katana /usr/local/bin/katana
COPY --from=toolbuilder /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=toolbuilder /go/bin/amass /usr/local/bin/amass
COPY --from=toolbuilder /go/bin/httpx /usr/local/bin/httpx
COPY --from=toolbuilder /go/bin/naabu /usr/local/bin/naabu
COPY --from=toolbuilder /go/bin/gau /usr/local/bin/gau
COPY --from=toolbuilder /go/bin/dalfox /usr/local/bin/dalfox

COPY packages /app/packages
COPY apps/api /app/apps/api
COPY apps/egress /app/apps/egress
COPY apps/worker /app/apps/worker

RUN mkdir -p /data/storage /data/repositories /tmp/poleaxe_jobs /tmp/poleaxe_home \
    && chown -R poleaxe:poleaxe /app /data /tmp/poleaxe_jobs /tmp/poleaxe_home

USER poleaxe

CMD ["celery", "-A", "app.workers.celery_app:celery_app", "worker", "--loglevel=info", "--concurrency=2"]
