FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/apps/api

RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 -s /usr/sbin/nologin poleaxe

WORKDIR /app
COPY apps/api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY packages /app/packages
COPY apps/api /app/apps/api
COPY apps/egress /app/apps/egress
COPY apps/worker /app/apps/worker

RUN mkdir -p /data/storage /data/repositories /tmp/poleaxe_jobs \
    && chown -R poleaxe:poleaxe /app /data /tmp/poleaxe_jobs

USER poleaxe
EXPOSE 8000

CMD ["sh", "-c", "alembic -c /app/apps/api/alembic.ini upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers"]
