# Dedicated minimal SOCMind AI Router Syslog Receiver image
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Pin HTTP client dependency cleanly (zero runtime pip installs)
RUN pip install --no-cache-dir "httpx==0.28.1"

COPY collector/router_syslog.py /app/collector/router_syslog.py

RUN useradd --create-home --shell /bin/sh socmind && chown -R socmind:socmind /app
USER socmind

ENTRYPOINT ["python3", "/app/collector/router_syslog.py"]
