FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY apps/service/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY apps/service/pyproject.toml /app/apps/service/pyproject.toml
COPY apps/service/socmind_service /app/apps/service/socmind_service
COPY db /app/db

ENV PYTHONPATH=/app/apps/service

RUN useradd --create-home --shell /bin/sh socmind && chown -R socmind:socmind /app
USER socmind

EXPOSE 8000
