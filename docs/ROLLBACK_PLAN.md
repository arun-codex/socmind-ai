# SOCMind AI 4.13 — Rollback Plan

## Application Rollback (Preserves All Data Volumes)

If a future approved deployment exhibits regressions:

1. Check out the previously recorded deployed commit in `/opt/socmind-ai`:
   ```bash
   cd /opt/socmind-ai
   git checkout <PREVIOUS_COMMIT_SHA>
   ```
2. Rebuild and restart containers without deleting PostgreSQL or Caddy volumes:
   ```bash
   sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1
   ```
3. Verify `/api/v1/health` returns HTTP 200 with `db_ready: true`.

## Database Rollback (Only If Schema Change Causes Issues)

1. Stop `api` and `worker` cleanly (never run `docker volume prune`).
2. Restore the pre-deployment dump created inside the `postgres:16-alpine` container:
   ```bash
   cat /tmp/socmind_pre_413.sql | sudo docker compose -f docker-compose.yml -f compose.azure.yml exec -T db \
     psql -U postgres -d socmind
   ```
3. Restart `api`, `worker`, and `web`.

## Local Preview Cleanup (Optional)

- Lab preview (`http://127.0.0.1:13100`) uses isolated container `socmind_412_pg` (`127.0.0.1:55434`) and does not affect Azure production or the original `/mnt/Projects/SOCMind Ai` checkout.
