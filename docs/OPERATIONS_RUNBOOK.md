# AegisCore Operations Runbook (local instance)

## Live database — IMPORTANT

- The production database lives **outside the repository** now:
  `/home/kam/aegiscore_data/cyberai.db`
- Reason: the repo-default path (`<repo>/cyberai.db`) was repeatedly destroyed by
  schema-drop side effects when agents/test tooling ran against repo defaults.
  Keeping the live DB outside the working tree makes that class of accident
  unable to touch it.
- `.env` points at it: `DATABASE_URL=sqlite:////home/kam/aegiscore_data/cyberai.db`
- Backups: nightly 03:15 cron → `/home/kam/aegiscore_data/backups/cyberai-YYYY-MM-DD.db`,
  14-day retention. Restore = stop backend, copy backup over cyberai.db, start backend.

## Admin login

- Seeded account: `admin` (role=admin). Password is the operator's choice; it was
  seeded from `DEFAULT_ADMIN_PASSWORD` or the legacy default at creation time.
- If login ever returns HTTP 500: check whether the DB file still has tables:
  `sqlite3 $DATABASE_URL ".tables"` — empty ⇒ restore latest backup or re-run
  `alembic upgrade head` against `$DATABASE_URL`, then restart the backend.

## Backend process

- Launch (from `backend/`): `python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8005`
- Health: `GET /api/v1/health`
- Frontend WebSocket requires the JWT as `?token=` query param after login (403 before).

## Known agent-safety rule

Any agent operating in this repository MUST NOT run schema drop/create, test suites,
or seed scripts against a default `DATABASE_URL`. Always pass an explicit isolated
`DATABASE_URL` (tmp file) for tests. Test suites under `backend/tests` are already
isolated via conftest.
