# Remediation Baseline — 2026-08-24

Tag: `pre-remediation-baseline` @ `0ce97b8`

## Environment fingerprint

| Component | Version |
|---|---|
| Python | 3.13.12 |
| FastAPI | 0.115.0 |
| Starlette | 0.38.6 (traversal PoC verified against this version) |
| Pydantic | 2.13.4 (strict extra=ignore default; silent-assignment behavior confirmed) |
| SQLAlchemy | 1.4.54 |
| Alembic | 1.6.5 |
| ChromaDB | 1.5.7 |
| python-jose | 3.5.0 |
| passlib | 1.7.4 |

## Test suite result at baseline

`cd backend && python -m pytest -q`

- Full suite: **940 passed, 1 failed** in 488s
- Failing: `tests/test_phase7_discovery_budget_fixes.py::TestAuthSurfaceBinding::test_login_surface_creates_auth_candidate`
- The failing test **passes standalone** → order-dependent failure (shared state leak). Known issue, tracked for Phase 8.

## Freeze in effect

- No new features
- No benchmark comparisons
- No major frontend redesigns
- No new MCP capabilities

## Confirmed P0 findings (audit 2026-08-24)

1. **P0-1 Unauthenticated arbitrary file read** — `backend/app/main.py:203-230` `serve_spa`: embedded `..`
   traversal passes the leading-dot gate; empirically proven on Starlette 0.38.6.
2. **P0-2 Missions never persisted** — `backend/app/api/ai.py:160-201`: final MissionState discarded;
   no mission table exists (Phase 2 scope).
3. **P0-3 SAFE_READ code-execution primitives** — `core/exec_gate.py:452-454`: `awk`, `sed`, `env`
   classified SAFE_READ with no positional value rules; no HITL.
4. **P0-4 SSH substring authorization** — `exec_gate.py:827-833` + `api/terminal.py:107-108`
   (`target=` receives the command string itself); authorized match sets `no_hitl=True` (:1128).
5. **P0-5 UNRESTRICTED_MODE master switch** — `exec_gate.py:857-864, :1353`; single env var disables
   typed validation AND HITL; rate limit raised 20→120/min (`ai.py:34`).
6. **P0-6 Ungated MCP browser stack** — `services/browser_agent.py:47-55,88-106,143-148`:
   BrowserInstance has no url_policy enforcement; launches with `--no-sandbox --disable-web-security
   --ignore-certificate-errors`; exposed via `/mcp` to any valid JWT.
7. **P0-7 Committed secrets** — API keys in `DEPRECATED/scratch/test_or_deepseek.py:5`,
   `test_deepseek.py:5`, `test_gemini.py:5`; NTLM hash `backend/hash.txt`;
   `HexStrike@2026` hardcoded in 10 tracked benchmark runners; root-me creds in `exploit_ch13.py`.
   Rotation status: NOT PROVEN — operator must rotate all of these externally.
8. **P0-8 Postgres migration drift** — `incidents` table + `alerts.assignee` missing from alembic
   initial revision (Phase 6 scope).

## Selected P1 findings in Phase 0/1 scope

- Arbitrary-PID SIGSTOP via `/processes/pause/{pid}` (require_user only) — `services/process_manager_service.py:125-146`
- `--` separator skips all positional validation — `exec_gate.py:936-941`
- Unknown flag+value pairs consumed unchecked for allow_unknown_args specs — `exec_gate.py:957-964`
- SSRF policy not enforced for `_URL_RAW` tools (gobuster/ffuf/wfuzz/nuclei/dirsearch/katana/
  whatweb/wpscan/nikto/dalfox) — `exec_gate.py:181,234-296`

## Security milestone contract (Phase 1 exit)

```
SPA traversal              DENIED
awk code execution         DENIED/HITL
sed code execution         DENIED/HITL
env → interpreter          DENIED/HITL
SSH out of scope           DENIED
SSH in scope               HITL
-- separator bypass        CLOSED
URL-taking tools           SSRF policy enforced
arbitrary PID pause        DENIED
MCP browser → metadata     DENIED
```

## Operator action items (cannot be done from this repo)

> **STATUS 2026-08-24: RISK ACCEPTED — PRIVATE/PERSONAL PROJECT.**
> Deliberately NOT performed by owner decision; credentials remain exposed in Git
> history and potentially valid at providers. MANDATORY before public release,
> third-party access, production deployment, or untrusted users. See
> docs/P0_7_OPERATOR_ROTATION.md and docs/FINAL_SECURITY_RELEASE_GATE.md §8.

- [ ] Rotate OpenRouter / DeepSeek / Gemini keys (committed values must be treated as burned)
- [ ] Invalidate `HexStrike@2026` wherever used
- [ ] Rotate root-me credentials in `exploit_ch13.py`
- [ ] Treat `backend/hash.txt` NTLM hash as burned
