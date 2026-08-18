# P3-C: UI → NEXUS INTEGRATION (Explicit Chat / Mission Mode)

**Date:** 2026-08-13
**Phase:** P3-C — connect the real UI to the NEXUS mission engine.
**Constraint honored:** NO `HEXSTRIKE_UNRESTRICTED_MODE`. NO exec_gate / HITL / policy bypass. NO parallel execution engine. NO auto-approval. NO P4 scope.

---

## 1. Objective

The visible UI (port 8005) previously answered operational messages ("scan localhost") as plain chatbot text. P3-C adds an explicit **CHAT / MISSION** toggle to the real AIChat component so a user can deliberately start the existing, policy-gated NEXUS mission lifecycle (`run_mission`) from the UI — while CHAT mode never executes anything.

## 2. Design (unchanged invariants)

| Concern | Decision |
|---|---|
| Execution entry point | ONLY `Planner.run_mission` → per-step `exec_gate` → HITL approval. No new engine. |
| Plan approval | `approval_required` broadcast → frontend `ApprovalModal` → `POST /api/v1/enterprise/approve` → `approval_store.approve(request_id, True)`. The frontend NEVER auto-approves. |
| Target scope | Explicit target required. If the message contains no host, `HEXSTRIKE_DEFAULT_TARGET` (`127.0.0.1`) is used. The backend NEVER guesses/expands to the real LAN subnet. |
| Mode field | `mode: "chat" \| "mission"` in the POST body is authoritative. Invalid/absent values fall back to the message-intent heuristic. |
| Event feed | Same `nexus_ws_callback` / `cyberai:ws` dispatcher as P3-A (WS `/ws/{client_id}` with token as `Sec-WebSocket-Protocol`). |
| LLM | `call_litellm` (primary gemini → fallback). Provider 429 → loud fallback plan (`plan_source=fallback`). |

## 3. Backend Changes

| File | Change |
|---|---|
| `app/api/ai.py` | `ChatRequest.mode`; `_MISSION_INTENTS` / `_QUESTION_MARKERS`; `_is_operational_intent()` / `_is_question()`; explicit-mode override; target extraction (URL in message → host:port, else `HEXSTRIKE_DEFAULT_TARGET`); hoisted imports (`call_litellm`, `run_mission`, `nexus_ws_callback`, `Planner`) to module level so tests can mock them. |
| `app/core/config.py` | `HEXSTRIKE_DEFAULT_TARGET` added (default `127.0.0.1`). |
| `app/api/ws.py` | Unchanged — reused as the single event dispatcher. |

### Classification logic

- `mode == "mission"` → mission unconditionally (requires a target: explicit host, URL, or configured default; otherwise a conversation reply asks for a target).
- `mode == "chat"` → conversation unconditionally. LLM text only.
- No/unknown mode → heuristic: `_is_question` (wh-words, "?", "what is X", "explain", "how does") → chat; `_is_operational_intent` (scan/enumerate/recon/probe/find ports/attack verbs) → mission.

## 4. Frontend Changes

| File | Change |
|---|---|
| `components/ChatInput.tsx` | CHAT / MISSION segmented toggle wired to `mode` + `onModeChange`. |
| `components/AIChat.tsx` | `mode` state; `missionState`; `sendMsg` sends `{message, model, target, mode}`; `status == "mission_started"` → MISSION STARTED banner (goal + target) and `missionState.active = true`; WS `cyberai:ws` handling: `mission_complete` → "MISSION ACCOMPLISHED" + state cleared; `status complete/failed` and `error` → state cleared / Mission Error bubble. |

No changes to `services/api.ts` or `hooks/useApi.ts` — the same `call()` and `websocketConnect()` are reused.

## 5. Testing

### Backend — `backend/tests/test_p3c_ui_nexus.py` (18 tests, all pass)
1. `mode=chat` → conversation, `run_mission` never called.
2. `mode=mission` → `mission_started` and `run_mission` called with the target.
3. Mission mode with no target and no default → conversation asking for a target.
4. Mission mode with configured default → uses `127.0.0.1`, never the real subnet.
5–8. Auto-detection matrix (mission verbs → mission; questions → chat).
9. Source-scan: ai.py contains no `approval_store.approve`, no `HITL` bypass, no `exec_gate` direct call, no `run_kali_tool` — the engine owns the gate.
10. Chat output stays text and never triggers execution.
11. Mission path wires `run_mission(callback=nexus_ws_callback)` — same WS infra as P3-A.
12. Explicit target honored verbatim (`127.0.0.1:8000`).
13. Invalid/unknown mode → heuristic fallback (no bypass).

### Frontend — `cyberai-frontend/src/__tests__/aiChat.test.jsx` (4 tests)
- Toggle renders and emits `onModeChange('mission')`.
- Mission response → MISSION STARTED banner with goal + target; payload contains `mode: "mission"` and the target.
- Chat response → conversation text, no banner; payload contains `mode: "chat"`.
- `cyberai:ws` `mission_complete` → MISSION ACCOMPLISHED, mission state cleared.
- WS `status failed` → Mission Error bubble, state cleared.

Added `src/__tests__/setup.js` (scrollIntoView shim) wired via `vite.config.js` `setupFiles`.

### Suite state
- Backend: `python3 -m pytest tests/ -q` → **223 passed** (full suite, clean run).
- Frontend: `npx vitest run` → **12 passed** (3 files).
- `npm run build` → dist served by the backend (new asset hash `Recon-CK7HyLg_.js` seen in live browser traffic).

## 6. Live End-to-End Validation (127.0.0.1 only)

Target: `python3 -m http.server 8000 --bind 127.0.0.1` (in `/tmp/p3_site`).

1. `POST /api/v1/ai/chat {message: "scan localhost", mode: "chat"}` → `status: conversation`; LLM text returned; **no mission events on the WS feed**.
2. `POST /api/v1/ai/chat {message: "Enumerate the local HTTP service and identify its technology", mode: "mission", target: "127.0.0.1:8000"}` → `status: mission_started`, `plan_source: fallback` (Gemini 429 → loud fallback plan), `approval_required: true`.
3. WS feed (real, from the running server): `chat_message` (plan broadcast) → `approval_required` → `status(awaiting_approval)` → [**real browser ApprovalModal**] → `POST /api/v1/enterprise/approve` (200, observed in server access log from the live dashboard client) → `status(executing)` → `step_start/step_end` per step.
4. Security controls observed live:
   - `[GATE] Command proposal contains shell operators (; & \` $ { })` — step denied by exec_gate.
   - `[POLICY DENIED] <execution-policy> decision: denied tool: curl` — step denied by policy.
   - `Same target repeated 4x. Skipping reflection.` — P3-B failed-strategy memory active.
   - `Time budget (180s) exceeded. Ending mission.` → `mission_complete` with evidence stored.
5. `GET /api/v1/ai/mission/status` → `active: false` + real evidence list (executed read-only inspections, denials, target info).

## 7. What Was NOT Done (by design)

- No `HEXSTRIKE_UNRESTRICTED_MODE` anywhere (still unset → `False`).
- No auto-approval path added to the frontend; `ApprovalModal` remains the only approver.
- No new execution pathway; `run_mission` is the single engine.
- No LAN/Internet targets; the only live target used was `127.0.0.1:8000`.
- No P4 work started.

## 8. Operational Notes

- The backend must be restarted after backend edits (`python run.py` in `backend/`; `run.py` runs `fuser -k 8005/tcp` on startup).
- `run.py` starts uvicorn with `reload=True`; the live process must be started with `setsid nohup ... < /dev/null &` to survive the shell.
- The DB is file-based (`/home/kam/Desktop/files (6)/cyberai.db`, from `.env` `DATABASE_URL`). **Running the full pytest suite wipes the users table** (`conftest.py` `drop_all` against the same URL) — re-seed admin (`admin` / `HexStrike@2026`) after a suite run if login fails.
- Live Gemini quota is 429; missions currently run the fallback plan path (loud fallback, `plan_source: fallback`).