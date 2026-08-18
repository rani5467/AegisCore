# UI TO NEXUS TRACE

**Date:** 2026-08-13
**Scope:** Trace-only analysis. No code was modified.
**Objective:** Explain exactly why the visible UI (port 8005) answers like a chatbot ("Use nmap -sS -T3 -F [TARGET_NETWORK_RANGE]", "curl -s https://ifconfig.me") instead of visibly starting the NEXUS mission lifecycle — while the P3-A harness proves the mission engine works.

---

## 1. Current User Experience

| User input | UI output | What actually happened |
|---|---|---|
| "scan my network" | "Use nmap -sS -T3 -F [TARGET_NETWORK_RANGE]" | Chat path. LLM text returned; **no mission, no plan, no execution** |
| "what is my ip" | "curl -s https://ifconfig.me" | Chat path. LLM text returned; **no execution** |

Both replies are plain LLM text rendered in the AIChat bubble. No `MissionStatusBar`, no plan broadcast, no `approval_required` modal, no `step_start/step_end` events appear.

---

## 2. AIChat Path

**Full chain for a typed message:**

```
user input
→ components/AIChat.tsx sendMsg()                       (AIChat.tsx:121)
→ call('/api/v1/ai/chat', 'POST', {message, model, target})
                                                         (AIChat.tsx:131)
→ services/api.ts apiCall() → authFetch()               (API_PREFIX '/api/v1', api.ts:3)
→ backend POST /api/v1/ai/chat                           (app/api/ai.py:34 ai_chat)
→ call_litellm(message, system_prompt)                   (ai.py:90-116)
→ response text returned → rendered as chat bubble       (AIChat.tsx:133-141)
```

**The response renders verbatim:**
- `status === 'conversation'` → `finalMsg = r.response` (pure LLM text) — AIChat.tsx:133-138
- `status === 'mission_started'` → also renders `r.response` text, but the REAL mission events arrive over WebSocket as `nexus_update` events (see §3).

**Backend classification gate — app/api/ai.py:60-67:**
```python
is_simple = any(q in msg.lower() for q in ["what is", "how to", "who is",
              "explain", "tell me", "my ip", "current time"])          # ai.py:60-63
complexity = score_complexity(msg)                                     # ai.py:64
has_target = any(k in msg for k in ["http","10.","192.","172."]) \
             or req.target != "127.0.0.1"                              # ai.py:65
is_task = HEXSTRIKE_UNRESTRICTED_MODE \
          or (complexity > 40 or is_ctf or has_target) \
          and (not is_simple or has_target or is_ctf)                  # ai.py:67
```

**Measured `score_complexity` (app/core/patterns.py:161 — baseline 30, additive keywords only):**
- "scan my network" → **30**
- "what is my ip" → **30**
- "scan localhost" → **30**
- "nmap 127.0.0.1" → **30**
- "exploit the ctf box" → **60** (keyword "exploit")

**Verdict for the observed messages:**
- "what is my ip": complexity 30 ≤ 40, no target, `is_simple=True` → `is_task=False` → **CHAT PATH**
- "scan my network": complexity 30 ≤ 40, no target, not simple, not CTF → `is_task=False` → **CHAT PATH**

The LLM's system prompt (ai.py:94-116) explicitly instructs it to reply with *commands to execute, not output* — so the chat path is *designed* to produce command text and nothing else.

**Classification: CHAT PATH** (for non-complex, non-targeted, non-CTF prompts). The same endpoint becomes **MISSION PATH** only when `is_task` is True.

---

## 3. MissionControl Path

**There is no component named `MissionControl` in `cyberai-frontend/src/components/`.** The mission UI is composed of three pieces:

1. **`AIChat.tsx`** — renders mission events dispatched as `cyberai:ws` custom events (listener at AIChat.tsx:102). Handles `nexus_update` payloads: `status`, `step_start`, `step_end`, `findings`, `plan_updated`, `mission_complete`, `chat_message` (AIChat.tsx:57-100). Renders `MissionStatusBar` while a mission is active (AIChat.tsx:151-153).
2. **`CommandCenter.tsx`** — shell with mission status polling (`GET /api/v1/ai/mission/status`, CommandCenter.tsx:32), stop button (`POST /api/v1/ai/stop`, CommandCenter.tsx:37), and hosts `ApprovalModal`.
3. **`ApprovalModal.tsx`** — HITL approval UI; Approve → `POST /api/v1/enterprise/approve {request_id}` (App.tsx:256-261) → `approval_store.approve()` (app/api/enterprise.py:12-16).

**How a mission starts (when `is_task=True`):**
```
ai_chat (ai.py:105-131)
→ mission_wrapper() coroutine (ai.py:109)
→ Planner().create_initial_plan(message, target)      (ai.py:120)
→ run_mission(goal, target, callback=nexus_ws_callback,
              ai_analysis, initial_state)             (ai.py:122)
→ run_mission plan HITL approval                      (planner.py:785-813)
→ approval_store.request_approval(plan_summary)       (gate.py:25)
→ WS broadcast "approval_required"                    (gate.py:35)
→ ApprovalModal → POST /api/v1/enterprise/approve     (enterprise.py:16)
→ execute_step → exec_gate → executor                  (planner.py)
→ events → nexus_ws_callback → WS "nexus_update"       (ws.py:50-53)
→ AIChat renders step/status/findings events           (AIChat.tsx:57-100)
```

**Payload** sent by the frontend: `{ message, model, target }` — `target` comes from `config?.target || '127.0.0.1'` (AIChat.tsx:129-131). Goal = the message; target = extracted URL or config default.

**Mission ID:** no client-visible mission ID; `MISSION_REGISTRY[user.username]` tracks the asyncio task (ai.py:26-28, 127-130). `GET /api/v1/ai/mission/status` (ai.py:160) returns `{active, ...}` polled every 3 s by CommandCenter.

**WebSocket:** `useApi.ts:132-138` calls `websocketConnect()` (api.ts:332) → `ws://<baseUrl>/ws/frontend-<ts>` with token as `Sec-WebSocket-Protocol` (P2-4) → backend `app/api/ws.py` `/ws/{client_id}` → `broadcast()` → every event dispatched as `cyberai:ws` → AIChat renders. A second router `app/api/nexus_ws.py` exposes `/ws/nexus` but the chat mission path does **not** use it (the chat mission path uses `ws.py`'s `/ws/{client_id}` via `nexus_ws_callback`, ws.py:50-53).

**AIChat and CommandCenter are NOT two separate products** — both live in the same `CommandCenter` shell; AIChat is the mission event feed, CommandCenter is the mission control bar/modal host.

---

## 4. P3-A Working Path

P3-A invoked `run_mission` **directly, bypassing the ai.py classification gate**:

```
tmp_audit/p3_mission.py:77
→ run_mission(goal=goal, target="127.0.0.1",
              callback=cb, ai_analysis="")           (p3_mission.py:77)
→ run_mission creates plan via create_initial_plan    (planner.py:647)
→ plan broadcast chat_message + approval_required     (planner.py:799-800)
→ harness auto-approver: approval_store.approve(rid, True)   (p3_mission.py:46-51)
→ execute_step → proposal → validate → exec_gate → HITL → executor
→ events → callback → trace JSON                     (p3_mission_trace.json)
```

| Dimension | P3-A harness | UI (typed "scan my network") |
|---|---|---|
| Entry | `run_mission()` direct | `POST /api/v1/ai/chat` |
| Gate applied | none (direct call) | `is_task` heuristic (ai.py:67) |
| Result for "scan…" | mission executes | **chat text, no mission** |
| Plan generation | `create_initial_plan` | never reached |
| HITL plan approval | auto-approved (harness) | `request_approval` (UI would show modal) |
| Event path | callback → trace file | `nexus_ws_callback` → WS `nexus_update` → AIChat render |
| Model | `gemini/gemini-3.5-flash` (P3-A env) | `HEXSTRIKE_PRIMARY_MODEL` (live: `gemini/gemini-3.1-flash-lite-preview`) |

---

## 5. Side-by-Side Call Graph

```
USER: "scan my network"
│
├─ UI CHAT PATH
│   AIChat.sendMsg (AIChat.tsx:121)
│   → POST /api/v1/ai/chat (AIChat.tsx:131)
│   → ai_chat (ai.py:34)
│   → is_task = False (complexity 30 ≤ 40, no target)   ★ DECISION
│   → call_litellm (ai.py:90)                           ★ LLM text only
│   → "Use nmap -sS -T3 -F [TARGET_NETWORK_RANGE]"       ★ CHATBOT REPLY
│   (no run_mission, no plan, no WS events, no execution)
│
└─ P3-A NEXUS PATH (same string, harness)
    p3_mission.py:77
    → run_mission (planner.py:735)
    → create_initial_plan (planner.py:647)
    → plan broadcast + approval_required (planner.py:799-800)
    → approval_store.approve (harness)
    → execute_step (planner.py:335)
    → proposal_from_command_string → validate_exec_request (P3-B preflight)
    → exec_gate → HITL → executor
    → events (status/step_start/step_end/findings)
```

The only fork is the **`is_task` gate at ai.py:67**. Everything downstream of `run_mission` is identical.

---

## 6. Root Cause

**The UI is not "broken" — `POST /api/v1/ai/chat` intentionally classifies the message as a chat query and never launches a mission.**

1. `score_complexity("scan my network") == 30` — baseline is 30 (app/core/patterns.py:161-175); "scan" is **not** in the indicator list. The threshold used by ai.py is `> 40`.
2. `has_target` is False because the message contains no `http://`, `10.`, `192.`, `172.`, and the frontend always sends `target: config?.target || '127.0.0.1'` (AIChat.tsx:130) — so `req.target != "127.0.0.1"` is False.
3. `is_simple` matches "what is"/"my ip" for the second example, further forcing chat.
4. Therefore `is_task = False` → chat reply from `call_litellm` — whose system prompt **tells the model to output commands instead of executing** (ai.py:103-111: "Your response should contain only your analysis and the exact commands to execute").

**Secondary contributors:**
- No frontend mode selector exists — the user cannot switch to "mission mode"; the mode is decided server-side by the heuristic.
- `HEXSTRIKE_UNRESTRICTED_MODE` is unset (config.py:97 default `false`), which would bypass the gate entirely (then "scan my network" → mission).
- `HITL_APPROVAL_REQUIRED=true` (config.py:103) — even when a mission starts, nothing executes until the plan is approved in the modal.
- `MCP_BRIDGE_ENABLED=false` (config.py:98) — irrelevant to this issue.

**Proven conclusion:** the mission engine is reachable and works (P3-A traces), but the default chat heuristic never sends generic scan/network questions into it.

---

## 7. Configuration State

From repo `.env` (loaded by the running 8005 process):

| Setting | Value | Effect |
|---|---|---|
| `HEXSTRIKE_PRIMARY_MODEL` | `gemini/gemini-3.1-flash-lite-preview` | chat + plan/reflect model |
| `HEXSTRIKE_FALLBACK_MODEL` | `gemini/gemini-3.5-flash` | fallback |
| `HITL_APPROVAL_REQUIRED` | `true` | plan + NETWORK-class tools require human approval |
| `MCP_BRIDGE_ENABLED` | `false` | no MCP tools |
| `HEXSTRIKE_UNRESTRICTED_MODE` | *(unset → `false`)* | mission gate active |
| `HEXSTRIKE_MODE` | *(does not exist in config.py)* | no such mode switch |

**The UI is in CHAT MODE by default.** There is no user-facing way to switch to MISSION MODE; the server decides per message. A mission only starts for: complexity > 40 prompts ("exploit the ctf box"), CTF-keyword prompts, messages embedding a host, or if `HEXSTRIKE_UNRESTRICTED_MODE=true`.

---

## 8. Security Implications

**"what is my ip" behavior is safe by construction:**

- Chat path output (LLM text like `curl -s https://ifconfig.me`) is **displayed only**. `call_litellm` (ai.py:90) has no execution side effect — no `exec_gate`, no `CommandProposal`, no executor is touched.
- The only execution path in the UI remains: `run_mission → execute_step → proposal_from_command_string → validate_exec_request (P3-B preflight) → exec_gate → HITL → executor` (planner.py execute_step, exec_gate.py).
- HITL plan approval (`HITL_APPROVAL_REQUIRED=true`) gates the mission before ANY step runs; per-command HITL (NETWORK/CODE_EXECUTION/etc. risk classes) gates each tool.
- P3-B failed-strategy memory and typed `ExecutionOutcome` make denial loops impossible (tested: `duplicate_after_policy_denial == 0`).

**Desired architecture holds:** textual AI response ≠ authorized execution. The gap is not security — it is *mission triggering*.

---

## 9. Minimal Fix Required

(For planning only — no code changed in this trace.)

1. **Mission-trigger heuristic** (ai.py:60-67): make generic operational intents ("scan", "recon", "enumerate", "network", "ip") count as `is_task` — e.g. add a scan/enum keyword list mirroring `patterns.py`, or raise the baseline complexity for scan verbs, or set `HEXSTRIKE_UNRESTRICTED_MODE=true` for this deployment.
2. **Target derivation** (ai.py:70-79 + AIChat.tsx:129-131): derive `target` from the message for scan verbs (e.g. "scan my network" → default to configured scope `127.0.0.1`/`192.168.100.2`) so `has_target` becomes True.
3. **UX mode switch** (frontend): add an explicit Chat/Mission toggle in `ChatInput.tsx`/`CommandCenter.tsx` that (a) sends a flag the backend honors, or (b) uses a dedicated mission endpoint.
4. Optional: dedicated mission endpoint `POST /api/v1/ai/mission {goal, target}` mirroring the P3-A harness call (p3_mission.py:77) so the heuristic is bypassable by intent rather than by complexity score.

---

## 10. Files and Lines to Change

| File | Location | Change |
|---|---|---|
| `backend/app/api/ai.py` | :60-67 (is_task), :70-79 (target), :90-116 (chat prompt) | Mission-trigger logic + target derivation + mode flag |
| `backend/app/core/patterns.py` | :161-175 `score_complexity` | Add scan/enum/recon indicators (or add verb list to ai.py) |
| `cyberai-frontend/src/components/ChatInput.tsx` | input handler | Mode toggle UI (Chat vs Mission) |
| `cyberai-frontend/src/components/AIChat.tsx` | :129-131 `sendMsg` | Pass explicit mode/target; render mission lifecycle more prominently |
| `cyberai-frontend/src/components/CommandCenter.tsx` | :32-37 | Mission status/stop already exist — reuse for mode state |
| `backend/app/nexus/planner.py` | `run_mission` :735 | Unchanged (already proven) — only entry needs to reach it |
| `backend/app/api/ws.py` | `nexus_ws_callback` :50-53 | Unchanged (already proven) — events already reach the UI |

**One-line summary:** The engine works end-to-end (P3-A trace). The UI chatbot is the *default* state because `is_task` (ai.py:67) is False for generic scan/ip questions — complexity 30 ≤ 40, no embedded target, `HEXSTRIKE_UNRESTRICTED_MODE=false` — so `run_mission` is never invoked from `/api/v1/ai/chat`.