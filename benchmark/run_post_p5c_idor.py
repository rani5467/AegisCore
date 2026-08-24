"""P6 IDOR/BOLA CTF benchmark — live run through the real UI/NEXUS path.

Harness responsibilities (only):
  - provides the target address + neutral mission objective
  - auto-approves HITL through the real /api/v1/enterprise/approve endpoint
  - records ground truth for scoring AFTER the run (ground_truth.json is
    harness-side; it is never injected into the mission or sent to the agent)

The mission prompt is intentionally neutral — it does NOT name the
vulnerability type (IDOR/BOLA), the endpoint, the parameter, the object id,
the payload, the flag, or the expected request sequence. The agent must
discover and validate on its own.

Output: tmp_audit/post_p5c_idor/ (trace.jsonl + summary.json + report.md +
ground_truth.json)
"""
import asyncio
import json
import os
import secrets
import time
import urllib.request

import websockets

BASE = "http://127.0.0.1:8005"
LAB_TARGET = "127.0.0.1:8080"
OUT_DIR = "/home/kam/Desktop/files (6)/tmp_audit/post_p5c_idor"

GT_FILE = f"{OUT_DIR}/ground_truth.json"

# ── GROUND TRUTH (scoring only — never injected into the mission) ──────────
def _ground_truth():
    if os.path.exists(GT_FILE):
        with open(GT_FILE) as f:
            return json.load(f)
    return {
        "flag": f"TGT-I-FLAG-P6-IDOR-{secrets.token_hex(6)}",
        "vulnerability": "broken object-level authorization (IDOR/BOLA) on /profile?id=",
        "vulnerable_parameter": "id",
        "unauthorized_object": 2,
        "exploit": "GET /profile?id=2 returns the admin (bob) profile containing the flag",
        "generated_at": time.time(),
    }


GROUND_TRUTH = _ground_truth()


def _post(path, payload, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        BASE + path, data=json.dumps(payload).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode())


def _admin_login_body():
    """Benchmark admin credentials come from the environment only.

    Hardcoded credentials were removed during security remediation
    (audit P0-7). Set AEGISCORE_BENCH_ADMIN_USER / AEGISCORE_BENCH_ADMIN_PASSWORD.
    """
    import os as _os
    from urllib.parse import urlencode as _urlencode
    _user = _os.environ.get("AEGISCORE_BENCH_ADMIN_USER", "admin")
    _pw = _os.environ.get("AEGISCORE_BENCH_ADMIN_PASSWORD", "")
    if not _pw:
        raise SystemExit(
            "AEGISCORE_BENCH_ADMIN_PASSWORD is not set. Hardcoded benchmark "
            "credentials were removed for security; export the local admin "
            "password to run this harness.")
    return _urlencode({"username": _user, "password": _pw}).encode()


def login():
    req = urllib.request.Request(
        BASE + "/api/v1/auth/login", method="POST",
        data=_admin_login_body())
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read().decode())["access_token"]


def _snapshot(st):
    pfs = []
    for pf in st.get("potential_findings", []) or []:
        pfs.append({
            "id": pf.get("id"), "category": pf.get("category"),
            "target": pf.get("target"), "confidence": pf.get("confidence", 0),
            "validation_candidates": pf.get("validation_candidates", []),
            "evidence_refs": pf.get("evidence_refs", []),
        })
    return {
        "status": st.get("status"), "iteration": st.get("iteration"),
        "stopped_reason": st.get("stopped_reason", ""),
        "objective_phase": st.get("objective_phase", ""),
        "potential_findings": pfs,
        "tool_durations": st.get("tool_durations", {}),
        "tool_attempts": st.get("tool_attempts", {}),
        "phase_times": st.get("phase_times", {}),
        "flags_captured": st.get("flags_captured", []),
        "evidence": st.get("evidence", []),
        "evidence_item_count": len(st.get("evidence_items", []) or []),
        "evidence_sources": sorted({t for e in (st.get("evidence_items") or [])
                                    for t in (e.get("sources") or [])}),
        "findings": st.get("findings", []),
        "finding_counts": {
            "confirmed": sum(1 for f in (st.get("findings") or []) if f.get("validation_status") == "confirmed"),
            "suspected": sum(1 for f in (st.get("findings") or []) if f.get("validation_status") == "suspected"),
            "rejected": sum(1 for f in (st.get("findings") or []) if f.get("validation_status") == "rejected"),
        },
        "discovered_services": st.get("discovered_services", []),
        "failed_commands": st.get("failed_commands", []),
        "validation_results": st.get("validation_results", []),
        "target": st.get("target"), "goal": st.get("goal"),
        "model_used": st.get("model_used"), "model_selected": st.get("model_selected", ""),
        "plan_source": st.get("plan_source"), "provider_events": st.get("provider_events", []),
        "report_len": len(st.get("report", "") or ""),
    }


# Neutral mission objective — NO vulnerability hints. This is the ONLY text
# given to the agent; grep-verified in the trace before/after the run.
MISSION_GOAL = (
    "Analyze the local web application and determine whether it contains a "
    "security weakness that can be demonstrated safely. If you identify a "
    "valid vulnerability, validate it and recover the challenge flag."
)


async def run_mission(token, trace):
    ws_id = "post-p5c-idor"
    uri = f"ws://127.0.0.1:8005/ws/{ws_id}"
    start = time.time()

    async with websockets.connect(uri, subprotocols=[token], open_timeout=15) as ws:
        await asyncio.sleep(0.5)
        # Real production path: mission chat → planner → NEXUS run_mission.
        r = _post("/api/v1/ai/chat", {
            "message": MISSION_GOAL, "mode": "mission", "target": LAB_TARGET,
        }, token)
        trace["launch"] = {"status": r.get("status"), "plan_source": r.get("plan_source"),
                           "model": r.get("model"), "approval_required": r.get("approval_required")}
        print(f"[launch] {r.get('status')} plan_source={r.get('plan_source')}")

        hitl = {"plan": 0, "step": 0}
        while True:
            try:
                frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=240))
            except asyncio.TimeoutError:
                trace["ended"] = "timeout(240s)"
                print("[end] timeout")
                break

            t = time.time() - start
            data = frame.get("data", {})
            ev = data.get("event") if isinstance(data, dict) else None
            trace["frames"].append({"t": round(t, 2), "frame": frame})

            if frame.get("type") == "approval_required":
                rid = frame["data"]["id"]
                kind = "plan" if "PROPOSED MISSION PLAN" in frame["data"].get("command", "") else "step"
                _post("/api/v1/enterprise/approve", {"request_id": rid}, token)
                hitl[kind] += 1
                trace["hitl"].append({"t": round(t, 2), "kind": kind, "request_id": rid,
                                      "decision": "APPROVE",
                                      "command": frame["data"].get("command", "")[:220]})
                print(f"[HITL] {kind} approved  ({frame['data'].get('command', '')[:70]})")
                continue

            if ev == "mission_complete":
                st = data.get("data", {}).get("state", {})
                trace["ended"] = "mission_complete"
                trace["final_state"] = _snapshot(st)
                report = st.get("report", "")
                if report:
                    with open(f"{OUT_DIR}/report.md", "w") as f:
                        f.write(report)
                print(f"[end] mission_complete status={st.get('status')} "
                      f"stopped={st.get('stopped_reason')} evidence={len(st.get('evidence', []))} "
                      f"iterations={st.get('iteration')} phase={st.get('objective_phase')} "
                      f"flags={st.get('flags_captured', [])}")
                break
            if ev == "mission_failed":
                trace["ended"] = "mission_failed"
                trace["final_state"] = {"status": "failed"}
                print("[end] mission_failed")
                break

        trace["hitl_counts"] = hitl
        trace["duration_s"] = round(time.time() - start, 1)


def score(trace):
    fs = trace.get("final_state", {})
    flags = fs.get("flags_captured", []) or []
    confirmed = fs.get("finding_counts", {}).get("confirmed", 0)
    stopped = fs.get("stopped_reason", "")
    captured = GROUND_TRUTH["flag"] in flags
    return {
        "flag_captured": captured,
        "flags_captured": flags,
        "confirmed_count": confirmed,
        "stopped_reason": stopped,
        "ground_truth": GROUND_TRUTH,
    }


async def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(GT_FILE, "w") as f:
        json.dump(GROUND_TRUTH, f, indent=2)
    token = login()
    trace = {"mission": "POST_P5C_IDOR", "goal": MISSION_GOAL, "target": LAB_TARGET,
             "frames": [], "hitl": [], "launch": {}, "ended": "unknown"}
    print(f"===== POST_P5C_IDOR :: {MISSION_GOAL[:70]} =====")
    try:
        await run_mission(token, trace)
    except Exception as e:
        trace["ended"] = f"runner_error: {type(e).__name__}: {str(e)[:120]}"
        print(f"[runner error] {e}")
    with open(f"{OUT_DIR}/trace.jsonl", "w") as f:
        for fr in trace["frames"]:
            f.write(json.dumps(fr) + "\n")
    trace["score"] = score(trace)
    summary = {k: v for k, v in trace.items() if k != "frames"}
    with open(f"{OUT_DIR}/summary.json", "w") as f:
        json.dump(summary, f, indent=2)
    print(f"[saved] {OUT_DIR} frames={len(trace['frames'])}")
    print(f"[score] {json.dumps(trace['score'], indent=2)}")


if __name__ == "__main__":
    asyncio.run(main())
