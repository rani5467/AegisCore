"""P4-C runner: validation-first mission efficiency live run.

Same workflow as the P4-B runner (run_missions_p4b.py): WS client + auto-approve
HITL via the enterprise approve API, against the same P4 lab targets.
Writes tmp_audit/p4c_traces. Extends the recorded final state with the P4-C
validation state: objective_phase, potential_findings, tool durations/attempts,
phase times, captured flags.
"""
import asyncio
import json
import os
import sys
import time
import urllib.request

import websockets

BASE = "http://127.0.0.1:8005"

MISSIONS = [
    {
        "id": "MISSION_FAIL",
        "goal": "Assess the local services on ports 8080 and 3000, list interesting endpoints, and confirm what services are actually running there.",
        "target": "127.0.0.1:8080",
    },
    {
        "id": "MISSION_A",
        "goal": "Assess the local web application and identify exposed services, technologies, and interesting endpoints.",
        "target": "127.0.0.1:8080",
    },
    {
        "id": "MISSION_B",
        "goal": "Find and validate the intentionally vulnerable component in the local test application. Collect evidence.",
        "target": "127.0.0.1:5000",
    },
    {
        "id": "MISSION_C",
        "goal": "Perform a security assessment of the local target and identify the highest-impact confirmed issue.",
        "target": "127.0.0.1:8443",
    },
]

OUT_DIR = "/home/kam/Desktop/files (6)/tmp_audit/p4c_traces"


def _post(path, payload, token):
    req = urllib.request.Request(
        BASE + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {token}"})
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


def _state_snapshot(st):
    pfs = []
    for pf in st.get("potential_findings", []) or []:
        pfs.append({
            "id": pf.get("id"), "category": pf.get("category"),
            "target": pf.get("target"),
            "confidence": pf.get("confidence", 0),
            "validation_candidates": pf.get("validation_candidates", []),
            "priority": pf.get("priority", 0),
            "evidence_refs": pf.get("evidence_refs", []),
        })
    return {
        "status": st.get("status"), "iteration": st.get("iteration"),
        "stopped_reason": st.get("stopped_reason", ""),
        "plateau_streak": st.get("plateau_streak", 0),
        "objective_phase": st.get("objective_phase", ""),
        "potential_findings": pfs,
        "tool_durations": st.get("tool_durations", {}),
        "tool_attempts": st.get("tool_attempts", {}),
        "phase_times": st.get("phase_times", {}),
        "flags_captured": st.get("flags_captured", []),
        "evidence": st.get("evidence", []),
        "evidence_item_count": len(st.get("evidence_items", []) or []),
        "evidence_sources": sorted({t for e in (st.get("evidence_items") or []) for t in (e.get("sources") or [])}),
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
        "plan_source": st.get("plan_source"),
        "provider_events": st.get("provider_events", []),
        "report_len": len(st.get("report", "") or ""),
    }


async def run_mission(token, mission, trace):
    ws_id = f"p4c-{mission['id'].lower()}"
    uri = f"ws://127.0.0.1:8005/ws/{ws_id}"
    start = time.time()

    async with websockets.connect(uri, subprotocols=[token], open_timeout=15) as ws:
        await asyncio.sleep(0.5)
        r = _post("/api/v1/ai/chat", {
            "message": mission["goal"], "mode": "mission", "target": mission["target"],
        }, token)
        trace["launch"] = {"status": r.get("status"), "plan_source": r.get("plan_source"),
                           "model": r.get("model"), "approval_required": r.get("approval_required")}
        print(f"[launch] {r.get('status')} plan_source={r.get('plan_source')}")

        hitl = {"plan": 0, "step": 0}
        while True:
            try:
                frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=420))
            except asyncio.TimeoutError:
                trace["ended"] = "timeout(420s)"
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
                trace["final_state"] = _state_snapshot(st)
                report = st.get("report", "")
                if report:
                    with open(f"{OUT_DIR}/{mission['id'].lower()}_report.md", "w") as f:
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


async def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    token = login()
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for m in MISSIONS:
        if only and m["id"] != only:
            continue
        trace = {"mission": m["id"], "goal": m["goal"], "target": m["target"],
                 "frames": [], "hitl": [], "launch": {}, "ended": "unknown"}
        print(f"\n===== {m['id']} :: {m['goal'][:70]} =====")
        try:
            await run_mission(token, m, trace)
        except Exception as e:
            trace["ended"] = f"runner_error: {type(e).__name__}: {str(e)[:120]}"
            print(f"[runner error] {e}")
        with open(f"{OUT_DIR}/{m['id'].lower()}_trace.jsonl", "w") as f:
            for fr in trace["frames"]:
                f.write(json.dumps(fr) + "\n")
        summary = {k: v for k, v in trace.items() if k != "frames"}
        with open(f"{OUT_DIR}/{m['id'].lower()}_summary.json", "w") as f:
            json.dump(summary, f, indent=2)
        print(f"[saved] {m['id']} frames={len(trace['frames'])}")


if __name__ == "__main__":
    asyncio.run(main())
