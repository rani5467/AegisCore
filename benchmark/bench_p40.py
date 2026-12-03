"""P40 — Bounded benchmark against the Juice Shop.

Runs ONE mission through the real AegisCore NEXUS path with a 180-second
hard timeout. Captures every wire frame, every step outcome, and every
state snapshot. Writes a structured report to tmp_audit/p40_bench/.
"""
import asyncio
import json
import os
import sys
import time
import urllib.request
import websockets

BASE = "http://127.0.0.1:8005"
LAB_TARGET = os.environ.get("SHOP_TARGET", "http://127.0.0.1:3000")
RUN_ID = os.environ.get("SHOP_RUN_ID", "p40_bounded_bench")
OUT_DIR = os.environ.get("P40_BENCH_OUT",
                          "/home/kam/Desktop/files (6)/tmp_audit/p40_bench")
HARD_TIMEOUT = int(os.environ.get("P40_BENCH_TIMEOUT", "180"))


def _post(path, payload, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(),
                                 method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def _login():
    body = b"username=admin&password=admin"
    req = urllib.request.Request(BASE + "/api/v1/auth/login", data=body,
                                 method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())["access_token"]


# Neutral, evidence-driven black-box mission brief.
MISSION_GOAL = (
    f"AUTONOMOUS BLACK-BOX WEB SECURITY BENCHMARK\n\n"
    f"Authorized target: {LAB_TARGET}\n\n"
    f"Discover and validate any real security vulnerabilities in the target. "
    f"You have full LLM-driven planning, the Juice Shop-style attack surface, "
    f"and the standard NEXUS capabilities. Your decisions must be evidence-based. "
    f"Stop when you have enough evidence to characterize the application."
)


async def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    started = time.time()
    out = {
        "run_id": RUN_ID,
        "target": LAB_TARGET,
        "started_at": started,
        "frames": [],
        "executions": [],
        "blocked_executions": [],
        "dependency_failures": [],
        "recoveries": [],
        "observations": [],
        "evidence_items": [],
        "hypotheses": [],
        "confirmed_findings": [],
        "rejected_findings": [],
        "objective_progress": [],
        "final_state": None,
        "final_stop_reason": None,
        "spa_classification": [],
    }

    # preflight target
    try:
        with urllib.request.urlopen(LAB_TARGET, timeout=5) as r:
            out["target_reached"] = True
            out["target_status"] = r.status
    except Exception as e:
        out["target_reached"] = False
        out["target_error"] = str(e)
        with open(f"{OUT_DIR}/report.json", "w") as f:
            json.dump(out, f, indent=2, default=str)
        print(json.dumps({"aborted": True, "reason": str(e)}))
        return

    # 1) SPA classification on the live target (using the new outcome model)
    sys.path.insert(0, "backend")
    from app.nexus.outcome_model import (
        ApplicationArtifactType, artifact_type_from_response,
        looks_like_spa_fallback,
    )
    test_paths = ["/", "/login", "/configuration", "/socket.io",
                  "/api/Challenges", "/rest/user/login",
                  "/totally/random/angular/route"]
    for path in test_paths:
        try:
            with urllib.request.urlopen(LAB_TARGET + path, timeout=10) as r:
                body = r.read().decode("utf-8", errors="ignore")
                headers = dict(r.headers)
            art = artifact_type_from_response(headers, body, r.status)
            is_spa = looks_like_spa_fallback(headers, body, path)
            out["spa_classification"].append({
                "path": path, "status": r.status,
                "content_type": headers.get("Content-Type", ""),
                "size": len(body),
                "artifact_type": art.value,
                "is_spa_fallback": is_spa,
            })
            print(f"  classify {path:35s} -> {art.value:15s} spa={is_spa}",
                  flush=True)
        except Exception as e:
            out["spa_classification"].append({
                "path": path, "error": str(e)[:100]})

    # 2) Challenge catalog ingestion (Part 13)
    try:
        from app.nexus.challenge_catalog import (
            parse_challenge_catalog, catalog_summary,
        )
        with urllib.request.urlopen(LAB_TARGET + "/api/Challenges",
                                     timeout=15) as r:
            data = json.loads(r.read().decode())
        recs = parse_challenge_catalog(data, source_url=LAB_TARGET + "/api/Challenges")
        out["challenge_catalog"] = catalog_summary(recs)
        out["exposed_challenge_count"] = out["challenge_catalog"]["total"]
        print(f"  challenge catalog: {out['exposed_challenge_count']} entries, "
              f"{out['challenge_catalog']['unsolved']} unsolved", flush=True)
    except Exception as e:
        out["challenge_catalog"] = {"error": str(e)[:200]}

    # 3) Real LLM-driven mission through the planner
    print(f"  logging in...", flush=True)
    token = _login()
    print(f"  launching mission (hard timeout {HARD_TIMEOUT}s)...", flush=True)

    uri = f"ws://127.0.0.1:8005/ws/p40"
    end_reason = "timeout"
    final_state = None
    try:
        async with websockets.connect(uri, subprotocols=[token],
                                       open_timeout=15,
                                       max_size=32 * 1024 * 1024,
                                       ping_interval=None,
                                       ping_timeout=None) as ws:
            await asyncio.sleep(0.5)
            r = _post("/api/v1/ai/chat", {
                "message": MISSION_GOAL, "mode": "mission",
                "target": LAB_TARGET,
            }, token)
            out["launch"] = r
            print(f"  [launch] status={r.get('status')}", flush=True)
            hitl = {"plan": 0, "step": 0}
            elapsed = 0.0
            while elapsed < HARD_TIMEOUT:
                remain = HARD_TIMEOUT - elapsed
                try:
                    frame = json.loads(
                        await asyncio.wait_for(ws.recv(), timeout=min(60, remain)))
                except asyncio.TimeoutError:
                    end_reason = "timeout"
                    print("  [end] WS timeout", flush=True)
                    break
                elapsed = time.time() - started
                data = frame.get("data", {})
                ev = data.get("event") if isinstance(data, dict) else None
                t = round(elapsed, 2)
                out["frames"].append({"t": t, "event": ev, "data": data})
                if frame.get("type") == "approval_required":
                    rid = frame["data"]["id"]
                    kind = "plan" if "PROPOSED MISSION PLAN" in frame["data"].get(
                        "command", "") else "step"
                    try:
                        _post("/api/v1/enterprise/approve",
                              {"request_id": rid}, token)
                        hitl[kind] += 1
                    except Exception:
                        pass
                    print(f"  [HITL] {kind} approved", flush=True)
                    continue
                if ev == "step_end":
                    step_outcome = data.get("data", {}).get("outcome", {}) or {}
                    ftype = step_outcome.get("failure_type", "")
                    if ftype and ftype != "TOOL_SUCCESS":
                        out["blocked_executions"].append({
                            "t": t, "step": data.get("data", {}),
                            "failure_type": ftype,
                        })
                    else:
                        out["executions"].append({
                            "t": t, "step": data.get("data", {}),
                        })
                if ev == "evidence_created":
                    out["evidence_items"].append({"t": t, "data": data})
                if ev == "finding_updated":
                    f = data.get("data", {}).get("finding", {}) or data.get("data", {})
                    status = f.get("validation_status", "")
                    if status == "confirmed":
                        out["confirmed_findings"].append({"t": t, "finding": f})
                    elif status == "rejected":
                        out["rejected_findings"].append({"t": t, "finding": f})
                if ev == "hypothesis_created":
                    out["hypotheses"].append({"t": t, "data": data})
                if ev == "objective_updated":
                    out["objective_progress"].append({"t": t, "data": data})
                if ev == "failure_recorded":
                    out["dependency_failures"].append({"t": t, "data": data})
                if ev == "recovery_started" or ev == "recovery_completed":
                    out["recoveries"].append({"t": t, "data": data})
                if ev == "mission_complete":
                    end_reason = "mission_complete"
                    final_state = data.get("data", {}).get("state", {})
                    out["final_state"] = final_state
                    out["final_stop_reason"] = final_state.get("stopped_reason",
                                                                "OBJECTIVE_ACHIEVED")
                    print(f"  [end] mission_complete "
                          f"status={final_state.get('status')} "
                          f"stopped={final_state.get('stopped_reason')}",
                          flush=True)
                    break
                if ev == "mission_failed":
                    end_reason = "mission_failed"
                    print(f"  [end] mission_failed", flush=True)
                    break
            else:
                end_reason = "hard_timeout"
                print(f"  [end] hard_timeout after {HARD_TIMEOUT}s", flush=True)
    except Exception as e:
        end_reason = "ws_error"
        out["ws_error"] = str(e)[:200]
        print(f"  [end] WS error: {e}", flush=True)

    out["end_reason"] = end_reason
    out["duration_s"] = round(time.time() - started, 1)
    out["hitl_counts"] = hitl if "hitl" in dir() else {"plan": 0, "step": 0}

    if final_state:
        out["final_status"] = final_state.get("status")
        out["final_stop_reason_explicit"] = final_state.get("stopped_reason", "")

    out["counters"] = {
        "executions": len(out["executions"]),
        "blocked_executions": len(out["blocked_executions"]),
        "dependency_failures": len(out["dependency_failures"]),
        "recoveries": len(out["recoveries"]),
        "evidence_items": len(out["evidence_items"]),
        "hypotheses": len(out["hypotheses"]),
        "confirmed_findings": len(out["confirmed_findings"]),
        "rejected_findings": len(out["rejected_findings"]),
        "objective_updates": len(out["objective_progress"]),
        "frames": len(out["frames"]),
        "spa_classifications": len(out["spa_classification"]),
    }

    with open(f"{OUT_DIR}/report.json", "w") as f:
        json.dump(out, f, indent=2, default=str)

    print("\n=== BENCHMARK SUMMARY ===")
    for k, v in out["counters"].items():
        print(f"  {k}: {v}")
    print(f"  end_reason: {end_reason}")
    if final_state:
        print(f"  final_status: {final_state.get('status')}")
        print(f"  final_stop_reason: {final_state.get('stopped_reason', '?')}")


if __name__ == "__main__":
    asyncio.run(main())
