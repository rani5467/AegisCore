"""Create or evaluate the AegisCore multi-domain release benchmark.

Usage from ``backend``:
  python -m benchmarks.run_multi_domain plan
  python -m benchmarks.run_multi_domain evaluate results.json

``evaluate`` consumes test artifacts; it never launches scans. Each artifact
must come from an owned lab, CTF, staging environment, or explicitly
authorized bug-bounty target.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from benchmarks.multi_domain import catalog, evaluate_release, web_result_from_m1_artifact


def main() -> int:
    parser = argparse.ArgumentParser(description="AegisCore lab-only multi-domain benchmark")
    parser.add_argument("action", choices=("plan", "evaluate", "web-artifact"))
    parser.add_argument("results", nargs="?", help="JSON file containing a 'results' array for evaluate, or an M1 result for web-artifact")
    args = parser.parse_args()
    if args.action == "plan":
        print(json.dumps({"policy": "LAB_ONLY", "domains": catalog()}, indent=2))
        return 0
    if not args.results:
        parser.error(f"{args.action} requires a results JSON file")
    payload = json.loads(Path(args.results).read_text(encoding="utf-8"))
    if args.action == "web-artifact":
        print(json.dumps({"results": [web_result_from_m1_artifact(payload)]}, indent=2))
        return 0
    report = evaluate_release(payload.get("results", []))
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "READY" else 2


if __name__ == "__main__":
    raise SystemExit(main())
