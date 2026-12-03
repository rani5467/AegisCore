# AegisCore live benchmark

Run the benchmark from the `backend` directory as a module:

```bash
python -m benchmarks.run_benchmark
```

Module execution is intentional: the runner imports the shared benchmark harness
and tests package using the backend project root. Direct execution of the file is
not a supported invocation.

Before it executes M1--M10, the runner verifies that `127.0.0.1:3000` is
reachable and identifies as OWASP Juice Shop, and that ground truth is present.
If a precondition fails, it writes `INVALID` / `NOT_RUN` records instead of
zero-valued effectiveness metrics.

For focused regression investigation, run a selected mission:

```bash
python -m benchmarks.run_benchmark --missions M1
```

This is diagnostic only; release comparison still requires the full M1--M10
suite.

## Multi-domain release benchmark

The Juice Shop suite measures web-assessment reasoning only.  The multi-domain
release gate prevents that result from being overgeneralized into a claim of
readiness for cloud, SOC, DFIR, Active Directory, or other workflows.

```bash
python -m benchmarks.run_multi_domain plan
python -m benchmarks.run_multi_domain evaluate results.json
```

`results.json` must contain a `results` array with one artifact per listed
domain.  Results are accepted only for an owned lab, CTF, staging environment,
or an explicitly authorized bug-bounty asset.  The evaluator does not launch
scans and returns `NOT_READY` until every domain meets its recall, precision,
false-positive, evidence, and authorization thresholds.

Start from `multi_domain_results.example.json`.  A partial file is expected to
return `NOT_READY`; it shows exactly which domains still need lab evidence.
