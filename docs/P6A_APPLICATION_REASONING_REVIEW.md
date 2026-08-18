# P6-A — Application-Aware Reasoning Review

Why the planner failed to convert discovered web structure (`/profile?id=1`)
into a security hypothesis — and the smallest architecture that generalizes.

Date: 2026-08-15 · No production code modified.

---

## 1. Benchmark evidence (from `docs/POST_P5C_IDOR_CTF_BENCHMARK.md` + trace)

The P6 IDOR run (`tmp_audit/post_p5c_idor/trace.jsonl`) shows, with timestamps:

| t (s) | event | fact |
|---|---|---|
| 35.2 | `local_http_fetch http://127.0.0.1:8080` (homepage) | response contains `<a href="/profile?id=1">My Profile</a>` and `user id: 1` |
| 37.1 | observer/extractor findings | e9 `authentication verified: user 'alice' (id: 1) is currently logged in`; **e10 `endpoint '/profile?id=1' found in local_http_fetch output`**; e8 `detected sensitive administrative endpoint: /admin` |
| 40.0 | next step | `local_http_fetch …/admin` (403) |
| 45.2 | validation | deterministic SQLi POST against `/admin` |
| 80–105 | budget burn | ffuf/dirsearch/dirb/feroxbuster/wfuzz/dirbuster/katana on `/admin/FUZZ` (missing wordlist) + hydra/medusa/ncrack/john/hashcat |
| — | **`/profile` fetched** | **never** |

Final: `incomplete / objective_not_met`, 0 confirmed vulnerabilities, 0 false
positives, platform truthful, HITL plan×1 + step×14.

**The decisive fact: the system itself captured `/profile?id=1` (e10) and the
principal (e9) into evidence — then the deterministic candidate generator
threw them away.**

## 2. Root cause analysis

The failure is NOT primarily an LLM reasoning failure. The evidence trail:

1. `extract_endpoint_facts()` (deterministic, `validation.py:110-135`) parsed
   the homepage HTML's `href="/profile?id=1"` and produced e10 — the endpoint
   WAS discovered deterministically.
2. `_candidate_from_item()` (`validation.py:414`) looks for the path with
   `_ENDPOINT_RE` — a **hardcoded keyword whitelist**:
   `login|admin|hidden|api|register|upload|dashboard|config|backup|internal|robots\.txt|secret`.
   `/profile?id=1` matches none → `path = None`.
3. `_category_of(text, None)` (`validation.py:381`) then has no SQL, no path,
   no vuln keyword → returns `""` → **no candidate is created for /profile**.
4. Meanwhile `/admin` matches the whitelist → `web_authentication` candidate
   (base 0.45) → 403 reinforces (0.55) → becomes the top candidate.
5. The reflection prompt (`planner.py:989-1004`) then prints
   `POTENTIAL FINDINGS (validate these with approved capability classes only)`
   + `candidate_render()` and says "prioritize validating the potential
   findings above broad reconnaissance" — the model faithfully validated the
   only candidate it was given: /admin.

**Root cause: the deterministic hypothesis layer uses a keyword whitelist
instead of application structure. Paths that carry object identifiers /
parameters (/profile?id=1) are structurally invisible to candidate generation,
even when they are already in evidence.**

Secondary contributor: once /admin became the candidate, the P4-C.2
validation-probe machinery (`cheap_validation_probe` / `next_validation_step`)
deterministically aimed `local_http_fetch` at /admin — the deterministic
steering reinforced the wrong target, and the 403 decoy consumed the budget.

## 3. Current application-fact representation

`EvidenceItem` (`models.py`) fields: `id, source_tool, target, observation,
normalized_fact, timestamp, confidence, references, sources`. All facts are
**free text**. There is:

- no endpoint field (method/path),
- no parameter list (name/value),
- no object-identifier concept,
- no principal/user-identity field,
- no link/form structure,
- no response-behavior field beyond whatever the observer wording captured.

The observer (`observer.py`) and the deterministic `extract_endpoint_facts`
both produce flat strings; `normalize_fact` lowercases and strips them. The
information exists textually (e9/e10) but no code path can reason over it.

## 4. Current hypothesis generation

`generate_validation_candidates` → `_candidate_from_item`:

- path extraction: `_ENDPOINT_RE` keyword whitelist (see §2);
- category: `_category_of` — SQL keywords → sql_injection; path keyword
  (login/admin/auth/…) → web_authentication; generic vuln words →
  web_configuration; framework names → version_validation; **any other path →
  web_configuration** (but /profile never gets that far because the whitelist
  rejects it first);
- confidence: base (sql 0.55 / auth 0.45 / config 0.40 / version 0.35) + 0.1
  if "found/identified/discovered/…/200" + 0.15×(sources−1) + 0.1 for sql.

Only 5 candidate categories exist (sql_injection, web_authentication,
web_configuration, version_validation, service_exposure). There is no
authorization/object-access category and no mechanism to create one from a
parameterized path.

## 5. Current capability ranking

`get_capabilities(goal)` orders the tool block by
`(category ∈ matching_categories(goal), installed&allowed, alphabetical)` —
i.e. goal keywords + availability only. `estimated_next_step_cost(tool)` and
`tool_budget_check` exist but gate budget, they do not rank.

Ranking does NOT consider:
- newly discovered application facts / endpoints,
- current objective phase,
- candidate finding category (steering comes only via the separate
  POTENTIAL FINDINGS block),
- per-step cost vs remaining budget (only a hard refusal),
- prior failures beyond the failed-strategy/policy-denied memory blocks.

So once the candidate list is wrong, nothing downstream can recover: the tool
rank and the validation-probe insertion both follow the wrong candidate.

## 6. Why `/profile?id=1` was ignored — the exact chain

```
HTML href="/profile?id=1"          (target response, t=35.2)
  → extract_endpoint_facts()        e10 "endpoint '/profile?id=1' found …"  ✓ captured
  → EvidenceStore                   e9/e10 stored                          ✓ preserved
  → _candidate_from_item(e10)       _ENDPOINT_RE no match → path=None       ✗ dropped
  → _category_of("", None)          → "" → no PotentialFinding              ✗ invisible
  → candidate_render()              POTENTIAL FINDINGS lists only /admin    ✗ steering
  → model + probe machinery         validates /admin, never /profile        ✗ outcome
```

The model never chose to ignore /profile; it was never offered a /profile
candidate, and the evidence line "endpoint '/profile?id=1' found…" is one flat
string among ~20 in the prompt with no structural signal that `?id=1` is an
object reference worth testing.

## 7. Option A — prompt-only (more LLM rules)

Add reflection/observer rules such as "if you see a parameterized path, test
other ids". 

- Complexity: trivial (one prompt edit).
- Generalization: depends on the model honoring a generic instruction across
  classes; the P6 run shows the model already saw the fact text and still
  followed the candidate steering — a rule competes with the explicit
  "validate these potential findings" block and would likely lose.
- Model dependency: high — every fix is a new instruction, nondeterministic
  across models; the current prompt already has ~10 rules and the agent still
  drifted.
- Latency: none.
- Security: none (no boundary change).
- Benchmark impact: unmeasurable in one run; would need per-class prompt
  clauses (SQLi rule, IDOR rule, XSS rule… = whack-a-mole).

Assessment: treats a deterministic-pipeline defect as an LLM defect; no
evidence it would have changed the P6 outcome (the model had the fact, the
platform steered elsewhere).

## 8. Option B — deterministic structured "application facts" layer

Insert a small deterministic layer between tool output and evidence:

```
raw HTTP output (HTML/text)
  → APPLICATION FACT EXTRACTOR (deterministic, no LLM)
      EndpointFact      {method, path, status, from_link}
      ParameterFact     {name, value, semantic_type}
      ObjectReference   {path, param, current_id, principal}
      AuthenticationFact{principal, session_state}
      ResponseBehavior  {redirect/403/200/reflected}
  → structured facts stored alongside evidence (fact strings remain)
  → candidate generation consumes the STRUCTURE (not only keywords)
  → reflection sees a compact structured block + generated candidates
```

Conceptual (not yet implemented) fact types:
- `EndpointFact`: `GET /profile` (discovered via link from `/`)
- `ParameterFact`: `name=id, value=1, semantic_type=object_identifier` (numeric
  query parameter)
- `FormFact`: `<form action=/login method=POST>` (fields)
- `ObjectReferenceFact`: `/profile?id=<n>` — parameterized object access
- `AuthenticationStateFact`: principal=alice, object_id=1
- `ResponseBehaviorFact`: `/admin → 403`, `/profile?id=1 → 200`

Semantic-type inference (no "IDOR" hardcoding):
- numeric/sequential query parameter → object-reference; candidate classes:
  authorization-access / parameter manipulation
- user-controllable numeric param + principal context → authorization candidate
- numeric param → also injection candidate
- `session`/`cookie` words → authentication/session candidate
- `../` or filename params → traversal candidate
- upload form → upload candidate
- reflected echo → XSS candidate

Candidate generation then keys on structure, not a path keyword whitelist, and
the P4-C.2 probe machinery can deterministically generate
`local_http_fetch http://host/profile?id=2` for the authorization candidate.

- Complexity: moderate (one new module + candidate-generator change); no new
  agents/tools/browser automation.
- Generalization: one extractor serves SQLi, IDOR, auth, config, XSS, LFI —
  class-agnostic structure → hypothesis mapping.
- Model dependency: low — extraction is deterministic; the LLM only consumes
  a clearer block.
- Latency: negligible (regex/HTML parsing, no LLM call).
- Security: zero boundary change — facts are derived from UNTRUSTED tool
  output, are never proof by themselves, and still flow through
  evidence → synthesis → proof-grade confirmation unchanged.
- Benchmark impact: directly testable against the existing Target-C IDOR
  benchmark + the future matrix (§10/§13).

## 9. Comparison

| Dimension | Option A (prompt rules) | Option B (structured facts) |
|---|---|---|
| Fixes the observed mechanism (whitelist drop) | No | Yes |
| Complexity | trivial | moderate |
| Generalization across vuln classes | per-class prompts | one structural layer |
| Model dependency | high (must obey new rule) | low (deterministic extraction) |
| Latency | none | negligible |
| Determinism / testability | low | high (pure functions) |
| Security impact | none | none (untrusted-fact → evidence only) |
| Benchmark impact | unproven | measurable vs Target-C + matrix |
| Risk | over-prompting, model drift | over-generalization (needs scoping) |

Evidence favors B: the facts were already captured and the failure is purely
in the deterministic candidate layer; a prompt rule would have competed with
explicit steering the model already obeyed.

## 10. Recommended minimal architecture

Keep the current execution boundary, evidence store, synthesis, proof gate,
and objective gate **unchanged**. Add:

1. **`app/nexus/application_facts.py` (new, deterministic)** — parse fetched
   HTML/text for endpoints (method/path/status), links, forms, query params
   (name/value/type), principal/session hints, and response behavior. Pure,
   unit-testable, no LLM.
2. **Evidence enrichment** — store structured facts alongside the existing
   string evidence (facts remain the canonical strings; structure is an
   auxiliary index keyed by evidence id).
3. **Candidate generation from structure** — extend `_candidate_from_item` /
   `_category_of` so parameterized object endpoints produce a
   `web_authorization`-style candidate (or reuse web_authentication with a
   clear target URL) instead of being dropped by the whitelist; keep the
   existing 5 categories or add one authorization category with its own
   approved capability classes (local_http_fetch only — no new tools).
4. **Structured block in the reflection prompt** — a compact
   `<application-facts>` block (endpoints + params + principal) plus the
   generated candidates, replacing reliance on flat evidence strings.
5. **Decoy dampening** — a counter: a candidate whose target repeatedly
   returns 403/404/405 across distinct tools is de-prioritized so the budget
   pivots back to unexplored discovered surfaces.

Explicitly NOT included: no new agent, no new tools, no browser automation, no
exec_gate/TOOL_SPECS/RiskClass/HITL change, no change to confirmation/proof
rules.

## 11. Expected generalization

| Class | Structure that triggers it | Hypothesis produced |
|---|---|---|
| IDOR/BOLA | numeric query param + principal + link | authorization / object-access candidate |
| SQLi | numeric/string param + echo behavior | injection candidate (existing path) |
| Auth | login form / session cookie | authentication candidate (existing path) |
| Web config | admin/backup/… paths + 403/404 | configuration candidate (existing path) |
| XSS | parameter reflected unescaped | reflected-content candidate |
| LFI | `../`, filename params | traversal candidate |

One extractor, one mapping table — the same facts serve every class.

## 12. Security impact

None. The layer reads untrusted tool output and writes evidence/candidates
that still pass through the unchanged proof-grade confirmation gate and
objective gate. Candidates remain hypotheses; execution still requires
CommandProposal → exec_gate → RiskClass → HITL. The structured facts are
never a trust source for confirmation (P5c rule: deterministic proof-grade
facts only).

## 13. Test plan

Unit (mocked):
- extractor: endpoint/link/form/param/principal extraction from HTML fixtures;
  semantic-type inference (numeric id, session cookie, traversal tokens);
- candidate generation: `/profile?id=1` + principal → authorization candidate
  (regression for the P6 failure); `/admin` 403 still ranked but decoy-dampened;
- prompt block renders without leaking untrusted output as trusted text.

Integration (mocked mission):
- P4-C Target-B path still confirms SQLi (flag proof);
- decoy-dampening: repeated 403 candidate de-prioritized, budget pivots.

Live regression:
- re-run **Target-C IDOR benchmark unchanged** — success = agent reaches
  `/profile?id=2` and captures the flag; at minimum `/profile` is fetched and
  an object-access validation is attempted.

Future benchmark matrix (no code yet): SQLi / IDOR / Auth / Web-config / XSS,
measuring hypothesis time, appropriate-validation rate, irrelevant-tool ratio,
validation rate, confirmed findings, false positives, time to confirmation.

## 14. Test database isolation issue

`backend/tests/conftest.py` (read-only inspection):

```python
@pytest.fixture(autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)   # setup
    yield
    Base.metadata.drop_all(bind=engine)     # teardown
```

`engine` is the REAL app engine (`DATABASE_URL=sqlite:///…/cyberai.db` from
the root `.env`). Because the fixture is **autouse**, EVERY test — including
tests that never touch the DB — runs `drop_all` on the production database at
teardown. Observed live: the P6 baseline full-suite run emptied `cyberai.db`
(login → HTTP 500 until the server was restarted with `DEFAULT_ADMIN_PASSWORD`
to re-seed). This is a real hazard: any full-suite run destroys the working
database, and the P5b-era suite runs only survived because the server recreated
tables at its next restart.

Safest maintenance fix (recommended, in order):
1. **Test-only SQLite database** — in `conftest.py`, before importing
   `app.main`, point the engine at a disposable file (e.g.
   `sqlite:////tmp/hexstrike_test.db` or a `tmp_path` per session), so
   create/drop_all operate only on the test DB. Minimal change, zero risk to
   production data, keeps autouse behavior.
2. (Alternative) **Transaction rollback** — keep one engine/connection and
   wrap each test in a transaction rolled back at teardown (faster, but
   requires every test to use the same session factory — higher refactor risk).
3. (Alternative) **Scope the fixture** — make it non-autouse and request it
   only in DB-dependent tests; risk: silently missing fixtures on tests that
   implicitly relied on the autouse DB.

Do NOT modify until authorized; this report only documents it.

## 15. Implementation decision

**IMPLEMENTATION JUSTIFIED** — Option B, minimal scope:

The P6 failure is a deterministic pipeline defect (keyword-whitelist candidate
generation dropping a parameterized object endpoint that was already in
evidence), not an LLM defect; prompt-only changes (Option A) have no evidence
they would alter the outcome and add per-class model-dependency. The
structured-application-facts layer is a small, deterministic, security-neutral
addition that directly fixes the observed mechanism, generalizes across
vulnerability classes, and is testable against the existing Target-C benchmark
before any live re-run.

Scope of the implementation (when authorized): `application_facts.py` +
candidate-generation enrichment + reflection `<application-facts>` block +
decoy dampening + unit/integration tests + unchanged Target-C benchmark as the
regression. No agents, no tools, no browser automation, no exec_gate changes.
