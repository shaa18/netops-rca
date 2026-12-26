# NetOps RCA

A small, self-contained incident troubleshooting tool for synthetic enterprise network topologies. It combines deterministic L2/L3/policy checks, raw CLI output parsing, config-drift diffs, BM25 runbook lookup, optional LLM tool-calling, a guardrail verifier, and a simulated dry-run before anything goes to an operator for approval.

All topologies, IPs (RFC 1918 / RFC 5737), configs, and syslogs in this repo are synthetic. No confidential or live device data is used, and the tool never pushes commands to real infrastructure.

## Why it's built this way

Most "AI troubleshooting" demos either wrap `if/else` checks in a heavy agent framework or let an LLM guess IP addresses and CLI commands. This project splits the work cleanly:

1. **Deterministic diagnostics** inspect the topology snapshot, trace the shortest path (BFS), parse attached `show` outputs, and diff baseline vs. current configs.
2. **BM25 runbook search** pulls relevant sections from local markdown runbooks (`runbooks/`) without needing a vector database.
3. **Optional LLM tool-calling** (`openai`, `gemini`, or local `ollama` via plain `httpx`) investigates with those tools and writes a short summary. When no API key is set, it runs cleanly in offline mode.
4. **In-memory dry-run + guardrail verifier** clones the snapshot, applies candidate patches, re-runs diagnostics to catch side effects (for example, creating a missing VLAN that still has no router gateway), and rejects any unverified device, IP, or VLAN before showing the plan.
5. **SQLite audit log & human approval** saves every run, tool trace, and operator approve/reject decision.

## Dependencies

Intentionally minimal — five runtime packages, no LangChain/vector DB/frontend build step:

- `fastapi` + `uvicorn` (API and single-file dashboard)
- `pydantic` (schemas)
- `httpx` (optional LLM REST calls)
- `python-dotenv` (`.env` loading)

Graph traversal, BM25 ranking, config diffs (`difflib`), CLI parsing (`re`), persistence (`sqlite3`), and unit tests (`unittest`) all use the Python standard library.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env   # optional — leave LLM_PROVIDER=offline if you have no key
```

Start the dashboard and API:

```bash
python cli.py serve
# open http://127.0.0.1:8000
```

Or run from the terminal:

```bash
python cli.py diagnose --scenario multi_fault_outage
python cli.py eval --strict
python -m unittest discover -s tests -v
```

Or with Docker:

```bash
docker compose up --build
```

## Optional LLM mode

Edit `.env` to enable live tool-calling:

```env
# OpenAI
LLM_PROVIDER=openai
LLM_API_KEY=sk-...
LLM_MODEL=gpt-4o-mini

# Gemini
LLM_PROVIDER=gemini
LLM_API_KEY=...
LLM_MODEL=gemini-2.5-flash

# Local Ollama (no key needed)
LLM_PROVIDER=ollama
LLM_MODEL=llama3.1:8b
LLM_BASE_URL=http://localhost:11434/v1
```

If the LLM is unavailable or times out, the run logs a fallback entry in the trace and still returns a verified deterministic report.

## Evaluation results (offline mode)

Output from `python -m evals.run_eval --strict` across the 12 synthetic scenarios:

```text
Evaluation Results (12 scenarios)
----------------------------------------------------------------
[PASS] healthy_campus             4.0 ms
[PASS] trunk_missing_vlan         4.7 ms | dry-run=ok
[PASS] vlan_undefined             3.7 ms | dry-run=warn
[PASS] interface_down             3.5 ms | dry-run=ok
[PASS] subnet_mismatch            4.0 ms | dry-run=ok
[PASS] missing_gateway            3.8 ms | dry-run=warn
[PASS] encapsulation_mismatch     3.3 ms | dry-run=ok
[PASS] ospf_neighbor_down         3.7 ms | dry-run=ok
[PASS] bgp_session_down           3.4 ms | dry-run=ok
[PASS] acl_drop                   5.3 ms | dry-run=ok
[PASS] mtu_mismatch               3.5 ms | dry-run=ok
[PASS] multi_fault_outage         4.6 ms | dry-run=ok
----------------------------------------------------------------
Exact match: 12/12 | Precision: 1.00 | Recall: 1.00 | Verifier: 100% | Dry-run: 90% | Avg latency: 3.96 ms
```

`vlan_undefined` shows `dry-run=warn` intentionally: creating the missing VLAN resolves `vlan_undefined` and immediately flags the follow-on `missing_gateway` condition because the new VLAN still has no router IP.

## Layout

```text
app/
  agent.py         # Hybrid tool-calling loop + offline fallback
  api.py           # FastAPI routes + static UI
  config.py        # Env settings
  db.py            # SQLite audit trail & approvals
  llm.py           # httpx client for OpenAI / Ollama / Gemini
  models.py        # Pydantic schemas
  parsers.py       # IOS-style show output parsers & config diff
  remediation.py   # Advisory fixes, dry-run simulation, verifier
  runbooks.py      # Pure-Python BM25 search over markdown runbooks
  topology.py      # Multi-hop BFS path trace & L2/L3/policy checks
  static/index.html
runbooks/          # Short markdown troubleshooting guides
scenarios/         # 12 synthetic incident snapshots + manifest.json
evals/run_eval.py  # Scenario benchmark & CI gate
tests/test_all.py  # unittest / pytest suite
cli.py             # CLI entry point (diagnose, eval, serve)
```

## Honest limitations

- Snapshots do not model physical cabling, optics, or live host firewalls; those are listed explicitly under `unknowns`.
- CLI parsers cover the most common `show` commands (`ip interface brief`, `vlan brief`, `interfaces trunk`, `ip ospf neighbor`, `access-lists`) and are not a full IOS grammar.
- Dry-run simulation mutates an in-memory snapshot; it is not a replacement for lab testing or Batfish-style full forwarding simulation.
