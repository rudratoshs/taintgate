# Open AI-Firewall (`openfw`)

A free, self-hosted AI gateway with guardrails, governance, audit, and tool-call
authorization — the open-source answer to the AIFW feature set. Every feature is
a **self-contained module** that depends only on the shared `openfw.core`
contract, so features are built, tested, and deployed independently.

See [OPEN-AI-FIREWALL-BLUEPRINT.md](OPEN-AI-FIREWALL-BLUEPRINT.md) for the full
rationale, the AIFW mapping, and the honest list of what is and isn't free.

## Status

Phases 0–3 of the blueprint are **built and tested end-to-end** with
credential-free components. **171 passed, 4 skipped** (the 4 skips are optional
ML adapters that activate when you install their deps).

Every feature ships a **credential-free default** (heuristics / regex /
pure-Python / SQLite / fakeredis) that is fully tested offline, plus an optional
**real adapter** (transformer / Presidio / Detoxify / embeddings / Redis) behind
a lazy import — so nothing requires a provider key or a gated model to run or
test.

## The pipeline

```
auth -> risk gate -> INBOUND guards -> cache -> route(backend)
     -> OUTBOUND guards -> audit
```

Fail-closed is enforced in ONE place (`openfw/pipeline.py`): a guard that
raises, times out, or returns a malformed verdict is treated as BLOCK and never
forwarded un-inspected.

## Features

| Module | What it does | Credential-free default | Optional real adapter |
|---|---|---|---|
| `core` | Shared types, `Guard` interface, registry | — | — |
| `pipeline` | Fail-closed guard orchestration | ✅ | — |
| `guards/injection` | Prompt-injection / jailbreak detection | heuristic signals | `protectai/deberta-v3-base-prompt-injection-v2` (ungated) |
| `guards/pii` | PII detect + mask | Luhn-validated regex | Microsoft Presidio |
| `guards/toxicity` | Toxicity / content safety | de-obfuscating lexicon | Detoxify / Llama Guard |
| `guards/intent` | Semantic intent vs NL policy (prototype) | pure-Python TF-IDF cosine | `sentence-transformers` embeddings |
| `govern/cache` | Exact + semantic completion cache | in-memory, tenant-isolated | Redis |
| `govern/risk` | Rolling-window risk + auto-block | in-memory, injectable clock | Redis |
| `audit` | Append-only, metadata-only audit log | SQLite (stdlib) | — |
| `tools/authz` | Tool-call authorization at the tool boundary | fail-closed + provenance escalation | MCP / agent-framework adapters (todo) |
| `gateway` | Composes all of the above | ✅ (mock backend) | LiteLLM backend (todo) |

### Design guarantees that are *tested*, not just configured

- **Fail-closed**: guard exception / malformed return ⇒ BLOCK (`test_pipeline`).
- **Cache never pre-approves**: every `CacheHit.inspected == False`; a cache hit
  still runs outbound inspection (`test_gateway::test_cache_hit_is_reinspected…`).
- **Tenant isolation**: cache keys are partitioned by tenant/model/identity; no
  cross-tenant hits (`test_cache`, `test_gateway::test_tenant_isolation…`).
- **Zero body retention**: the audit log has no body column and raises on any
  attempt to pass prompt/response text (`test_audit`).
- **Provenance escalation**: a side-effecting tool call with an untrusted-tainted
  decisive arg escalates to ASK/DENY even when value constraints pass
  (`test_authz`).
- **No input mutation**: guards and the gateway never mutate the incoming request.

## Quickstart

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv -e ".[dev]"
.venv/bin/python -m pytest -q          # 171 passed, 4 skipped
```

### Minimal gateway

```python
from openfw.gateway import FirewallGateway, MockBackend
from openfw.guards.injection.heuristic import HeuristicInjectionGuard
from openfw.guards.pii.guard import RegexPIIGuard
from openfw.audit import AuditLog

gw = FirewallGateway(
    MockBackend("hello from the model"),       # swap for a LiteLLM backend
    inbound_guards=[HeuristicInjectionGuard(), RegexPIIGuard(policy="mask")],
    outbound_guards=[RegexPIIGuard(policy="mask")],
    audit=AuditLog("audit.db"),
)
result = gw.handle(request)   # a GuardRequest
# result.action -> ALLOW / MASK / BLOCK ; result.response ; result.reason
```

## Enabling the real adapters

Each is optional and installs only what it needs:

```bash
uv pip install --python .venv -e ".[injection]"   # transformers + torch
uv pip install --python .venv -e ".[pii]"         # presidio + spacy
uv pip install --python .venv -e ".[toxicity]"    # detoxify + torch
uv pip install --python .venv -e ".[intent]"      # sentence-transformers
uv pip install --python .venv -e ".[cache]"       # redis
uv pip install --python .venv -e ".[gateway]"     # litellm
.venv/bin/python -m pytest -m heavy               # runs the adapter tests
```

Note: Prompt Guard 2 / Llama Guard weights are under the **Llama Community
License** (not OSI); LiteLLM has separately-licensed enterprise features;
Keycloak's SCIM is tech-preview. See the blueprint §6–§7.

## What's next (from the blueprint)

- LiteLLM backend adapter (real routing/failover/keys) — gateway Phase 0 live path.
- Keycloak auth + RBAC middleware (Phase 2).
- Next.js control-plane dashboard over the audit tables (Phase 5).
- MCP-proxy mode + provenance tagging for `tools/authz` (Phase 2/6).
- Pin LiteLLM to a patched release and prove fail-closed on streaming (§6).
