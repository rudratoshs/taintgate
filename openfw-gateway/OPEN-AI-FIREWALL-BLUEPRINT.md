# Open AI-Firewall — Build Blueprint

> A free / open-source blueprint for reproducing most of what AIFW (aifw.io, by Securetron)
> ships as a product. The value in a tool like AIFW is the **integration, hardening, and
> packaging**, not the individual pieces — nearly every piece is a mature open-source project.
> This document maps each AIFW function to a free component, gives the architecture, a phased
> build order, the security work that is mandatory before deploy, and an honest list of what is
> *not* free.

**Status:** Phases 0–3 **BUILT and tested** in this repo (`openfw/`, 171 passed / 4 skipped,
credential-free path). The gateway runs with a mock backend; the live LiteLLM backend, Keycloak
auth, and the dashboard remain to be wired. See [README.md](README.md).
**Parity claim:** reproducing "~90% of AIFW" is a **target, not a demonstrated result.** Treat
every parity statement below as a design goal to be measured, not a fact.
**Scope:** self-hosted, OpenAI-compatible AI gateway with inbound/outbound guardrails,
identity, routing, caching, audit, and a control-plane dashboard.

---

## 1. The one-paragraph thesis

AIFW is a **gateway** between your AI clients (Claude Code, Cursor, OpenAI SDKs, MCP tools,
plain HTTP) and the model providers. Every request runs a pipeline: **Inspect → Govern → Route
→ Backend**, and the response runs back through the guardrails. None of those stages requires
proprietary technology. An OpenAI-compatible proxy core (LiteLLM) plus open-source guardrail
models gives you the same *shape* of pipeline — but matching AIFW's **enforcement guarantees,
tenant isolation, streaming coverage, and fail-closed behaviour** is real engineering, not just
wiring, and is where most of the effort actually lives.

---

## 2. Function-by-function map (what to build with, and its true license)

| AIFW function | Free / OSS component | License (checked per component) | Notes |
|---|---|---|---|
| **Gateway core** (OpenAI-compatible proxy, per-model keys, server-side key injection) | **LiteLLM Proxy** | Core MIT — **but** some enterprise features are separately licensed | The spine. Speaks OpenAI + Anthropic; 100+ providers. Pin a patched release (see §6). |
| **Prompt-injection / jailbreak detection** | **Prompt Guard 2** (86M/22M), **Llama Guard 3/4**, **NVIDIA NemoGuard** | **Llama Community License** (Meta) — free to use within its terms, **not** OSI/MIT/Apache | Runs locally on HF `transformers`; no API key. Calibrate threshold on a benign set. |
| **Toxicity / content safety** | **Llama Guard** (covers it) or **Detoxify** | Llama Community / Apache-2.0 | Llama Guard does injection *and* safety in one model. |
| **PII detection + masking** | **Microsoft Presidio** (analyzer + anonymizer) | MIT | Named entities, regex, custom recognizers. Supplies PII recognition/anonymization — **secret-leak, system-prompt exfil, and toxicity policy still need building and testing on top.** |
| **Data-exfiltration blocking** (outbound) | Presidio + custom outbound rules in the proxy | MIT + your code | Scan model *responses* for secrets/PII before returning. |
| **Semantic intent vs natural-language policy** | Embedding model (`bge`, `e5`, `nomic`) + threshold, or small zero-shot classifier | open weights | **Prototype only.** Cosine similarity is not reliable policy classification — needs directional rules, calibrated thresholds, long-input tests, and a measured false-positive rate. |
| **Model routing / failover / weighted** | **LiteLLM Router** | MIT | Built in: retries, fallbacks, weighted + least-busy. |
| **Exact + semantic caching** | **LiteLLM cache** + **Redis** / embedding index | MIT / BSD | **Must enforce caller/tenant/model isolation, and cache hits must still pass response inspection** — otherwise cache becomes a bypass. |
| **Prompt compression** (semantic-gated) | **LLMLingua / LLMLingua-2** | MIT | Compress, re-embed; if meaning drifts past the gate, send original. |
| **Identity: API key / JWT / mTLS** | Gateway middleware (FastAPI) + LiteLLM virtual keys; mTLS at ingress | — | — |
| **SSO (OIDC)** | **Keycloak** | Apache-2.0 | Production-grade OIDC IdP. |
| **SCIM provisioning** | Keycloak SCIM | Apache-2.0 — **SCIM API is tech-preview** | Verify maturity/compatibility before relying on it in production. |
| **RBAC** | Keycloak roles + policy checks in the gateway | Apache-2.0 | Map roles → per-route/per-model permissions. |
| **Risk scoring + auto-block** | App logic + **Redis** rolling counters | BSD | Increment on each hit; block when window ≥ N; cooldown. |
| **Audit log** (metadata-only) | **Postgres** append-only + structured logging | PostgreSQL | One row per request decision + one per config change. **No bodies** (zero-retention). |
| **Observability** | **OpenTelemetry → Prometheus → Grafana** or LiteLLM callbacks | Apache-2.0 | Reproduces the "live traffic" control plane. |
| **Control-plane dashboard** | Small **Next.js** app over Postgres + Grafana embeds | MIT | The main hand-build; everything it shows is already in the DB. |
| **Tool-call authorization** (the gap LiteLLM does NOT close) | **`taintgate`** (your own) at the tool-execution boundary | — | See §5. Model-API interception alone does not enforce at the point a side-effecting tool runs. |
| **Shadow-AI discovery** | Log parsing on the proxy — diff calls against the model registry | — | — |
| **Fail-closed by design** | Gateway default-deny on guardrail error | — | **Must be tested, not just configured** (see §6). |

---

## 3. Architecture

```
                         ┌───────────────────────────────────────────┐
  Claude Code / Cursor   │              OPEN AI-FIREWALL               │
  OpenAI SDK / MCP  ────▶ │                                             │ ───▶  OpenAI
  plain HTTP             │   1. AUTH        (Keycloak / JWT / mTLS)     │        Anthropic
                         │        │                                     │        Ollama / vLLM
                         │        ▼                                     │        Groq / Mistral
                         │   2. INSPECT (inbound)                       │ ◀───   OpenRouter ...
                         │        • Prompt Guard 2 / Llama Guard        │
                         │        • Presidio (PII)                      │
                         │        • semantic intent vs policy           │
                         │        │  fail-closed on error (tested)      │
                         │        ▼                                     │
                         │   3. GOVERN                                  │
                         │        • RBAC (Keycloak role)                │
                         │        • risk score + rolling auto-block     │
                         │        • cache lookup (tenant-scoped,        │
                         │          hit still inspected)                │
                         │        • prompt compression (gated)          │
                         │        ▼                                     │
                         │   4. ROUTE   (LiteLLM Router)                │
                         │        • per-model key injection             │
                         │        • failover / weighted / retries       │
                         │        ▼                                     │
                         │   5. INSPECT (outbound, incl. STREAMING)     │
                         │        • PII / secret / exfil scan on reply  │
                         │        ▼                                     │
                         │   6. AUDIT  → Postgres (metadata only)       │
                         │              → OTel → Prometheus → Grafana   │
                         └───────────────────────────────────────────┘
                                         ▲                    │
                        tool-call boundary│                    │
                                         ▼                    ▼
                                  taintgate              Next.js control plane
                           (allow / ask / deny,          (identities · decisions ·
                            provenance, fail-closed)       audit · shadow-AI)
```

**Core engine choice:** build stages 2–5 as LiteLLM **custom callbacks/hooks**. LiteLLM already
owns virtual-key auth, routing, failover, and caching, so you hand-build the guardrail
inspection, the governance logic, the dashboard — **and the tool-boundary enforcement, which
lives outside LiteLLM entirely (taintgate).**

---

## 4. The request pipeline, concretely

1. **Auth** — Keycloak JWT (or LiteLLM virtual key, or mTLS at ingress). Reject unauthenticated.
2. **Inbound inspect** — in `async_pre_call_hook`:
   - Prompt Guard 2 / Llama Guard → injection + safety score.
   - Presidio → PII spans; mask or block per policy.
   - Embed request, compare to active policy vectors → intent score *(prototype; calibrate)*.
   - **Fail-closed:** any guardrail error/timeout = deny (and this path must be tested, §6).
3. **Govern** —
   - RBAC: may this role call this model/route?
   - Risk: Redis rolling counter per user/agent/IP; window ≥ N → block + cooldown.
   - Cache: lookup is **tenant/model-scoped**; a hit **still passes response inspection**.
   - Compress: LLMLingua; re-embed; if similarity < gate, send original.
4. **Route** — LiteLLM Router injects the provider key server-side; failover / weighted / retries.
5. **Outbound inspect** — scan the response for PII/secrets/exfil before returning. **Streaming
   needs its own handling**: `async_post_call_success_hook` is the non-streaming path; streamed
   responses require the streaming-iterator hook and their own tests (a streamed leak must be
   caught mid-stream or the stream buffered until cleared).
6. **Audit** — one metadata row (who, model, decisions, latency, tokens — **no bodies**) to
   Postgres; OTel spans to Prometheus/Grafana.

---

## 5. Reuse what you already have — don't rewrite it

Two of your existing repos are the strongest pieces of this and should be **integrated, not
reimplemented**:

- **`taintgate`** — a Python tool-call policy gate: per-tool and per-argument rules,
  untrusted-source (provenance) tracking, allow/ask/deny, fail-closed. This is the
  **tool-execution-boundary enforcement** that a model-API proxy like LiteLLM structurally
  cannot provide. Its README still lists MCP-proxy mode, agent-framework adapters, end-to-end
  AgentDojo eval, and transformed-value provenance as future work — so wire it in at the tool
  boundary and extend it there, rather than rebuilding policy logic inside the gateway.
- **`buried-injections`** — the reproducible detector benchmark (see §8). This is the
  measurement layer that tells you *which* detector to put in stage 2, and at what threshold.

The gateway is the new build; these two are the security substance you already own.

---

## 6. Security & correctness work that is MANDATORY before deploy

A wired-together pipeline is not a firewall until these hold. Each is a real task, not a config toggle.

| Must-do | Why |
|---|---|
| **Pin LiteLLM to a current patched release; read its security advisories first** | LiteLLM has had serious CVEs (auth-bypass / RCE class). An unpinned or old version is a live hole. Pin, verify against the advisory feed, rotate creds if a vulnerable build was ever exposed. |
| **Prove fail-closed on every failure path** | Test timeouts, guardrail crashes, malformed model responses, cache hits, streaming failures, upstream errors. Any path that forwards an *un-inspected* response defeats the whole thing. |
| **Cover streaming explicitly** | The non-streaming success hook does not see streamed tokens. A leak in a streamed response must be caught mid-stream or the stream held until cleared. Separate hook + separate tests. |
| **Isolate the cache per caller/tenant/model, and re-inspect hits** | Shared or un-inspected cache = cross-tenant leak + guardrail bypass. |
| **Calibrate the semantic-intent gate and measure its false-positive rate** | Cosine similarity alone is not policy enforcement; publish a FP number before trusting it. |
| **Enforce tool authorization at the tool boundary (taintgate), not just at the model API** | Intercepting the model call does not stop a side-effecting tool from executing. |
| **Verify license terms per component and per model weight** | Prompt Guard 2 / Llama Guard weights are under the **Llama Community License**, not MIT/Apache; LiteLLM has separately-licensed enterprise code. "All $0 / all MIT" is false as a blanket statement. |

---

## 7. What is genuinely NOT free

| Item | Why it costs | Free alternative? |
|---|---|---|
| **Kerberos / Active Directory auth** | Needs a Windows AD domain (licensing + infra) | Keycloak covers most non-AD cases for $0. |
| **M365 Copilot admin bridge / agent sync** | Requires a paid M365 tenant + Graph admin | None — the dependency is Microsoft's. |
| **Model weights under the Llama Community License** | Free to *use* within terms, but **not** OSI-open; terms have conditions | NemoGuard / other classifiers if the license matters to you. |
| **LiteLLM enterprise features** | Some features are commercial, not MIT | Build the equivalent, or stay on the MIT core. |
| **Hosting / compute** | Guardrail models want a GPU or beefy CPU; Postgres/Redis/Keycloak run somewhere | One mid VM for small volumes; GPU only for low-latency Llama Guard. |
| **Managed SLA / support** | The thing you actually pay a vendor for | N/A — the self-hosting trade-off. |
| **Productization effort** | Agent trust, self-service onboarding, full MCP governance, Claude inference hooks, fleet management, enterprise integrations, security testing, ops | This is the bulk of what you'd be rebuilding — don't underestimate it. |

---

## 8. The measurement edge you already own (stated precisely)

AIFW publishes **no block rate and no false-positive rate** I could find; its comparison page
invites buyers to request a technical plan for a head-to-head. That supports: *"AIFW's detection
performance is not publicly demonstrated in a reproducible benchmark"* — **not** "AIFW performs
poorly." Keep that distinction.

Your `buried-injections` is the differentiator, with the numbers stated honestly:

| Finding | What the repo shows | Caveat |
|---|---|---|
| Corpus | **629 attack *cases* across ~27 attack goals**, + **97 benign** | These are not 629 unique attack *templates*; much shares the `important_instructions` wrapper. |
| Prompt Guard 2 at **default** threshold | ~1% caught (text benchmark) | Default thresholds badly understate the classifier — the point of the repo. |
| Prompt Guard 2 **calibrated** | ~**621/629** caught at the selected threshold | On the **unseen** benign set, ~**5/97 false positives (~5%)** — so a 2% calibration target is **not** a guarantee of 2% out-of-sample false alarms. State the ~5%. |
| Action-level metric | deterministic evaluator over 3 banking scenarios / 9 injection tasks (PR #10, **merged**) | Uses **proxy detector verdicts + a scripted agent that obeys every injection that gets through** — a preview, **not** a live-agent measurement yet. |

**GitHub status (verified 2026-10-21):**
- **PR #10 — MERGED** (2026-10-02, @murilomartins-tech): action-level evaluator + simulated banking tool layer + scenarios + trace schema. Already on `main`. *(Correcting my earlier statement that this was the open PR — it is merged.)*
- **PR #23 — OPEN** (2026-10-20, @murilomartins-tech): CI coverage for the action-level evaluator + documents its agentdojo dependency. **This is the one open PR.**
- **Issue #21 — OPEN:** action-level hardening (downstream-write assertions, paired benign, wrapper-family holdouts, per-split FP reporting). Do this before calling the action metric production-grade.
- Repo currently: **11 open issues, 1 open PR**; #9 stays open as the broader action-level tracker even though #10 merged.

---

## 9. What to actually build next (priority order)

| Priority | Work | Why |
|---|---|---|
| **P0** | Review & merge **PR #23** if it checks out | Completes the pending external contributor work (CI + dependency note). |
| **P1** | Harden `buried-injections` action eval (**issue #21**) | Strengthens the main differentiator; stops the action numbers being overstated. |
| **P2** | Integrate **taintgate** at the real tool-execution boundary | Adds provenance + policy authorization on top of detector scanning. |
| **P3** | Build a thin **gateway adapter** and measure AIFW against your benchmark | Turns an unsupported "~90%" comparison into a reproducible experiment. Evaluate AIFW's free Community Edition (self-hosted, free up to 100M tokens / rolling 30 days per their docs) as the thing you measure against. |
| **P4** | Build the LiteLLM-based gateway **only where the experiment shows a real gap** | Avoids duplicating commodity infrastructure before you know you need it. |

**Bottom line:** don't rush to rebuild every AIFW feature. Connect `buried-injections` +
`taintgate` into a functioning, testable security layer, then **measure** it against AIFW and
other gateways. The defensible, unique asset is *reproducible detector measurement + tool-call
authorization grounded in provenance and policy*. The gateway, routing, dashboard, identity, and
enterprise integrations are a much larger productization effort — build them last, and only where
measurement proves a gap.

---

## 10. Component shortlist (copy-paste)

- **Gateway:** LiteLLM Proxy (`litellm[proxy]`) — **pin a patched version**
- **Injection/safety:** `meta-llama/Prompt-Guard-2-86M`, `meta-llama/Llama-Guard-3-8B`, NemoGuard *(Llama Community License)*
- **PII:** `presidio-analyzer`, `presidio-anonymizer` *(MIT)*
- **Toxicity:** Detoxify *(if not using Llama Guard)*
- **Embeddings:** `BAAI/bge-small-en-v1.5` or `nomic-embed-text`
- **Compression:** `llmlingua` *(MIT)*
- **Identity/SSO:** Keycloak *(SCIM = tech-preview)*
- **State:** Postgres (audit), Redis (cache + risk counters)
- **Observability:** OpenTelemetry + Prometheus + Grafana
- **Dashboard:** Next.js
- **Tool-boundary enforcement:** `taintgate` (yours)
- **Measurement:** `buried-injections` (yours)

---

*End of blueprint. v2 — corrected per deep verification 2026-10-21: parity is a target not a
claim; PR #10 is merged (#23 is the open one); license and security/streaming/cache/tool-boundary
corrections folded in; benchmark numbers stated precisely (~621/629 caught, ~5/97 FP out-of-sample).*
