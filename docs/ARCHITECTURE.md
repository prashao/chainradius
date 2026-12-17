# ChainRadius Technical Architecture

## Overview

`chainradius` is a single-binary, read-only Rust CLI that maps an organisation's external web/DNS third-party supply chain and internal SaaS/Shadow-AI OAuth permissions into a unified directed **Blast-Radius Graph**.

```text
  External Web (HTTP GET)       External DNS (TXT/MX/DMARC)       Internal IdP (Entra / Google / File)
            \                               |                                  /
             \                              v                                 /
              +------------------>  Declarative Catalog  <-------------------+
                                  (vendors.json + ai_scopes.json)
                                            |
                                            v
                                  Blast-Radius Graph & Scoring
                               (Nodes, Edges, SHA-256 Audit Hash)
                                   /        |         |        \
                                  v         v         v         v
                             Terminal    Offline    SARIF    Optional BYO-LLM
                              Table       HTML      2.1.0    (Gemini / Vertex /
                                          Graph   (GitHub)    Anthropic / Ollama)
```

## Security & Safety Guarantees

1. **Read-only by construction:** Only performs standard HTTP `GET` requests and public DNS lookups. Never mutates tenant state, never sends exploit payloads, and never probes authenticated endpoints without explicit read-only tokens supplied via environment variables.
2. **No secrets on `argv`:** Tokens and API keys (`ENTRA_ACCESS_TOKEN`, `GOOGLE_ACCESS_TOKEN`, `GEMINI_API_KEY`, `VERTEX_ACCESS_TOKEN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) are read strictly from environment variables so they never leak into shell history or process listings.
3. **Bounded memory & network safety:** HTTP responses are capped at 4 MiB with strict per-request timeouts and limited redirect following; non-2xx WAF/error pages are skipped during HTML header auditing to prevent false positives.
4. **Zero telemetry & air-gap friendly:** Built with `rustls` (no OpenSSL runtime dependency). HTML reports are 100% self-contained with zero external CDN requests.
5. **Deterministic auditability:** Every finding receives a stable SHA-256 fingerprint (`rule_id | vendor | evidence`) for `chainradius diff` drift detection, and every report carries a `scan_audit_hash` in its governance envelope.

## Declarative Catalogs (Contributing Without Rust)

All vendor fingerprints and AI/OAuth risk tiers live in plain JSON:
- `catalog/vendors.json` — third-party script domains, DNS `TXT` domain verification prefixes, `SPF` include patterns, sensitivity tiers, and optional portal subdomain probes.
- `catalog/ai_scopes.json` — AI app/agent signatures, token-boundary keyword fallbacks, and OAuth scope risk tiers (`critical` / `high` / `medium` / `low`).

Catalogs are embedded at compile time and can be overridden at runtime with `--catalog-dir <path>`.

## Pluggable AI Briefing Layer (`src/ai.rs`)

Scanning, scoring, and CI diffing are 100% deterministic and require no LLM. `chainradius analyze <report.json>` sends only a redacted summary (scores, counts, audit hash, and top 15 finding metadata rows — never raw tokens or HTML) to one of four native provider protocols:
- `gemini` (Google AI Studio)
- `vertex` (Google Cloud Vertex AI Bearer OAuth — supports regional/global endpoints and vetted Fairwind Beacon models such as `gemini-titanium`)
- `anthropic` (Anthropic Messages API)
- `openai-compat` (Ollama, vLLM, OpenAI, OpenRouter, LiteLLM)
