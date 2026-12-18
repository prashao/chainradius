# ChainRadius

[![CI](https://github.com/prashao/chainradius/actions/workflows/ci.yml/badge.svg)](https://github.com/prashao/chainradius/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/prashao/chainradius)](https://github.com/prashao/chainradius/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Map every third-party vendor, frontend script, DNS tether, and Shadow-AI OAuth agent attached to your organisation — and see your exact blast radius in 15 seconds.**

Built in Rust as a single, read-only, zero-telemetry static binary (~2.5 MB).

![ChainRadius Interactive Blast-Radius Graph](docs/screenshot.png)

---

## Install (No Rust Required)

Download a prebuilt static binary from [**Releases**](https://github.com/prashao/chainradius/releases/latest):

```bash
# Linux (x86_64)
curl -fsSL https://github.com/prashao/chainradius/releases/latest/download/chainradius-linux-x86_64.tar.gz | tar -xz
./chainradius demo --html blast-radius.html

# macOS (Apple Silicon)
curl -fsSL https://github.com/prashao/chainradius/releases/latest/download/chainradius-macos-arm64.tar.gz | tar -xz
./chainradius demo --html blast-radius.html

# macOS (Intel)
curl -fsSL https://github.com/prashao/chainradius/releases/latest/download/chainradius-macos-x86_64.tar.gz | tar -xz
./chainradius demo --html blast-radius.html
```

Windows (`x86_64`) zip binaries and `checksums.txt` are also attached on the [Releases page](https://github.com/prashao/chainradius/releases/latest). Or build from source with Rust: `cargo install --git https://github.com/prashao/chainradius`.

---

## Why ChainRadius?

Most modern data breaches do not start with a Hollywood zero-day on your core server — they start with a **third-party tether**:
- A compromised review, booking, loyalty, checkout, or analytics widget executing unsigned JavaScript in your customer DOM
- An exposed third-party BI/analytics subdomain (`metabase.*`, `loyalty.*`, `booking.*`) connected to production customer data
- A Shadow-AI app or workflow agent (`n8n`, `Copilot Studio`, `Fireflies`, `ChatGPT`, custom MCP bridge) holding tenant-wide `Mail.ReadWrite` or `Files.ReadWrite.All` OAuth consent

Traditional GRC questionnaire tools miss technical sprawl, and point tools only look at one slice. **ChainRadius unifies your external web/DNS vendor footprint and internal SaaS/Shadow-AI OAuth permissions into a single deterministic Blast-Radius Graph.**

---

## Quick Start (Try in 10 Seconds)

### 1. Run the zero-credentials demo + interactive HTML graph
```bash
chainradius demo --html blast-radius.html --json demo.json
```
Open `blast-radius.html` in any browser (100% offline, zero external CDNs) and click any vendor or AI agent node to **simulate a breach of that tether**.

### 2. Scan any public domain (static + optional live `--browser` runtime PCI-DSS 6.4.3 / 11.6.1)
```bash
# Fast static HTTP + DNS scan
chainradius scan example.com --subdomains --html example-blast.html --sarif example.sarif

# Runtime headless-browser scan via Chrome CDP (captures GTM/SPA-injected 4th-party scripts,
# SHA-384 script hashes, runtime POST/Fetch data sinks & payment/login page PCI-DSS 6.4.3/11.6.1 findings)
chainradius scan https://shop.example.com \
  --browser \
  --path / --path /login --path /checkout \
  --script-manifest pci-scripts.json \
  --json baseline.json \
  --html shop-blast.html

# Scanning your own WAF-protected origin with an allowlisted header
chainradius scan example.com --header "X-ChainRadius-Scan: my-ci-token" --html example.html
```
Checks:
- External `<script src>` tags missing Subresource Integrity (`integrity=`) or loaded over plaintext HTTP
- **`--browser` (Chrome CDP):** Dynamically injected GTM/SPA scripts, **4th-party injection chains** (`Google Tag Manager -> downstream vendor`), live **`sha384-...` content hashes**, runtime **`POST`/`Fetch`/`XHR`/`Beacon` data sinks**, and automatic **CRITICAL** escalation on detected payment/checkout & login pages (PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1)
- `Content-Security-Policy` trust boundaries & missing headers
- Unsandboxed cross-origin `<iframe>` embeds and third-party `<form action>` PII submission targets
- DNS `TXT` domain verification records (discovers verified SaaS & Shadow AI orgs like OpenAI, Anthropic, Slack, Atlassian, Notion)
- `SPF` third-party mail sender sprawl, `MX` providers, & `DMARC` enforcement
- Optional `--subdomains` probe for exposed third-party portals (`metabase.`, `loyalty.`, `booking.`, `tickets.`, `staging.`, etc.)

### 3. Audit internal SaaS & Shadow-AI OAuth grants (read-only)
```bash
# Offline JSON export (air-gapped / CI-friendly)
chainradius tenant --provider file --input examples/demo_grants.json --html tenant.html

# Live Microsoft Entra ID (read-only Graph API; token read from env var only)
export ENTRA_ACCESS_TOKEN="$(az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv)"
chainradius tenant --provider entra --tenant yourcompany.com.au --html entra.html

# Live Google Workspace Token Audit (read-only)
export GOOGLE_ACCESS_TOKEN="..."
chainradius tenant --provider google --tenant yourcompany.com.au --html gws.html
```

### 4. Continuous Drift & Script Tamper Detection in CI/CD (PCI-DSS 11.6.1)
```bash
chainradius diff baseline.json current.json --fail-on high
```
Fails the build (exit code `2`) when a **new** third-party vendor, script, or Shadow-AI permission raises risk above your threshold — **or when any runtime third-party script silently changes its SHA-384 content hash (`PCI-1161-TAMPER`)**.

Or drop it straight into GitHub Actions with SARIF upload:
```yaml
- uses: prashao/chainradius@v0.2.0
  with:
    domain: example.com
    browser: "true"
    baseline: security/baseline.json
    fail-on: high
```

### 5. Optional AI Breach-Scenario Briefing (Gemini / Vertex Gemini Titanium / Anthropic / Ollama)
```bash
# Google AI Studio (Gemini API)
export GEMINI_API_KEY="..."
chainradius analyze demo.json --provider gemini --model gemini-2.5-pro

# Google Cloud Vertex AI / Fairwind Beacon (enterprise OAuth path for Gemini Titanium)
export VERTEX_ACCESS_TOKEN="$(gcloud auth print-access-token)"
export VERTEX_PROJECT="your-gcp-project"
export VERTEX_LOCATION="australia-southeast1"
chainradius analyze demo.json --provider vertex --model gemini-titanium

# Native Anthropic Messages API (Claude)
export ANTHROPIC_API_KEY="sk-ant-..."
chainradius analyze demo.json --provider anthropic --model claude-sonnet-4-5

# Fully local via Ollama (or any OpenAI-compatible server: vLLM, OpenAI, OpenRouter, LiteLLM)
chainradius analyze demo.json --provider openai-compat --model llama3.1 --endpoint "http://127.0.0.1:11434/v1/chat/completions"
```

---

## Security & Privacy Guarantees

- **Read-only by construction:** ChainRadius only executes HTTP `GET` and DNS lookups. It never mutates tenants, modifies policies, or sends exploit payloads.
- **No secrets on argv:** Access tokens and API keys are read exclusively from environment variables.
- **Zero telemetry:** Nothing phones home. HTML reports contain zero external scripts or fonts.
- **Declarative, community-editable catalogs:** Vendor signatures (`catalog/vendors.json`) and AI/OAuth scope rules (`catalog/ai_scopes.json`) are embedded at build time and overridable with `--catalog-dir`.

---

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the technical architecture, read-only security guarantees, and declarative catalog contribution guide.

## License

Apache-2.0
