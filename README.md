# ChainRadius

**Map every third-party vendor, frontend script, DNS tether, and Shadow-AI OAuth agent attached to your organisation — and see your exact blast radius in 15 seconds.**

Built in Rust as a single, read-only, zero-telemetry static binary.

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
cargo run -- demo --html blast-radius.html --json demo.json
```
Open `blast-radius.html` in any browser (100% offline, zero external CDNs) and click any vendor or AI agent node to **simulate a breach of that tether**.

### 2. Scan any public domain (read-only, zero auth)
```bash
cargo run -- scan example.com --subdomains --html example-blast.html --sarif example.sarif

# Scanning your own WAF-protected origin with an allowlisted header
cargo run -- scan example.com --header "X-ChainRadius-Scan: my-ci-token" --html example.html
```
Checks:
- External `<script src>` tags missing Subresource Integrity (`integrity=`) or loaded over plaintext HTTP
- `Content-Security-Policy` trust boundaries & missing headers
- Unsandboxed cross-origin `<iframe>` embeds and third-party `<form action>` PII submission targets
- DNS `TXT` domain verification records (discovers verified SaaS & Shadow AI orgs like OpenAI, Anthropic, Slack, Atlassian, Notion)
- `SPF` third-party mail sender sprawl & `DMARC` enforcement
- Optional `--subdomains` probe for exposed third-party portals (`metabase.`, `loyalty.`, `booking.`, `tickets.`, `staging.`, etc.)

### 3. Audit internal SaaS & Shadow-AI OAuth grants (read-only)
```bash
# Offline JSON export (air-gapped / CI-friendly)
cargo run -- tenant --provider file --input examples/demo_grants.json --html tenant.html

# Live Microsoft Entra ID (read-only Graph API; token read from env var only)
export ENTRA_ACCESS_TOKEN="$(az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv)"
cargo run -- tenant --provider entra --tenant yourcompany.com.au --html entra.html

# Live Google Workspace Token Audit (read-only)
export GOOGLE_ACCESS_TOKEN="..."
cargo run -- tenant --provider google --tenant yourcompany.com.au --html gws.html
```

### 4. Continuous Drift Detection in CI/CD
```bash
cargo run -- diff baseline.json current.json --fail-on high
```
Fails the build (exit code `2`) only when a **new** third-party vendor, script, or Shadow-AI permission raises risk above your threshold.

### 5. Optional AI Breach-Scenario Briefing (Gemini / Vertex Gemini Titanium / Anthropic / Ollama)
```bash
# Google AI Studio (Gemini API)
export GEMINI_API_KEY="..."
cargo run -- analyze demo.json --provider gemini --model gemini-2.5-pro

# Google Cloud Vertex AI / Fairwind Beacon (enterprise OAuth path for Gemini Titanium)
export VERTEX_ACCESS_TOKEN="$(gcloud auth print-access-token)"
export VERTEX_PROJECT="your-gcp-project"
export VERTEX_LOCATION="australia-southeast1"
cargo run -- analyze demo.json --provider vertex --model gemini-titanium

# Native Anthropic Messages API (Claude)
export ANTHROPIC_API_KEY="sk-ant-..."
cargo run -- analyze demo.json --provider anthropic --model claude-sonnet-4-5

# Fully local via Ollama (or any OpenAI-compatible server: vLLM, OpenAI, OpenRouter, LiteLLM)
cargo run -- analyze demo.json --provider openai-compat --model llama3.1 --endpoint "http://127.0.0.1:11434/v1/chat/completions"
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
