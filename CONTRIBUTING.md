# Contributing to ChainRadius

Thanks for helping map third-party supply-chain and Shadow-AI risk in the open!

## Easiest Ways to Contribute (No Rust Required)

All vendor fingerprints and Shadow-AI / OAuth scope rules live in declarative JSON files:

1. **Add a Third-Party Vendor (`catalog/vendors.json`):**
   - Add the vendor's `domains`, `txt_prefixes` (DNS verification records), and/or `spf_patterns`, along with `category`, `data_sensitivity` (`low` | `medium` | `high` | `critical`), and a concise `risk_note`.
   - Avoid adding bare consumer/social root domains (like `facebook.com`) that could false-positive on normal social links — prefer script/CDN/pixel hosts (`connect.facebook.net`).

2. **Add an AI App or OAuth Scope Rule (`catalog/ai_scopes.json`):**
   - Add new AI assistants, MCP bridges, or workflow automation tools under `ai_apps`.
   - Add Microsoft Graph or Google Workspace OAuth scopes under `scopes` with their risk tier and reachable asset description.

## Rust Code Contributions

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

### Hard Rules for Pull Requests
- **Read-only only:** Never add exploit payloads, active fuzzing, brute-forcing, or tenant mutations.
- **No secrets on `argv`:** All tokens and API keys must be read from environment variables.
- **Zero telemetry:** Never phone home or embed external CDNs inside HTML reports.
