use crate::model::BlastRadiusReport;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProvider {
    /// Google AI Studio Gemini API (`GEMINI_API_KEY` via `x-goog-api-key`).
    Gemini,
    /// Google Cloud Vertex AI / Fairwind Beacon (`VERTEX_ACCESS_TOKEN` Bearer OAuth — enterprise path for Gemini Titanium).
    Vertex,
    /// Native Anthropic Messages API (`ANTHROPIC_API_KEY` via `x-api-key`).
    Anthropic,
    /// OpenAI-compatible chat completions endpoint (Ollama, vLLM, OpenAI, OpenRouter, LiteLLM).
    OpenAiCompat,
}

impl AiProvider {
    pub fn default_model(self) -> &'static str {
        match self {
            AiProvider::Gemini => "gemini-2.5-pro",
            AiProvider::Vertex => "gemini-2.5-pro",
            AiProvider::Anthropic => "claude-sonnet-4-5",
            AiProvider::OpenAiCompat => "llama3.1",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AiProvider::Gemini => "gemini",
            AiProvider::Vertex => "vertex",
            AiProvider::Anthropic => "anthropic",
            AiProvider::OpenAiCompat => "openai-compat",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AiAnalyzeConfig {
    pub provider: AiProvider,
    pub model: String,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiBriefing {
    pub provider: String,
    pub model: String,
    pub audit_hash: String,
    pub analysis_markdown: String,
}

pub fn build_redacted_prompt(report: &BlastRadiusReport) -> String {
    let mut top_findings = String::new();
    for f in report.findings.iter().take(15) {
        top_findings.push_str(&format!(
            "- [{}] {} | surface={} | vendor={} | category={} | impact={}\n",
            f.severity, f.title, f.surface, f.vendor, f.category, f.blast_radius_impact
        ));
    }

    format!(
        "You are a senior defensive cybersecurity architect analyzing a read-only supply-chain and Shadow-AI blast-radius scan.\n\
         Target: {}\n\
         Blast Radius Score: {}/100 (Grade {})\n\
         Total Third-Party Vendors/Portals: {} | Shadow AI Apps: {}\n\
         Counts: {} Critical, {} High, {} Medium, {} Low\n\
         Governance Audit Hash: {}\n\n\
         Top Findings:\n{}\n\
         Provide a concise, actionable Markdown briefing with:\n\
         1. **Top 3 Realistic Breach Scenarios** (chain the highest-risk vendor/AI tethers to concrete data exfiltration paths).\n\
         2. **72-Hour Containment Plan** (exact high-leverage actions sorted by risk reduction per engineering hour).\n\
         3. **Board / Regulator Summary** (3 bullets suitable for a CISO or Australian Privacy Act / Essential Eight briefing).\n\
         Do NOT invent findings that are not listed above.",
        report.target,
        report.summary.blast_radius_score,
        report.summary.risk_grade,
        report.summary.total_vendors,
        report.summary.shadow_ai_apps,
        report.summary.critical_count,
        report.summary.high_count,
        report.summary.medium_count,
        report.summary.low_count,
        report.governance.scan_audit_hash,
        top_findings
    )
}

pub fn resolve_vertex_endpoint(
    explicit_endpoint: Option<&str>,
    model: &str,
    project: Option<&str>,
    location: Option<&str>,
) -> Result<String> {
    if let Some(ep) = explicit_endpoint {
        return Ok(ep.to_string());
    }
    let proj = project.ok_or_else(|| {
        anyhow!(
            "Vertex AI requires either `--endpoint <url>` or `VERTEX_PROJECT` / `GOOGLE_CLOUD_PROJECT` environment variable."
        )
    })?;
    let loc = location.unwrap_or("us-central1");
    let host = if loc == "global" {
        "aiplatform.googleapis.com".to_string()
    } else {
        format!("{loc}-aiplatform.googleapis.com")
    };
    Ok(format!(
        "https://{host}/v1/projects/{proj}/locations/{loc}/publishers/google/models/{model}:generateContent"
    ))
}

pub async fn analyze_report(
    report: &BlastRadiusReport,
    cfg: &AiAnalyzeConfig,
) -> Result<AiBriefing> {
    let prompt = build_redacted_prompt(report);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let analysis_markdown = match cfg.provider {
        AiProvider::Gemini => {
            let api_key = std::env::var("GEMINI_API_KEY").map_err(|_| {
                anyhow!(
                    "GEMINI_API_KEY is not set.\n\
                     Export GEMINI_API_KEY for Google AI Studio, or use `--provider vertex` with VERTEX_ACCESS_TOKEN for GCP/Fairwind Beacon."
                )
            })?;

            let url = cfg.endpoint.clone().unwrap_or_else(|| {
                format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                    cfg.model
                )
            });

            let body = serde_json::json!({
                "contents": [{
                    "role": "user",
                    "parts": [{ "text": prompt }]
                }]
            });

            let resp: serde_json::Value = client
                .post(&url)
                .header("x-goog-api-key", api_key)
                .json(&body)
                .send()
                .await
                .context("failed calling Gemini API")?
                .error_for_status()
                .context("Gemini API returned error status")?
                .json()
                .await?;

            extract_gemini_text(&resp)?
        }
        AiProvider::Vertex => {
            let token = std::env::var("VERTEX_ACCESS_TOKEN").map_err(|_| {
                anyhow!(
                    "VERTEX_ACCESS_TOKEN is not set.\n\
                     Obtain a GCP OAuth bearer token via `export VERTEX_ACCESS_TOKEN=\"$(gcloud auth print-access-token)\"` \
                     and set `VERTEX_PROJECT` (or pass `--endpoint`). Vetted Fairwind Beacon partners can pass `--model gemini-titanium`."
                )
            })?;

            let project = std::env::var("VERTEX_PROJECT")
                .or_else(|_| std::env::var("GOOGLE_CLOUD_PROJECT"))
                .ok();
            let location = std::env::var("VERTEX_LOCATION").ok();
            let url = resolve_vertex_endpoint(
                cfg.endpoint.as_deref(),
                &cfg.model,
                project.as_deref(),
                location.as_deref(),
            )?;

            let body = serde_json::json!({
                "contents": [{
                    "role": "user",
                    "parts": [{ "text": prompt }]
                }]
            });

            let resp: serde_json::Value = client
                .post(&url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .context("failed calling Vertex AI endpoint")?
                .error_for_status()
                .context("Vertex AI returned error status (check OAuth token, IAM role, and Fairwind Beacon model entitlement)")?
                .json()
                .await?;

            extract_gemini_text(&resp)?
        }
        AiProvider::Anthropic => {
            let api_key = std::env::var("ANTHROPIC_API_KEY").map_err(|_| {
                anyhow!(
                    "ANTHROPIC_API_KEY is not set.\n\
                     Export ANTHROPIC_API_KEY to use `--provider anthropic`."
                )
            })?;

            let url = cfg
                .endpoint
                .clone()
                .unwrap_or_else(|| "https://api.anthropic.com/v1/messages".to_string());

            let body = serde_json::json!({
                "model": cfg.model,
                "max_tokens": 2048,
                "system": "You are a senior defensive cybersecurity architect.",
                "messages": [
                    { "role": "user", "content": prompt }
                ]
            });

            let resp: serde_json::Value = client
                .post(&url)
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await
                .context("failed calling Anthropic Messages API")?
                .error_for_status()
                .context("Anthropic API returned error status")?
                .json()
                .await?;

            extract_anthropic_text(&resp)?
        }
        AiProvider::OpenAiCompat => {
            let url = cfg
                .endpoint
                .clone()
                .unwrap_or_else(|| "http://127.0.0.1:11434/v1/chat/completions".to_string());
            let api_key = std::env::var("OPENAI_API_KEY").unwrap_or_else(|_| "ollama".to_string());

            let body = serde_json::json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": "You are a defensive cybersecurity architect." },
                    { "role": "user", "content": prompt }
                ]
            });

            let resp: serde_json::Value = client
                .post(&url)
                .bearer_auth(api_key)
                .json(&body)
                .send()
                .await
                .context("failed calling OpenAI-compatible API")?
                .error_for_status()
                .context("OpenAI-compatible API returned error status")?
                .json()
                .await?;

            resp["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| anyhow!("unexpected OpenAI-compatible response schema"))?
                .to_string()
        }
    };

    Ok(AiBriefing {
        provider: cfg.provider.as_str().to_string(),
        model: cfg.model.clone(),
        audit_hash: report.governance.scan_audit_hash.clone(),
        analysis_markdown,
    })
}

fn extract_gemini_text(resp: &serde_json::Value) -> Result<String> {
    let parts = resp["candidates"][0]["content"]["parts"]
        .as_array()
        .ok_or_else(|| anyhow!("unexpected Gemini/Vertex response schema"))?;
    let text: Vec<&str> = parts.iter().filter_map(|p| p["text"].as_str()).collect();
    if text.is_empty() {
        return Err(anyhow!("Gemini/Vertex response contained no text parts"));
    }
    Ok(text.join("\n"))
}

fn extract_anthropic_text(resp: &serde_json::Value) -> Result<String> {
    let blocks = resp["content"]
        .as_array()
        .ok_or_else(|| anyhow!("unexpected Anthropic response schema"))?;
    let text: Vec<&str> = blocks
        .iter()
        .filter(|b| b["type"].as_str() == Some("text"))
        .filter_map(|b| b["text"].as_str())
        .collect();
    if text.is_empty() {
        return Err(anyhow!("Anthropic response contained no text blocks"));
    }
    Ok(text.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_vertex_regional_and_global_endpoints() {
        let regional = resolve_vertex_endpoint(
            None,
            "gemini-titanium",
            Some("au-sec-prod"),
            Some("australia-southeast1"),
        )
        .unwrap();
        assert_eq!(
            regional,
            "https://australia-southeast1-aiplatform.googleapis.com/v1/projects/au-sec-prod/locations/australia-southeast1/publishers/google/models/gemini-titanium:generateContent"
        );

        let global =
            resolve_vertex_endpoint(None, "gemini-titanium", Some("au-sec-prod"), Some("global"))
                .unwrap();
        assert!(global.starts_with(
            "https://aiplatform.googleapis.com/v1/projects/au-sec-prod/locations/global/"
        ));
    }

    #[test]
    fn extracts_anthropic_and_gemini_text_blocks() {
        let anthropic_resp = serde_json::json!({
            "content": [
                { "type": "text", "text": "## Briefing" },
                { "type": "text", "text": "Scenario 1" }
            ]
        });
        assert_eq!(
            extract_anthropic_text(&anthropic_resp).unwrap(),
            "## Briefing\nScenario 1"
        );

        let gemini_resp = serde_json::json!({
            "candidates": [{
                "content": { "parts": [{ "text": "## Titanium Report" }] }
            }]
        });
        assert_eq!(
            extract_gemini_text(&gemini_resp).unwrap(),
            "## Titanium Report"
        );
    }
}
