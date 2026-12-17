use crate::model::Severity;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const EMBEDDED_VENDORS_JSON: &str = include_str!("../catalog/vendors.json");
const EMBEDDED_AI_SCOPES_JSON: &str = include_str!("../catalog/ai_scopes.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorSignature {
    pub name: String,
    pub category: String,
    pub data_sensitivity: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub txt_prefixes: Vec<String>,
    #[serde(default)]
    pub spf_patterns: Vec<String>,
    pub risk_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainProbe {
    pub prefix: String,
    pub category: String,
    pub risk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorCatalog {
    pub vendors: Vec<VendorSignature>,
    #[serde(default)]
    pub probe_subdomains: Vec<SubdomainProbe>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAppSignature {
    pub pattern: String,
    pub vendor: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRule {
    pub pattern: String,
    pub tier: String,
    pub asset: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiScopeCatalog {
    pub ai_apps: Vec<AiAppSignature>,
    pub ai_keywords: Vec<String>,
    pub scopes: Vec<ScopeRule>,
}

#[derive(Debug, Clone)]
pub struct Catalog {
    pub vendors: VendorCatalog,
    pub ai: AiScopeCatalog,
}

impl Catalog {
    pub fn load(override_dir: Option<&Path>) -> Result<Self> {
        let vendors_raw = match override_dir {
            Some(dir) if dir.join("vendors.json").exists() => {
                fs::read_to_string(dir.join("vendors.json")).with_context(|| {
                    format!("failed reading {}", dir.join("vendors.json").display())
                })?
            }
            _ => EMBEDDED_VENDORS_JSON.to_string(),
        };

        let ai_raw = match override_dir {
            Some(dir) if dir.join("ai_scopes.json").exists() => {
                fs::read_to_string(dir.join("ai_scopes.json")).with_context(|| {
                    format!("failed reading {}", dir.join("ai_scopes.json").display())
                })?
            }
            _ => EMBEDDED_AI_SCOPES_JSON.to_string(),
        };

        let vendors: VendorCatalog =
            serde_json::from_str(&vendors_raw).context("invalid vendors.json catalog")?;
        let ai: AiScopeCatalog =
            serde_json::from_str(&ai_raw).context("invalid ai_scopes.json catalog")?;

        Ok(Self { vendors, ai })
    }

    pub fn match_domain(&self, host: &str) -> Option<&VendorSignature> {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        self.vendors.vendors.iter().find(|v| {
            v.domains.iter().any(|d| {
                let d_lc = d.to_ascii_lowercase();
                host_lc == d_lc || host_lc.ends_with(&format!(".{d_lc}"))
            })
        })
    }

    pub fn match_txt_verification(&self, txt: &str) -> Option<&VendorSignature> {
        let txt_lc = txt.to_ascii_lowercase();
        self.vendors.vendors.iter().find(|v| {
            v.txt_prefixes.iter().any(|p| {
                txt_lc.starts_with(&p.to_ascii_lowercase())
                    || txt_lc.contains(&p.to_ascii_lowercase())
            })
        })
    }

    pub fn match_spf_include(&self, include: &str) -> Option<&VendorSignature> {
        let inc_lc = include.to_ascii_lowercase();
        self.vendors.vendors.iter().find(|v| {
            v.spf_patterns
                .iter()
                .any(|p| inc_lc.contains(&p.to_ascii_lowercase()))
        })
    }

    pub fn classify_ai_app(&self, name: &str, publisher: &str) -> Option<(String, String)> {
        let combined = format!("{} {}", name, publisher).to_ascii_lowercase();
        if let Some(sig) = self
            .ai
            .ai_apps
            .iter()
            .find(|a| combined.contains(&a.pattern.to_ascii_lowercase()))
        {
            return Some((sig.vendor.clone(), sig.category.clone()));
        }

        // Token-boundary keyword fallback to avoid matching "mail" as "ai".
        let tokens: Vec<&str> = combined
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .collect();
        for kw in &self.ai.ai_keywords {
            let kw_lc = kw.to_ascii_lowercase();
            if tokens.iter().any(|t| *t == kw_lc) {
                return Some((name.to_string(), "Unclassified AI / Agent App".to_string()));
            }
        }
        None
    }

    pub fn classify_scope(&self, scope: &str) -> (Severity, String) {
        let scope_lc = scope.to_ascii_lowercase();
        for rule in &self.ai.scopes {
            if scope_lc == rule.pattern.to_ascii_lowercase()
                || scope_lc.contains(&rule.pattern.to_ascii_lowercase())
            {
                return (Severity::from_str_lossy(&rule.tier), rule.asset.clone());
            }
        }
        if scope_lc.contains("readwrite")
            || scope_lc.contains("fullcontrol")
            || scope_lc.contains("admin")
        {
            return (Severity::High, format!("Write/Admin Scope ({scope})"));
        }
        if scope_lc.contains(".all") {
            return (Severity::Medium, format!("Org-Wide Scope ({scope})"));
        }
        (Severity::Low, format!("Scoped Permission ({scope})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_catalog_and_matches_vendors() {
        let catalog = Catalog::load(None).expect("embedded catalog loads");
        assert!(catalog.vendors.vendors.len() >= 30);
        let gtm = catalog.match_domain("www.googletagmanager.com").unwrap();
        assert_eq!(gtm.name, "Google Tag Manager");
        let oai = catalog
            .match_txt_verification("openai-domain-verification=dv-abc123")
            .unwrap();
        assert!(oai.name.contains("OpenAI"));
    }

    #[test]
    fn ai_keyword_matcher_avoids_false_positive_on_mail() {
        let catalog = Catalog::load(None).expect("embedded catalog loads");
        assert!(catalog
            .classify_ai_app("Corporate Mail Relay", "Internal")
            .is_none());
        let matched = catalog
            .classify_ai_app("Clinic-Copilot-MCP-Bridge", "Unverified")
            .unwrap();
        assert!(matched.1.contains("MCP") || matched.1.contains("AI"));
    }
}
