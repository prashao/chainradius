use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> u32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 12,
            Severity::Medium => 5,
            Severity::Low => 1,
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Low,
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    pub fn elevate(self) -> Self {
        match self {
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Critical => write!(f, "CRITICAL"),
            Severity::High => write!(f, "HIGH"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::Low => write!(f, "LOW"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    ExternalWeb,
    RuntimeBrowser,
    ExternalDns,
    InternalOauth,
    ShadowAi,
}

impl fmt::Display for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Surface::ExternalWeb => write!(f, "external_web"),
            Surface::RuntimeBrowser => write!(f, "runtime_browser"),
            Surface::ExternalDns => write!(f, "external_dns"),
            Surface::InternalOauth => write!(f, "internal_oauth"),
            Surface::ShadowAi => write!(f, "shadow_ai"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageSensitivity {
    Standard,
    Auth,
    Payment,
}

impl fmt::Display for PageSensitivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PageSensitivity::Standard => write!(f, "standard"),
            PageSensitivity::Auth => write!(f, "auth"),
            PageSensitivity::Payment => write!(f, "payment"),
        }
    }
}

/// PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1 runtime script inventory entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeScriptRecord {
    pub page_url: String,
    pub page_sensitivity: PageSensitivity,
    pub script_url: String,
    pub host: String,
    pub vendor: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_vendor: Option<String>,
    pub is_fourth_party: bool,
}

/// Runtime third-party network data sink (`POST` / `Fetch` / `XHR` / `Beacon`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDataSink {
    pub page_url: String,
    pub page_sensitivity: PageSensitivity,
    pub method: String,
    pub resource_type: String,
    pub destination_url: String,
    pub host: String,
    pub vendor: String,
    pub post_data_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Organization,
    ThirdPartyVendor,
    AiAgent,
    ExternalScript,
    SubdomainPortal,
    DataAsset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub category: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub severity: Severity,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub fingerprint: String,
    pub title: String,
    pub surface: Surface,
    pub severity: Severity,
    pub vendor: String,
    pub category: String,
    pub description: String,
    pub evidence: String,
    pub blast_radius_impact: String,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_cmd: Option<String>,
}

impl Finding {
    pub fn compute_fingerprint(rule_id: &str, vendor: &str, evidence: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(rule_id.as_bytes());
        hasher.update(b"|");
        hasher.update(vendor.to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(evidence.as_bytes());
        let digest = hasher.finalize();
        hex::encode(&digest[..8])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub blast_radius_score: u32,
    pub risk_grade: String,
    pub total_vendors: usize,
    pub shadow_ai_apps: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceEnvelope {
    pub tool: String,
    pub version: String,
    pub read_only: bool,
    pub redacted_secrets: bool,
    pub scan_audit_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub schema_version: String,
    pub target: String,
    pub generated_at: DateTime<Utc>,
    pub summary: ReportSummary,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_scripts: Vec<RuntimeScriptRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_sinks: Vec<RuntimeDataSink>,
    pub governance: GovernanceEnvelope,
}

impl BlastRadiusReport {
    pub fn new(
        target: String,
        nodes: Vec<GraphNode>,
        edges: Vec<GraphEdge>,
        findings: Vec<Finding>,
    ) -> Self {
        Self::with_runtime(target, nodes, edges, findings, vec![], vec![])
    }

    pub fn with_runtime(
        target: String,
        nodes: Vec<GraphNode>,
        edges: Vec<GraphEdge>,
        findings: Vec<Finding>,
        runtime_scripts: Vec<RuntimeScriptRecord>,
        runtime_sinks: Vec<RuntimeDataSink>,
    ) -> Self {
        let mut report = Self {
            schema_version: "1.1.0".to_string(),
            target,
            generated_at: Utc::now(),
            summary: ReportSummary {
                blast_radius_score: 0,
                risk_grade: "A".to_string(),
                total_vendors: 0,
                shadow_ai_apps: 0,
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
            },
            nodes,
            edges,
            findings,
            runtime_scripts,
            runtime_sinks,
            governance: GovernanceEnvelope {
                tool: "chainradius".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                read_only: true,
                redacted_secrets: true,
                scan_audit_hash: String::new(),
            },
        };
        crate::scoring::finalize_report(&mut report);
        report
    }
}
