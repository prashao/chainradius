use crate::model::{BlastRadiusReport, Finding, NodeKind, PageSensitivity, Severity, Surface};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptHashDrift {
    pub script_url: String,
    pub vendor: String,
    pub page_sensitivity: PageSensitivity,
    pub baseline_sha384: String,
    pub current_sha384: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub baseline_target: String,
    pub current_target: String,
    pub score_delta: i32,
    pub new_vendors: Vec<String>,
    pub removed_vendors: Vec<String>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_script_hashes: Vec<ScriptHashDrift>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_runtime_scripts: Vec<String>,
}

pub fn diff_reports(baseline: &BlastRadiusReport, current: &BlastRadiusReport) -> DiffReport {
    let base_fps: BTreeMap<&str, &Finding> = baseline
        .findings
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();
    let curr_fps: BTreeMap<&str, &Finding> = current
        .findings
        .iter()
        .map(|f| (f.fingerprint.as_str(), f))
        .collect();

    let mut new_findings: Vec<Finding> = current
        .findings
        .iter()
        .filter(|f| !base_fps.contains_key(f.fingerprint.as_str()))
        .cloned()
        .collect();

    let resolved_findings: Vec<Finding> = baseline
        .findings
        .iter()
        .filter(|f| !curr_fps.contains_key(f.fingerprint.as_str()))
        .cloned()
        .collect();

    // PCI-DSS v4.0.1 Req 11.6.1: detect unauthorized runtime script hash changes & newly injected scripts.
    let base_scripts: BTreeMap<&str, (&str, PageSensitivity)> = baseline
        .runtime_scripts
        .iter()
        .filter_map(|s| {
            s.sha384
                .as_deref()
                .map(|h| (s.script_url.as_str(), (h, s.page_sensitivity)))
        })
        .collect();
    let base_script_urls: BTreeSet<&str> = baseline
        .runtime_scripts
        .iter()
        .map(|s| s.script_url.as_str())
        .collect();

    let mut changed_script_hashes = Vec::new();
    let mut new_runtime_scripts = Vec::new();

    for curr_script in &current.runtime_scripts {
        if !base_script_urls.is_empty()
            && !base_script_urls.contains(curr_script.script_url.as_str())
        {
            new_runtime_scripts.push(curr_script.script_url.clone());
        }
        if let (Some((base_hash, _)), Some(curr_hash)) = (
            base_scripts.get(curr_script.script_url.as_str()),
            curr_script.sha384.as_deref(),
        ) {
            if *base_hash != curr_hash {
                changed_script_hashes.push(ScriptHashDrift {
                    script_url: curr_script.script_url.clone(),
                    vendor: curr_script.vendor.clone(),
                    page_sensitivity: curr_script.page_sensitivity,
                    baseline_sha384: (*base_hash).to_string(),
                    current_sha384: curr_hash.to_string(),
                });

                let sev = match curr_script.page_sensitivity {
                    PageSensitivity::Payment | PageSensitivity::Auth => Severity::Critical,
                    PageSensitivity::Standard => Severity::High,
                };
                let evidence = format!(
                    "script={} baseline={} current={}",
                    curr_script.script_url, base_hash, curr_hash
                );
                new_findings.push(Finding {
                    id: "CR-TAMPER".into(),
                    rule_id: "PCI-1161-TAMPER".into(),
                    fingerprint: Finding::compute_fingerprint(
                        "PCI-1161-TAMPER",
                        &curr_script.vendor,
                        &evidence,
                    ),
                    title: format!(
                        "PCI-DSS 11.6.1: Runtime third-party script hash changed ({})",
                        curr_script.vendor
                    ),
                    surface: Surface::RuntimeBrowser,
                    severity: sev,
                    vendor: curr_script.vendor.clone(),
                    category: "Runtime Script Integrity Drift".into(),
                    description: format!(
                        "Live runtime JavaScript served from {} changed SHA-384 content hash relative to baseline.",
                        curr_script.script_url
                    ),
                    evidence,
                    blast_radius_impact: "Silent upstream script modification is the primary signature of supply-chain compromise / checkout skimmers.".into(),
                    remediation: "Inspect the upstream script diff immediately; pin immutable versions with SRI or roll back the vendor integration.".into(),
                    remediation_cmd: None,
                });
            }
        }
    }

    let extract_vendors = |r: &BlastRadiusReport| -> BTreeSet<String> {
        r.nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.kind,
                    NodeKind::ThirdPartyVendor | NodeKind::AiAgent | NodeKind::SubdomainPortal
                )
            })
            .map(|n| n.label.clone())
            .collect()
    };

    let base_vendors = extract_vendors(baseline);
    let curr_vendors = extract_vendors(current);

    let new_vendors = curr_vendors.difference(&base_vendors).cloned().collect();
    let removed_vendors = base_vendors.difference(&curr_vendors).cloned().collect();

    let score_delta =
        current.summary.blast_radius_score as i32 - baseline.summary.blast_radius_score as i32;

    DiffReport {
        baseline_target: baseline.target.clone(),
        current_target: current.target.clone(),
        score_delta,
        new_vendors,
        removed_vendors,
        new_findings,
        resolved_findings,
        changed_script_hashes,
        new_runtime_scripts,
    }
}

pub fn exceeds_threshold(findings: &[Finding], threshold: Severity) -> bool {
    findings.iter().any(|f| f.severity >= threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RuntimeScriptRecord, Surface};

    #[test]
    fn detects_newly_introduced_finding() {
        let base = BlastRadiusReport::new("example.com".into(), vec![], vec![], vec![]);
        let new_f = Finding {
            id: String::new(),
            rule_id: "AI-001".into(),
            fingerprint: Finding::compute_fingerprint("AI-001", "n8n", "Mail.ReadWrite"),
            title: "Shadow AI agent with Mail.ReadWrite".into(),
            surface: Surface::ShadowAi,
            severity: Severity::Critical,
            vendor: "n8n".into(),
            category: "Workflow / AI Automation".into(),
            description: "desc".into(),
            evidence: "Mail.ReadWrite".into(),
            blast_radius_impact: "Full mailbox access".into(),
            remediation: "Revoke grant".into(),
            remediation_cmd: None,
        };
        let curr = BlastRadiusReport::new("example.com".into(), vec![], vec![], vec![new_f]);
        let diff = diff_reports(&base, &curr);
        assert_eq!(diff.new_findings.len(), 1);
        assert!(exceeds_threshold(&diff.new_findings, Severity::High));
        assert!(diff.score_delta > 0);
    }

    #[test]
    fn detects_pci_1161_runtime_script_hash_tampering() {
        let base_script = RuntimeScriptRecord {
            page_url: "https://shop.example.com/checkout".into(),
            page_sensitivity: PageSensitivity::Payment,
            script_url: "https://cdn.vendor.example/checkout.js".into(),
            host: "cdn.vendor.example".into(),
            vendor: "Vendor".into(),
            category: "Payment & Checkout".into(),
            sha384: Some("sha384-AAAA".into()),
            bytes: 1024,
            initiator_url: None,
            initiator_vendor: None,
            is_fourth_party: false,
        };
        let mut tampered = base_script.clone();
        tampered.sha384 = Some("sha384-BBBB".into());

        let base = BlastRadiusReport::with_runtime(
            "shop.example.com".into(),
            vec![],
            vec![],
            vec![],
            vec![base_script],
            vec![],
        );
        let curr = BlastRadiusReport::with_runtime(
            "shop.example.com".into(),
            vec![],
            vec![],
            vec![],
            vec![tampered],
            vec![],
        );
        let diff = diff_reports(&base, &curr);
        assert_eq!(diff.changed_script_hashes.len(), 1);
        assert!(diff
            .new_findings
            .iter()
            .any(|f| f.rule_id == "PCI-1161-TAMPER" && f.severity == Severity::Critical));
        assert!(exceeds_threshold(&diff.new_findings, Severity::Critical));
    }
}
