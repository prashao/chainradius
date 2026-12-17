use crate::model::{BlastRadiusReport, Finding, NodeKind, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub baseline_target: String,
    pub current_target: String,
    pub score_delta: i32,
    pub new_vendors: Vec<String>,
    pub removed_vendors: Vec<String>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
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

    let new_findings: Vec<Finding> = current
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
    }
}

pub fn exceeds_threshold(findings: &[Finding], threshold: Severity) -> bool {
    findings.iter().any(|f| f.severity >= threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Surface;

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
}
