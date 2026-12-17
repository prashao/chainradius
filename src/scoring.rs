use crate::model::{BlastRadiusReport, NodeKind, Severity};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub fn finalize_report(report: &mut BlastRadiusReport) {
    // Sort findings by severity desc, then rule_id, then vendor for deterministic output.
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.vendor.cmp(&b.vendor))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    // Assign stable sequential IDs after sorting.
    for (idx, f) in report.findings.iter_mut().enumerate() {
        f.id = format!("CR-{:03}", idx + 1);
    }

    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut raw_score: u32 = 0;

    for f in &report.findings {
        raw_score = raw_score.saturating_add(f.severity.weight());
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }
    }

    // Deduplicate nodes by id keeping highest severity and upgrading to AiAgent when matched.
    let mut dedup_nodes = std::collections::BTreeMap::<String, crate::model::GraphNode>::new();
    for node in report.nodes.drain(..) {
        dedup_nodes
            .entry(node.id.clone())
            .and_modify(|existing| {
                if node.severity > existing.severity {
                    existing.severity = node.severity;
                }
                if node.kind == NodeKind::AiAgent {
                    existing.kind = NodeKind::AiAgent;
                }
                for tag in &node.tags {
                    if !existing.tags.contains(tag) {
                        existing.tags.push(tag.clone());
                    }
                }
            })
            .or_insert(node);
    }
    report.nodes = dedup_nodes.into_values().collect();

    let total_vendors = report
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.kind,
                NodeKind::ThirdPartyVendor | NodeKind::AiAgent | NodeKind::SubdomainPortal
            )
        })
        .count();

    let shadow_ai_apps = report
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::AiAgent)
        .count();

    // Smooth asymptotic cap to 0..=100 so scores are comparable across org sizes.
    let score = if raw_score == 0 {
        0
    } else {
        let normalized = 100.0 * (1.0 - (-(raw_score as f64) / 75.0).exp());
        normalized.round().clamp(1.0, 100.0) as u32
    };

    let risk_grade = match score {
        0..=19 => "A",
        20..=39 => "B",
        40..=59 => "C",
        60..=79 => "D",
        _ => "F",
    }
    .to_string();

    report.summary.blast_radius_score = score;
    report.summary.risk_grade = risk_grade;
    report.summary.total_vendors = total_vendors;
    report.summary.shadow_ai_apps = shadow_ai_apps;
    report.summary.critical_count = critical;
    report.summary.high_count = high;
    report.summary.medium_count = medium;
    report.summary.low_count = low;

    // Governance audit hash over sorted finding fingerprints + target.
    let mut hasher = Sha256::new();
    hasher.update(report.target.as_bytes());
    let fps: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    for fp in fps {
        hasher.update(b"|");
        hasher.update(fp.as_bytes());
    }
    report.governance.scan_audit_hash = hex::encode(hasher.finalize());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, Surface};

    #[test]
    fn calculates_score_and_grade_deterministically() {
        let f1 = Finding {
            id: String::new(),
            rule_id: "EXT-001".into(),
            fingerprint: Finding::compute_fingerprint("EXT-001", "GTM", "gtm.js"),
            title: "Test".into(),
            surface: Surface::ExternalWeb,
            severity: Severity::Critical,
            vendor: "GTM".into(),
            category: "Tag Manager".into(),
            description: "desc".into(),
            evidence: "gtm.js".into(),
            blast_radius_impact: "impact".into(),
            remediation: "fix".into(),
            remediation_cmd: None,
        };
        let report = BlastRadiusReport::new("example.com".into(), vec![], vec![], vec![f1]);
        assert_eq!(report.summary.critical_count, 1);
        assert!(report.summary.blast_radius_score > 20);
        assert_eq!(report.findings[0].id, "CR-001");
        assert_eq!(report.governance.scan_audit_hash.len(), 64);
    }
}
