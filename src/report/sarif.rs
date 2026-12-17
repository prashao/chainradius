use crate::model::BlastRadiusReport;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Generates a GitHub Code Scanning compatible SARIF 2.1.0 document.
pub fn to_sarif(report: &BlastRadiusReport) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for f in &report.findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.category },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "defaultConfiguration": {
                    "level": f.severity.sarif_level()
                }
            })
        });

        results.push(json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": {
                "text": format!("{}: {} — Impact: {} — Fix: {}", f.title, f.evidence, f.blast_radius_impact, f.remediation)
            },
            "partialFingerprints": {
                "chainradiusFingerprint/v1": f.fingerprint
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": format!("supply-chain/{}/{}", f.surface, f.vendor)
                    }
                }
            }]
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "chainradius",
                    "version": report.governance.version,
                    "informationUri": "https://github.com/prashao/chainradius",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::scanner::tenant::build_demo_report;

    #[test]
    fn generates_valid_sarif_structure() {
        let catalog = Catalog::load(None).unwrap();
        let report = build_demo_report(&catalog).unwrap();
        let sarif = to_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    }
}
