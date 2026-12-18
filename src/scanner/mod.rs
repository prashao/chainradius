pub mod browser;
pub mod dns;
pub mod external;
pub mod tenant;

use crate::model::{GraphEdge, GraphNode, NodeKind, Severity};

#[derive(Default)]
pub struct ScanAccumulator {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub findings: Vec<crate::model::Finding>,
}

impl ScanAccumulator {
    pub fn with_org(target: &str) -> Self {
        let mut acc = Self::default();
        acc.nodes.push(GraphNode {
            id: "org:root".to_string(),
            label: target.to_string(),
            kind: NodeKind::Organization,
            category: "Target Organization".to_string(),
            severity: Severity::Low,
            tags: vec!["root".to_string()],
        });
        acc
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_vendor_edge(
        &mut self,
        vendor_id: &str,
        vendor_label: &str,
        kind: NodeKind,
        category: &str,
        severity: Severity,
        relation: &str,
        evidence: &str,
        asset_id: Option<(&str, &str)>,
        tags: Vec<String>,
    ) {
        self.nodes.push(GraphNode {
            id: vendor_id.to_string(),
            label: vendor_label.to_string(),
            kind,
            category: category.to_string(),
            severity,
            tags,
        });

        self.edges.push(GraphEdge {
            from: "org:root".to_string(),
            to: vendor_id.to_string(),
            relation: relation.to_string(),
            severity,
            evidence: evidence.to_string(),
        });

        if let Some((aid, alabel)) = asset_id {
            self.nodes.push(GraphNode {
                id: aid.to_string(),
                label: alabel.to_string(),
                kind: NodeKind::DataAsset,
                category: "Reachable Asset".to_string(),
                severity,
                tags: vec![],
            });
            self.edges.push(GraphEdge {
                from: vendor_id.to_string(),
                to: aid.to_string(),
                relation: "can_reach".to_string(),
                severity,
                evidence: evidence.to_string(),
            });
        }
    }
}

pub fn slugify(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}
