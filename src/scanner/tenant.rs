use crate::catalog::Catalog;
use crate::model::{BlastRadiusReport, Finding, NodeKind, Severity, Surface};
use crate::scanner::{slugify, ScanAccumulator};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthGrantRecord {
    pub app_id: String,
    pub display_name: String,
    #[serde(default = "default_unverified")]
    pub publisher: String,
    #[serde(default)]
    pub verified_publisher: bool,
    /// "application" (app-only daemon, no signed-in user) or "delegated"
    #[serde(default = "default_delegated")]
    pub grant_type: String,
    #[serde(default)]
    pub tenant_wide: bool,
    #[serde(default)]
    pub user_count: usize,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub last_used_days_ago: Option<u32>,
}

fn default_unverified() -> String {
    "Unverified".to_string()
}

fn default_delegated() -> String {
    "delegated".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantGrantBundle {
    pub tenant: String,
    pub provider: String,
    pub grants: Vec<OAuthGrantRecord>,
}

pub fn scan_grants_file(path: &Path, catalog: &Catalog) -> Result<BlastRadiusReport> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading grants file {}", path.display()))?;
    let bundle: TenantGrantBundle =
        serde_json::from_str(&raw).context("failed parsing tenant grants JSON")?;
    let mut acc = ScanAccumulator::with_org(&bundle.tenant);
    evaluate_grants(&bundle, catalog, &mut acc);
    Ok(BlastRadiusReport::new(
        bundle.tenant,
        acc.nodes,
        acc.edges,
        acc.findings,
    ))
}

/// Live read-only Microsoft Entra ID (Graph API) collector.
/// Reads bearer token strictly from `ENTRA_ACCESS_TOKEN` env var (never CLI argv).
pub async fn scan_entra_live(tenant: &str, catalog: &Catalog) -> Result<BlastRadiusReport> {
    let token = std::env::var("ENTRA_ACCESS_TOKEN").map_err(|_| {
        anyhow!(
            "ENTRA_ACCESS_TOKEN environment variable is not set.\n\
             Obtain a read-only Graph token (Application.Read.All, DelegatedPermissionGrant.Read.All) \
             via `az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv` \
             and export ENTRA_ACCESS_TOKEN."
        )
    })?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    #[derive(Deserialize)]
    struct GraphList<T> {
        value: Vec<T>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpItem {
        id: String,
        app_id: Option<String>,
        display_name: Option<String>,
        verified_publisher: Option<VerifiedPub>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VerifiedPub {
        display_name: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct OAuthGrant {
        client_id: String,
        consent_type: Option<String>,
        scope: Option<String>,
    }

    let sp_resp: GraphList<SpItem> = client
        .get("https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,verifiedPublisher&$top=999")
        .bearer_auth(&token)
        .send()
        .await
        .context("failed querying Microsoft Graph servicePrincipals")?
        .error_for_status()
        .context("Microsoft Graph rejected token on /servicePrincipals (ensure read-only Graph scopes)")?
        .json()
        .await?;

    let grant_resp: GraphList<OAuthGrant> = client
        .get("https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999")
        .bearer_auth(&token)
        .send()
        .await
        .context("failed querying Microsoft Graph oauth2PermissionGrants")?
        .error_for_status()
        .context("Microsoft Graph rejected token on /oauth2PermissionGrants")?
        .json()
        .await?;

    let sp_map: std::collections::HashMap<String, &SpItem> =
        sp_resp.value.iter().map(|sp| (sp.id.clone(), sp)).collect();

    let mut grants = Vec::new();
    for g in grant_resp.value {
        let Some(sp) = sp_map.get(&g.client_id) else {
            continue;
        };
        let scopes: Vec<String> = g
            .scope
            .unwrap_or_default()
            .split_whitespace()
            .map(String::from)
            .collect();
        if scopes.is_empty() {
            continue;
        }
        let verified_name = sp
            .verified_publisher
            .as_ref()
            .and_then(|vp| vp.display_name.clone());
        let verified = verified_name.is_some();
        let tenant_wide = g.consent_type.as_deref() == Some("AllPrincipals");

        grants.push(OAuthGrantRecord {
            app_id: sp.app_id.clone().unwrap_or_else(|| sp.id.clone()),
            display_name: sp
                .display_name
                .clone()
                .unwrap_or_else(|| "Unnamed App".to_string()),
            publisher: verified_name.unwrap_or_else(|| "Unverified".to_string()),
            verified_publisher: verified,
            grant_type: "delegated".to_string(),
            tenant_wide,
            user_count: if tenant_wide { 100 } else { 1 },
            scopes,
            last_used_days_ago: None,
        });
    }

    let bundle = TenantGrantBundle {
        tenant: tenant.to_string(),
        provider: "entra_id".to_string(),
        grants,
    };
    let mut acc = ScanAccumulator::with_org(&bundle.tenant);
    evaluate_grants(&bundle, catalog, &mut acc);
    Ok(BlastRadiusReport::new(
        bundle.tenant,
        acc.nodes,
        acc.edges,
        acc.findings,
    ))
}

/// Live read-only Google Workspace OAuth Token audit collector.
/// Reads token from `GOOGLE_ACCESS_TOKEN` env var.
pub async fn scan_google_live(tenant: &str, catalog: &Catalog) -> Result<BlastRadiusReport> {
    let token = std::env::var("GOOGLE_ACCESS_TOKEN").map_err(|_| {
        anyhow!(
            "GOOGLE_ACCESS_TOKEN environment variable is not set.\n\
             Export an OAuth bearer token with `https://www.googleapis.com/auth/admin.reports.audit.readonly`."
        )
    })?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    let resp: serde_json::Value = client
        .get("https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token?maxResults=250")
        .bearer_auth(&token)
        .send()
        .await
        .context("failed querying Google Workspace Reports API")?
        .error_for_status()
        .context("Google Workspace API rejected token")?
        .json()
        .await?;

    let mut by_app: std::collections::BTreeMap<String, OAuthGrantRecord> =
        std::collections::BTreeMap::new();

    if let Some(items) = resp.get("items").and_then(|v| v.as_array()) {
        for item in items {
            let Some(events) = item.get("events").and_then(|v| v.as_array()) else {
                continue;
            };
            for ev in events {
                let Some(params) = ev.get("parameters").and_then(|v| v.as_array()) else {
                    continue;
                };
                let mut app_name = String::new();
                let mut client_id = String::new();
                let mut scopes = Vec::new();
                for p in params {
                    match p.get("name").and_then(|n| n.as_str()) {
                        Some("app_name") => {
                            app_name = p.get("value").and_then(|v| v.as_str()).unwrap_or("").into();
                        }
                        Some("client_id") => {
                            client_id =
                                p.get("value").and_then(|v| v.as_str()).unwrap_or("").into();
                        }
                        Some("scope") => {
                            if let Some(arr) = p.get("multiValue").and_then(|v| v.as_array()) {
                                for s in arr {
                                    if let Some(ss) = s.as_str() {
                                        scopes.push(ss.to_string());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if app_name.is_empty() || scopes.is_empty() {
                    continue;
                }
                let entry = by_app.entry(app_name.clone()).or_insert(OAuthGrantRecord {
                    app_id: if client_id.is_empty() {
                        app_name.clone()
                    } else {
                        client_id
                    },
                    display_name: app_name,
                    publisher: "Google OAuth App".to_string(),
                    verified_publisher: false,
                    grant_type: "delegated".to_string(),
                    tenant_wide: false,
                    user_count: 0,
                    scopes: vec![],
                    last_used_days_ago: Some(7),
                });
                entry.user_count += 1;
                for s in scopes {
                    if !entry.scopes.contains(&s) {
                        entry.scopes.push(s);
                    }
                }
            }
        }
    }

    let bundle = TenantGrantBundle {
        tenant: tenant.to_string(),
        provider: "google_workspace".to_string(),
        grants: by_app.into_values().collect(),
    };
    let mut acc = ScanAccumulator::with_org(&bundle.tenant);
    evaluate_grants(&bundle, catalog, &mut acc);
    Ok(BlastRadiusReport::new(
        bundle.tenant,
        acc.nodes,
        acc.edges,
        acc.findings,
    ))
}

pub fn evaluate_grants(bundle: &TenantGrantBundle, catalog: &Catalog, acc: &mut ScanAccumulator) {
    for grant in &bundle.grants {
        let ai_match = catalog.classify_ai_app(&grant.display_name, &grant.publisher);
        let is_ai = ai_match.is_some();
        let (vendor_label, category) = match ai_match {
            Some((v, c)) => (format!("{} ({v})", grant.display_name), c),
            None => (
                grant.display_name.clone(),
                "Third-Party OAuth App".to_string(),
            ),
        };

        let mut max_sev = Severity::Low;
        let mut reachable_assets = BTreeSet::new();
        for scope in &grant.scopes {
            let (s_sev, asset) = catalog.classify_scope(scope);
            if s_sev > max_sev {
                max_sev = s_sev;
            }
            if s_sev >= Severity::Medium {
                reachable_assets.insert(asset);
            }
        }

        let is_app_only = grant.grant_type.eq_ignore_ascii_case("application");
        let is_stale = grant.last_used_days_ago.map(|d| d >= 90).unwrap_or(false);

        // Escalate severity for tenant-wide, app-only (no user in loop), or unverified AI agents.
        let mut final_sev = max_sev;
        if grant.tenant_wide || is_app_only {
            final_sev = final_sev.elevate();
        }
        if !grant.verified_publisher && max_sev >= Severity::High {
            final_sev = final_sev.elevate();
        }

        let nid = format!(
            "{}:{}",
            if is_ai { "ai" } else { "oauth" },
            slugify(&grant.display_name)
        );
        let mut tags = vec![bundle.provider.clone(), grant.grant_type.clone()];
        if grant.tenant_wide {
            tags.push("tenant-wide".to_string());
        }
        if !grant.verified_publisher {
            tags.push("unverified-publisher".to_string());
        }
        if is_stale {
            tags.push("stale-90d+".to_string());
        }

        let primary_asset = reachable_assets
            .iter()
            .next()
            .cloned()
            .unwrap_or_else(|| "Tenant Scoped Data".to_string());
        let asset_id = format!("asset:{}", slugify(&primary_asset));

        acc.add_vendor_edge(
            &nid,
            &vendor_label,
            if is_ai {
                NodeKind::AiAgent
            } else {
                NodeKind::ThirdPartyVendor
            },
            &category,
            final_sev,
            if is_app_only {
                "app_only_oauth"
            } else {
                "delegated_oauth"
            },
            &grant.scopes.join(", "),
            Some((&asset_id, &primary_asset)),
            tags,
        );

        let revoke_cmd = if bundle.provider == "entra_id" {
            Some(format!(
                "az ad sp update --id {} --set accountEnabled=false",
                grant.app_id
            ))
        } else {
            Some(format!(
                "# Google Admin Console -> Security -> API controls -> App access control -> Block {}",
                grant.app_id
            ))
        };

        let mut reasons = Vec::new();
        if is_ai {
            reasons.push("classified as AI/agent integration");
        }
        if is_app_only {
            reasons.push("runs with app-only daemon permissions (no user in the loop)");
        }
        if grant.tenant_wide {
            reasons.push("granted tenant-wide admin consent");
        }
        if !grant.verified_publisher {
            reasons.push("unverified publisher");
        }
        if is_stale {
            reasons.push("unused for 90+ days (stale credential)");
        }

        let rule_id = if is_ai {
            "AI-OAUTH-001"
        } else if is_stale {
            "OAUTH-STALE-001"
        } else {
            "OAUTH-SCOPE-001"
        };

        let evidence = format!(
            "app_id={} type={} tenant_wide={} users={} scopes=[{}]",
            grant.app_id,
            grant.grant_type,
            grant.tenant_wide,
            grant.user_count,
            grant.scopes.join(", ")
        );

        acc.findings.push(Finding {
            id: String::new(),
            rule_id: rule_id.into(),
            fingerprint: Finding::compute_fingerprint(rule_id, &grant.display_name, &grant.app_id),
            title: format!(
                "{} `{}` holds {} permissions ({})",
                if is_ai { "Shadow AI / Agent" } else { "Third-party OAuth app" },
                grant.display_name,
                final_sev,
                if grant.tenant_wide { "tenant-wide" } else { "scoped" }
            ),
            surface: if is_ai {
                Surface::ShadowAi
            } else {
                Surface::InternalOauth
            },
            severity: final_sev,
            vendor: grant.display_name.clone(),
            category,
            description: format!(
                "OAuth grant flagged because: {}. Publisher: {} (verified={}).",
                if reasons.is_empty() {
                    "broad OAuth scopes".to_string()
                } else {
                    reasons.join("; ")
                },
                grant.publisher,
                grant.verified_publisher
            ),
            evidence,
            blast_radius_impact: format!(
                "If this app or its tokens are compromised, attacker reaches: {} (affecting ~{} users).",
                if reachable_assets.is_empty() {
                    "basic profile metadata".to_string()
                } else {
                    reachable_assets.into_iter().collect::<Vec<_>>().join(", ")
                },
                grant.user_count
            ),
            remediation: if is_stale {
                "Disable or remove this unused OAuth service principal immediately.".into()
            } else {
                "Replace org-wide write scopes with resource-specific consent (e.g., Sites.Selected) or disable unapproved AI agents.".into()
            },
            remediation_cmd: revoke_cmd,
        });
    }
}

/// Builds a rich, realistic synthetic Australian mid-market org demo report combining
/// External Web + External DNS + Internal Entra ID Shadow-AI grants.
pub fn build_demo_report(catalog: &Catalog) -> Result<BlastRadiusReport> {
    let demo_json = include_str!("../../examples/demo_grants.json");
    let bundle: TenantGrantBundle = serde_json::from_str(demo_json)?;

    let mut acc = ScanAccumulator::with_org(&bundle.tenant);

    // 1. Add synthetic external web surface findings (checkout + review + tag manager).
    let base_url = url::Url::parse("https://acme-health.com.au")?;
    let demo_html = r#"
        <!doctype html>
        <html>
          <head>
            <script src="https://www.googletagmanager.com/gtm.js?id=GTM-ACME99"></script>
            <script src="https://display.ugc.bazaarvoice.com/static/acme/bvapi.js"></script>
            <script src="https://static.hotjar.com/c/hotjar-88123.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/checkout-helper@latest/dist/bundle.min.js"></script>
          </head>
          <body>
            <iframe src="https://bookings.thirdparty-clinic-portal.example/embed/acme"></iframe>
            <form action="https://forms.typeform.com/to/patient-intake-au"></form>
          </body>
        </html>
    "#;
    let empty_headers = reqwest::header::HeaderMap::new();
    crate::scanner::external::audit_headers(
        "acme-health.com.au",
        &empty_headers,
        catalog,
        &mut acc,
    );
    crate::scanner::external::audit_html(
        &base_url,
        "acme-health.com.au",
        demo_html,
        catalog,
        &mut acc,
    );

    // 2. Add a realistic exposed BI portal node/finding.
    acc.add_vendor_edge(
        "portal:metabase-acme-health-com-au",
        "metabase.acme-health.com.au",
        NodeKind::SubdomainPortal,
        "Analytics & BI",
        Severity::Critical,
        "exposes_portal",
        "metabase.acme-health.com.au resolves to 203.0.113.42",
        Some((
            "asset:external-portal",
            "Publicly Reachable Analytics / BI Portal",
        )),
        vec!["subdomain-probe".to_string()],
    );
    acc.findings.push(Finding {
        id: String::new(),
        rule_id: "DNS-SUB-001".into(),
        fingerprint: Finding::compute_fingerprint("DNS-SUB-001", "metabase.acme-health.com.au", "Analytics & BI"),
        title: "Internet-resolvable sensitive portal subdomain (metabase.acme-health.com.au)".into(),
        surface: Surface::ExternalDns,
        severity: Severity::Critical,
        vendor: "metabase.acme-health.com.au".into(),
        category: "Analytics & BI".into(),
        description: "Analytics/BI portal resolves publicly on the internet. Exposed BI tools frequently connect directly to production customer/patient databases.".into(),
        evidence: "metabase.acme-health.com.au -> 203.0.113.42".into(),
        blast_radius_impact: "Single CVE or credential leak grants direct read access to warehouse PII.".into(),
        remediation: "Move metabase.acme-health.com.au behind SSO/Zero-Trust Access (Cloudflare Access / Tailscale / VPN) and enforce patch SLAs.".into(),
        remediation_cmd: None,
    });

    // 3. Evaluate internal Entra ID / Shadow AI OAuth grants.
    evaluate_grants(&bundle, catalog, &mut acc);

    Ok(BlastRadiusReport::new(
        bundle.tenant,
        acc.nodes,
        acc.edges,
        acc.findings,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_report_combines_external_and_shadow_ai_surfaces() {
        let catalog = Catalog::load(None).unwrap();
        let report = build_demo_report(&catalog).unwrap();
        assert_eq!(report.target, "acme-health.com.au");
        assert!(report.summary.critical_count >= 3);
        assert!(report.summary.shadow_ai_apps >= 3);
        assert!(report.summary.total_vendors >= 8);
    }
}
