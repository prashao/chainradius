use crate::catalog::Catalog;
use crate::model::{Finding, NodeKind, Severity, Surface};
use crate::scanner::{slugify, ScanAccumulator};
use anyhow::{Context, Result};
use hickory_resolver::TokioAsyncResolver;
use std::collections::BTreeSet;

pub async fn scan_dns(
    domain: &str,
    catalog: &Catalog,
    probe_subdomains: bool,
    acc: &mut ScanAccumulator,
) -> Result<()> {
    let raw_host = domain
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(domain)
        .trim_end_matches('.')
        .to_ascii_lowercase();

    // Always run DNS TXT/SPF/DMARC/MX and subdomain probes against the registrable apex domain
    // (e.g., `www.example.com` -> `example.com`) so we never query `_dmarc.www.example.com`.
    let clean_domain = crate::scanner::external::registrable_domain(&raw_host);

    let resolver = TokioAsyncResolver::tokio_from_system_conf()
        .context("failed initializing system DNS resolver")?;

    // 1. Inspect TXT records (SPF vendors + SaaS/AI domain verification tokens).
    match resolver.txt_lookup(clean_domain.as_str()).await {
        Ok(txt_lookup) => {
            let mut saw_spf = false;
            let mut spf_vendors = BTreeSet::new();
            let mut txt_vendors = BTreeSet::new();

            for record in txt_lookup.iter() {
                let txt: String = record
                    .txt_data()
                    .iter()
                    .map(|bytes| String::from_utf8_lossy(bytes))
                    .collect();

                let txt_lc = txt.to_ascii_lowercase();

                if txt_lc.starts_with("v=spf1") {
                    saw_spf = true;
                    parse_spf(&clean_domain, &txt, catalog, &mut spf_vendors, acc);
                } else if let Some(sig) = catalog.match_txt_verification(&txt) {
                    if txt_vendors.insert(sig.name.clone()) {
                        let sev = Severity::from_str_lossy(&sig.data_sensitivity);
                        let is_ai = sig.category.contains("AI");
                        let vid = format!("vendor:{}", slugify(&sig.name));
                        acc.add_vendor_edge(
                            &vid,
                            &sig.name,
                            if is_ai {
                                NodeKind::AiAgent
                            } else {
                                NodeKind::ThirdPartyVendor
                            },
                            &sig.category,
                            sev,
                            "dns_verified_saas",
                            &format!("DNS TXT verification record on {clean_domain}"),
                            Some((
                                "asset:corporate-domain",
                                "Corporate Domain & Workspace Identity",
                            )),
                            vec!["dns-txt".to_string()],
                        );

                        if is_ai {
                            let evidence =
                                format!("DNS TXT verification for {} on {clean_domain}", sig.name);
                            acc.findings.push(Finding {
                                id: String::new(),
                                rule_id: "DNS-AI-001".into(),
                                fingerprint: Finding::compute_fingerprint(
                                    "DNS-AI-001",
                                    &sig.name,
                                    &clean_domain,
                                ),
                                title: format!("Verified AI vendor footprint in DNS ({})", sig.name),
                                surface: Surface::ShadowAi,
                                severity: Severity::Medium,
                                vendor: sig.name.clone(),
                                category: sig.category.clone(),
                                description: format!(
                                    "A domain verification TXT record confirms an active {} organization tied to {clean_domain}. {}",
                                    sig.name, sig.risk_note
                                ),
                                evidence,
                                blast_radius_impact: "Employees may authenticate with corporate identities and upload proprietary or customer data.".into(),
                                remediation: "Confirm SSO enforcement, zero-data-retention policies, and OAuth connector approvals for this AI workspace.".into(),
                                remediation_cmd: None,
                            });
                        }
                    }
                }
            }

            if !saw_spf {
                add_missing_spf(&clean_domain, acc);
            }
        }
        Err(_) => add_missing_spf(&clean_domain, acc),
    }

    // 1b. Inspect MX records to attribute hosted email / mail security vendors.
    if let Ok(mx_lookup) = resolver.mx_lookup(clean_domain.as_str()).await {
        let mut seen_mx = BTreeSet::new();
        for mx in mx_lookup.iter() {
            let exch = mx
                .exchange()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let mx_vendor = match_mx_provider(&exch);
            if let Some((vname, category, sev)) = mx_vendor {
                if seen_mx.insert(vname.to_string()) {
                    let vid = format!("vendor:{}", slugify(vname));
                    acc.add_vendor_edge(
                        &vid,
                        vname,
                        NodeKind::ThirdPartyVendor,
                        category,
                        sev,
                        "mx_mail_provider",
                        &format!("MX -> {exch}"),
                        Some(("asset:corporate-email", "Corporate Email & Identity")),
                        vec!["dns-mx".to_string()],
                    );
                }
            }
        }
    }

    // 2. Inspect DMARC policy (_dmarc.<domain>).
    let dmarc_host = format!("_dmarc.{clean_domain}");
    match resolver.txt_lookup(dmarc_host.as_str()).await {
        Ok(dmarc_lookup) => {
            let dmarc_txt = dmarc_lookup
                .iter()
                .map(|r| {
                    r.txt_data()
                        .iter()
                        .map(|b| String::from_utf8_lossy(b))
                        .collect::<String>()
                })
                .find(|s| s.to_ascii_lowercase().starts_with("v=dmarc1"));

            match dmarc_txt {
                Some(policy) if policy.to_ascii_lowercase().contains("p=none") => {
                    acc.findings.push(Finding {
                        id: String::new(),
                        rule_id: "DNS-EMAIL-002".into(),
                        fingerprint: Finding::compute_fingerprint("DNS-EMAIL-002", &clean_domain, "p=none"),
                        title: "DMARC policy is monitor-only (p=none)".into(),
                        surface: Surface::ExternalDns,
                        severity: Severity::Medium,
                        vendor: clean_domain.clone(),
                        category: "Email Trust Boundary".into(),
                        description: format!("DMARC record `{policy}` does not reject or quarantine spoofed mail."),
                        evidence: policy,
                        blast_radius_impact: "Enables high-trust phishing against customers, staff, and suppliers.".into(),
                        remediation: "Progress DMARC policy from `p=none` to `p=quarantine` and then `p=reject`.".into(),
                        remediation_cmd: None,
                    });
                }
                None => add_missing_dmarc(&clean_domain, acc),
                _ => {}
            }
        }
        Err(_) => add_missing_dmarc(&clean_domain, acc),
    }

    // 3. Optional high-signal SaaS / analytics / portal subdomain discovery.
    if probe_subdomains {
        let mut tasks = Vec::new();
        for probe in &catalog.vendors.probe_subdomains {
            let host = format!("{}.{clean_domain}", probe.prefix);
            let res = resolver.clone();
            let probe_clone = probe.clone();
            tasks.push(tokio::spawn(async move {
                let resolved = res.lookup_ip(host.as_str()).await.ok();
                (host, probe_clone, resolved)
            }));
        }

        for handle in tasks {
            if let Ok((host, probe, Some(ips))) = handle.await {
                let ip_list: Vec<String> = ips.iter().take(2).map(|ip| ip.to_string()).collect();
                let sev = Severity::from_str_lossy(&probe.risk);
                let evidence = format!("{host} resolves to {}", ip_list.join(", "));
                let nid = format!("portal:{}", slugify(&host));
                acc.add_vendor_edge(
                    &nid,
                    &host,
                    NodeKind::SubdomainPortal,
                    &probe.category,
                    sev,
                    "exposes_portal",
                    &evidence,
                    Some((
                        "asset:external-portal",
                        "Publicly Reachable SaaS / Analytics Portal",
                    )),
                    vec!["subdomain-probe".to_string()],
                );

                if sev >= Severity::High {
                    acc.findings.push(Finding {
                        id: String::new(),
                        rule_id: "DNS-SUB-001".into(),
                        fingerprint: Finding::compute_fingerprint("DNS-SUB-001", &host, &probe.category),
                        title: format!("Internet-resolvable sensitive portal subdomain ({host})"),
                        surface: Surface::ExternalDns,
                        severity: sev,
                        vendor: host.clone(),
                        category: probe.category.clone(),
                        description: format!("Subdomain {host} ({}) resolves publicly. Analytics, booking, loyalty, and staging portals are top initial-access vectors in third-party breaches.", probe.category),
                        evidence,
                        blast_radius_impact: "Exposed admin/BI/third-party portals often hold direct read credentials to customer databases.".into(),
                        remediation: "Verify SSO/MFA enforcement, patch status, and move internal BI/staging portals behind VPN or Zero-Trust Access.".into(),
                        remediation_cmd: None,
                    });
                }
            }
        }
    }

    Ok(())
}

fn parse_spf(
    domain: &str,
    spf: &str,
    catalog: &Catalog,
    seen: &mut BTreeSet<String>,
    acc: &mut ScanAccumulator,
) {
    let mut include_count = 0usize;
    for token in spf.split_whitespace() {
        let tok_lc = token.to_ascii_lowercase();
        if let Some(inc) = tok_lc.strip_prefix("include:") {
            include_count += 1;
            let (vendor_name, category, sev) = match catalog.match_spf_include(inc) {
                Some(sig) => (
                    sig.name.clone(),
                    sig.category.clone(),
                    Severity::from_str_lossy(&sig.data_sensitivity),
                ),
                None => (
                    inc.to_string(),
                    "External Email Sender (SPF)".to_string(),
                    Severity::Medium,
                ),
            };
            if seen.insert(vendor_name.clone()) {
                let vid = format!("vendor:{}", slugify(&vendor_name));
                acc.add_vendor_edge(
                    &vid,
                    &vendor_name,
                    NodeKind::ThirdPartyVendor,
                    &category,
                    sev,
                    "spf_authorizes_mail",
                    &format!("SPF include:{inc}"),
                    Some(("asset:domain-email", "Authoritative Domain Email Sending")),
                    vec!["spf".to_string()],
                );
            }
        }
    }

    if spf.to_ascii_lowercase().contains("+all") {
        acc.findings.push(Finding {
            id: String::new(),
            rule_id: "DNS-EMAIL-003".into(),
            fingerprint: Finding::compute_fingerprint("DNS-EMAIL-003", domain, "+all"),
            title: "Permissive SPF `+all` allows any server on the internet to spoof domain".into(),
            surface: Surface::ExternalDns,
            severity: Severity::Critical,
            vendor: domain.to_string(),
            category: "Email Trust Boundary".into(),
            description: "SPF ends with `+all`, authorizing every IP address globally to send mail as your domain.".into(),
            evidence: spf.to_string(),
            blast_radius_impact: "Complete breakdown of sender authentication.".into(),
            remediation: "Change `+all` to `-all` or `~all` immediately.".into(),
            remediation_cmd: None,
        });
    } else if include_count >= 8 {
        acc.findings.push(Finding {
            id: String::new(),
            rule_id: "DNS-EMAIL-004".into(),
            fingerprint: Finding::compute_fingerprint("DNS-EMAIL-004", domain, "spf-sprawl"),
            title: format!("High third-party email sender sprawl ({include_count} SPF includes)"),
            surface: Surface::ExternalDns,
            severity: Severity::Medium,
            vendor: domain.to_string(),
            category: "Vendor Sprawl".into(),
            description: format!("SPF delegates sending authority to {include_count} external include chains (close to or exceeding the 10-lookup RFC 7208 limit)."),
            evidence: spf.to_string(),
            blast_radius_impact: "Broad third-party mail sending surface increases phishing risk and may cause SPF PermError.".into(),
            remediation: "Audit and decommission unused marketing/SaaS senders from SPF and enforce per-vendor DKIM.".into(),
            remediation_cmd: None,
        });
    }
}

fn add_missing_spf(domain: &str, acc: &mut ScanAccumulator) {
    let evidence = format!("No v=spf1 TXT record on {domain}");
    acc.findings.push(Finding {
        id: String::new(),
        rule_id: "DNS-EMAIL-001".into(),
        fingerprint: Finding::compute_fingerprint("DNS-EMAIL-001", domain, &evidence),
        title: "Missing SPF record on root domain".into(),
        surface: Surface::ExternalDns,
        severity: Severity::High,
        vendor: domain.to_string(),
        category: "Email Trust Boundary".into(),
        description: "No SPF record was found on the apex domain, simplifying domain spoofing and social-engineering phishing.".into(),
        evidence,
        blast_radius_impact: "Attackers can spoof executive/vendor emails from your domain.".into(),
        remediation: "Publish a strict `v=spf1 ... -all` TXT record listing only approved senders.".into(),
        remediation_cmd: None,
    });
}

fn match_mx_provider(exchange: &str) -> Option<(&'static str, &'static str, Severity)> {
    let rules: [(&str, &str, &str, Severity); 8] = [
        (
            "google.com",
            "Google Workspace",
            "Identity & Productivity",
            Severity::High,
        ),
        (
            "googlemail.com",
            "Google Workspace",
            "Identity & Productivity",
            Severity::High,
        ),
        (
            "protection.outlook.com",
            "Microsoft 365 / Entra",
            "Identity & Productivity",
            Severity::High,
        ),
        (
            "mimecast.com",
            "Mimecast",
            "Email Security Gateway",
            Severity::Medium,
        ),
        (
            "pphosted.com",
            "Proofpoint",
            "Email Security Gateway",
            Severity::Medium,
        ),
        (
            "zoho.",
            "Zoho Mail",
            "Identity & Productivity",
            Severity::Medium,
        ),
        (
            "barracudanetworks.com",
            "Barracuda",
            "Email Security Gateway",
            Severity::Medium,
        ),
        (
            "secureserver.net",
            "GoDaddy Mail",
            "Hosted Email",
            Severity::Medium,
        ),
    ];
    for (needle, name, cat, sev) in rules {
        if exchange.contains(needle) {
            return Some((name, cat, sev));
        }
    }
    None
}

fn add_missing_dmarc(domain: &str, acc: &mut ScanAccumulator) {
    let evidence = format!("No DMARC TXT record at _dmarc.{domain}");
    acc.findings.push(Finding {
        id: String::new(),
        rule_id: "DNS-EMAIL-002".into(),
        fingerprint: Finding::compute_fingerprint("DNS-EMAIL-002", domain, "missing-dmarc"),
        title: "Missing DMARC record".into(),
        surface: Surface::ExternalDns,
        severity: Severity::High,
        vendor: domain.to_string(),
        category: "Email Trust Boundary".into(),
        description: "No DMARC record is published at _dmarc.<domain>.".into(),
        evidence,
        blast_radius_impact: "Receiving mail servers have no policy to block spoofed messages impersonating your brand.".into(),
        remediation: "Publish a DMARC TXT record starting with `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>`.".into(),
        remediation_cmd: None,
    });
}
