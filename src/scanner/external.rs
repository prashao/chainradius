use crate::catalog::Catalog;
use crate::model::{Finding, NodeKind, Severity, Surface};
use crate::scanner::{slugify, ScanAccumulator};
use anyhow::{anyhow, Context, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use scraper::{Html, Selector};
use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;
use url::Url;

const MAX_HTML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB safety bound

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpScanOutcome {
    Ok2xx,
    WafOrBlocked(u16),
    Timeout,
    ConnectError(String),
}

/// Parses repeatable `--header "Name: Value"` arguments into a reqwest `HeaderMap`.
pub fn parse_custom_headers(raw_headers: &[String]) -> Result<HeaderMap> {
    let mut map = HeaderMap::new();
    for entry in raw_headers {
        let (k, v) = entry.split_once(':').ok_or_else(|| {
            anyhow!("invalid header `{entry}` — expected format `Header-Name: value`")
        })?;
        let name = HeaderName::from_str(k.trim())
            .with_context(|| format!("invalid HTTP header name `{}`", k.trim()))?;
        let val = HeaderValue::from_str(v.trim())
            .with_context(|| format!("invalid HTTP header value for `{}`", k.trim()))?;
        map.append(name, val);
    }
    Ok(map)
}

pub async fn scan_web(
    domain: &str,
    catalog: &Catalog,
    timeout_secs: u64,
    custom_headers: &HeaderMap,
    acc: &mut ScanAccumulator,
) -> Result<HttpScanOutcome> {
    let target_url = if domain.starts_with("http://") || domain.starts_with("https://") {
        Url::parse(domain).context("invalid target URL")?
    } else {
        Url::parse(&format!("https://{domain}")).context("invalid target domain")?
    };

    let root_host = target_url
        .host_str()
        .context("target URL has no host")?
        .to_ascii_lowercase();
    let registrable_suffix = registrable_domain(&root_host);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!(
            "chainradius/{} (+https://github.com/prashao/chainradius; read-only supply-chain audit)",
            env!("CARGO_PKG_VERSION")
        ))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("failed building HTTP client")?;

    let send_get = |u: Url| {
        let mut req = client
            .get(u)
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            )
            .header(reqwest::header::ACCEPT_LANGUAGE, "en-AU,en;q=0.9");
        for (k, v) in custom_headers.iter() {
            req = req.header(k, v);
        }
        req.send()
    };

    // Try the requested URL first; if bare apex fails or returns non-2xx, fall back to `https://www.<host>`.
    let mut attempt = send_get(target_url.clone()).await;
    let needs_www_fallback = match &attempt {
        Err(_) => true,
        Ok(r) => !r.status().is_success(),
    };
    if needs_www_fallback && !root_host.starts_with("www.") {
        if let Ok(www_url) = Url::parse(&format!("https://www.{root_host}")) {
            let www_attempt = send_get(www_url).await;
            match (&attempt, www_attempt) {
                (_, Ok(www_resp)) if www_resp.status().is_success() => {
                    attempt = Ok(www_resp);
                }
                (Err(_), Ok(www_resp)) => {
                    attempt = Ok(www_resp);
                }
                _ => {}
            }
        }
    }

    let resp = match attempt {
        Ok(r) => r,
        Err(err) if err.is_timeout() => return Ok(HttpScanOutcome::Timeout),
        Err(err) => return Ok(HttpScanOutcome::ConnectError(err.to_string())),
    };

    let status = resp.status();
    if !status.is_success() {
        return Ok(HttpScanOutcome::WafOrBlocked(status.as_u16()));
    }

    let final_url = resp.url().clone();
    let audit_host = final_url
        .host_str()
        .unwrap_or(&root_host)
        .to_ascii_lowercase();
    let headers = resp.headers().clone();

    // Audit security headers & CSP trust boundaries.
    audit_headers(&audit_host, &headers, catalog, acc);

    // Bound response body read to avoid OOM on huge responses.
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(err) if err.is_timeout() => return Ok(HttpScanOutcome::Timeout),
        Err(err) => return Ok(HttpScanOutcome::ConnectError(err.to_string())),
    };
    let capped = if bytes.len() > MAX_HTML_BYTES {
        &bytes[..MAX_HTML_BYTES]
    } else {
        &bytes[..]
    };
    let html = String::from_utf8_lossy(capped);

    audit_html(&final_url, &registrable_suffix, &html, catalog, acc);
    Ok(HttpScanOutcome::Ok2xx)
}

pub fn audit_headers(
    root_host: &str,
    headers: &HeaderMap,
    catalog: &Catalog,
    acc: &mut ScanAccumulator,
) {
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok());

    match csp {
        None => {
            let evidence = format!("https://{root_host} missing Content-Security-Policy header");
            acc.findings.push(Finding {
                id: String::new(),
                rule_id: "WEB-CSP-001".into(),
                fingerprint: Finding::compute_fingerprint("WEB-CSP-001", root_host, &evidence),
                title: "Missing Content-Security-Policy (unrestricted third-party JS & exfiltration)".into(),
                surface: Surface::ExternalWeb,
                severity: Severity::High,
                vendor: root_host.to_string(),
                category: "Browser Trust Boundary".into(),
                description: "No Content-Security-Policy header is enforced. Any compromised third-party script can load additional payloads or exfiltrate checkout/session data to arbitrary attacker domains.".into(),
                evidence,
                blast_radius_impact: "Any single compromised JS vendor has unrestricted DOM & exfiltration reach across customer sessions.".into(),
                remediation: "Deploy a strict Content-Security-Policy allowlisting only verified script-src and connect-src origins, starting with Content-Security-Policy-Report-Only.".into(),
                remediation_cmd: None,
            });
        }
        Some(policy) => {
            let policy_lc = policy.to_ascii_lowercase();
            if policy_lc.contains("'unsafe-inline'") || policy_lc.contains("'unsafe-eval'") {
                let evidence = format!("CSP allows unsafe-inline/unsafe-eval on {root_host}");
                acc.findings.push(Finding {
                    id: String::new(),
                    rule_id: "WEB-CSP-002".into(),
                    fingerprint: Finding::compute_fingerprint("WEB-CSP-002", root_host, &evidence),
                    title: "Weakened CSP permits 'unsafe-inline' or 'unsafe-eval'".into(),
                    surface: Surface::ExternalWeb,
                    severity: Severity::Medium,
                    vendor: root_host.to_string(),
                    category: "Browser Trust Boundary".into(),
                    description: "CSP contains unsafe-inline or unsafe-eval, weakening protection against injected third-party scripts and XSS.".into(),
                    evidence,
                    blast_radius_impact: "Inline script injection or compromised tag managers can execute arbitrary code.".into(),
                    remediation: "Replace 'unsafe-inline' / 'unsafe-eval' with cryptographic nonces or SHA-256 script hashes.".into(),
                    remediation_cmd: None,
                });
            }

            // Extract third-party domains explicitly trusted by CSP directives.
            let mut seen_csp_hosts = BTreeSet::new();
            for token in policy.split(|c: char| c.is_whitespace() || c == ';') {
                let cleaned = token
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_start_matches("*.");
                if !cleaned.contains('.') || cleaned.starts_with('\'') {
                    continue;
                }
                let host = cleaned.split('/').next().unwrap_or("").to_ascii_lowercase();
                if host.is_empty() || host == root_host || !seen_csp_hosts.insert(host.clone()) {
                    continue;
                }
                if let Some(sig) = catalog.match_domain(&host) {
                    let sev = Severity::from_str_lossy(&sig.data_sensitivity);
                    let vid = format!("vendor:{}", slugify(&sig.name));
                    let kind = if sig.category.contains("AI") {
                        NodeKind::AiAgent
                    } else {
                        NodeKind::ThirdPartyVendor
                    };
                    acc.add_vendor_edge(
                        &vid,
                        &sig.name,
                        kind,
                        &sig.category,
                        sev,
                        "csp_allows",
                        &format!("CSP trusts {host}"),
                        Some(("asset:browser-dom", "Customer Browser Session & DOM")),
                        vec!["csp".to_string()],
                    );
                }
            }
        }
    }

    if headers.get("strict-transport-security").is_none() {
        let evidence = format!("https://{root_host} missing Strict-Transport-Security");
        acc.findings.push(Finding {
            id: String::new(),
            rule_id: "WEB-HDR-001".into(),
            fingerprint: Finding::compute_fingerprint("WEB-HDR-001", root_host, &evidence),
            title: "Missing HSTS header".into(),
            surface: Surface::ExternalWeb,
            severity: Severity::Low,
            vendor: root_host.to_string(),
            category: "Transport Security".into(),
            description: "Strict-Transport-Security is not set on the primary HTTPS response."
                .into(),
            evidence,
            blast_radius_impact: "Increases downgrade/MITM risk on first-visit requests.".into(),
            remediation: "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."
                .into(),
            remediation_cmd: None,
        });
    }

    // Flag version-bearing X-Powered-By / Server headers (aids automated AI/CVE fingerprinting).
    if let Some(powered) = headers.get("x-powered-by").and_then(|v| v.to_str().ok()) {
        if !powered.trim().is_empty() {
            let evidence = format!("X-Powered-By: {powered}");
            acc.findings.push(Finding {
                id: String::new(),
                rule_id: "WEB-HDR-002".into(),
                fingerprint: Finding::compute_fingerprint("WEB-HDR-002", root_host, powered),
                title: format!("Technology stack disclosed via X-Powered-By header ({powered})"),
                surface: Surface::ExternalWeb,
                severity: Severity::Low,
                vendor: root_host.to_string(),
                category: "Reconnaissance Surface".into(),
                description: "Response exposes underlying framework/runtime versions in `X-Powered-By`, making automated CVE targeting trivial.".into(),
                evidence,
                blast_radius_impact: "Accelerates automated recon and targeted framework exploitation.".into(),
                remediation: "Strip `X-Powered-By` (e.g., `poweredByHeader: false` in Next.js or `PassengerShowVersionInHeader off`).".into(),
                remediation_cmd: None,
            });
        }
    }
}

pub fn audit_html(
    base_url: &Url,
    registrable_suffix: &str,
    html: &str,
    catalog: &Catalog,
    acc: &mut ScanAccumulator,
) {
    let document = Html::parse_document(html);
    let script_sel = Selector::parse("script[src]").expect("valid script selector");
    let iframe_sel = Selector::parse("iframe[src]").expect("valid iframe selector");
    let form_sel = Selector::parse("form[action]").expect("valid form selector");

    let mut seen_scripts = BTreeSet::new();

    // Group missing-SRI scripts per host so bundled chunks (e.g. 25 Webpack chunks on one CDN host)
    // produce one crisp, high-signal finding per external host instead of noisy duplicates.
    struct HostScriptGroup {
        vendor_name: String,
        category: String,
        base_sev: Severity,
        risk_note: String,
        urls: Vec<String>,
    }
    let mut missing_sri_by_host: std::collections::BTreeMap<String, HostScriptGroup> =
        std::collections::BTreeMap::new();

    for el in document.select(&script_sel) {
        let Some(src) = el.value().attr("src") else {
            continue;
        };
        let Ok(resolved) = base_url.join(src) else {
            continue;
        };
        let Some(host) = resolved.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };

        if is_same_party(&host, registrable_suffix) {
            continue;
        }
        if !seen_scripts.insert(resolved.to_string()) {
            continue;
        }

        let has_sri = el
            .value()
            .attr("integrity")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let is_plaintext_http = resolved.scheme() == "http";

        let matched = catalog.match_domain(&host);
        let (vendor_name, category, base_sev, risk_note) = match matched {
            Some(sig) => (
                sig.name.clone(),
                sig.category.clone(),
                Severity::from_str_lossy(&sig.data_sensitivity),
                sig.risk_note.clone(),
            ),
            None => (
                host.clone(),
                "Unclassified Third-Party Script".to_string(),
                Severity::Medium,
                "Unclassified external script executes with full first-party DOM access."
                    .to_string(),
            ),
        };

        let vid = format!("vendor:{}", slugify(&vendor_name));
        acc.add_vendor_edge(
            &vid,
            &vendor_name,
            NodeKind::ThirdPartyVendor,
            &category,
            base_sev,
            "loads_script",
            resolved.as_str(),
            Some(("asset:browser-dom", "Customer Browser Session & DOM")),
            vec!["script".to_string()],
        );

        if is_plaintext_http {
            let evidence = format!("Plaintext script loaded from {}", resolved);
            acc.findings.push(Finding {
                id: String::new(),
                rule_id: "WEB-JS-001".into(),
                fingerprint: Finding::compute_fingerprint("WEB-JS-001", &vendor_name, resolved.as_str()),
                title: format!("Third-party script loaded over plaintext HTTP ({vendor_name})"),
                surface: Surface::ExternalWeb,
                severity: Severity::Critical,
                vendor: vendor_name.clone(),
                category: category.clone(),
                description: format!("External JavaScript is loaded over unencrypted HTTP from {host}."),
                evidence,
                blast_radius_impact: "Active network attackers can inject arbitrary JavaScript into customer sessions.".into(),
                remediation: "Switch the script URL to HTTPS and pin it with Subresource Integrity (SRI).".into(),
                remediation_cmd: None,
            });
        }

        if !has_sri {
            missing_sri_by_host
                .entry(host.clone())
                .and_modify(|g| g.urls.push(resolved.to_string()))
                .or_insert(HostScriptGroup {
                    vendor_name,
                    category,
                    base_sev,
                    risk_note,
                    urls: vec![resolved.to_string()],
                });
        }
    }

    for (host, grp) in missing_sri_by_host {
        let sev = if grp.category.contains("Compromised") {
            Severity::Critical
        } else if grp.base_sev >= Severity::High {
            Severity::High
        } else {
            Severity::Medium
        };

        let count = grp.urls.len();
        let sample = grp
            .urls
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let evidence = if count == 1 {
            format!("<script src=\"{sample}\"> (no integrity attribute)")
        } else {
            format!("{count} scripts from {host} without integrity (e.g., {sample})")
        };
        let title = if count == 1 {
            format!(
                "External script without Subresource Integrity ({})",
                grp.vendor_name
            )
        } else {
            format!(
                "{count} external scripts without Subresource Integrity ({} via {host})",
                grp.vendor_name
            )
        };

        acc.findings.push(Finding {
            id: String::new(),
            rule_id: "WEB-JS-002".into(),
            fingerprint: Finding::compute_fingerprint("WEB-JS-002", &grp.vendor_name, &host),
            title,
            surface: Surface::ExternalWeb,
            severity: sev,
            vendor: grp.vendor_name,
            category: grp.category,
            description: format!(
                "First-party HTML loads {count} remote JavaScript file(s) from {host} without an `integrity` hash. {}",
                grp.risk_note
            ),
            evidence,
            blast_radius_impact: "If this third-party vendor or CDN is breached, malicious JS silently runs inside your users' browser sessions (Magecart / checkout-skimmer vector).".into(),
            remediation: "Pin static scripts with `integrity=\"sha384-...\" crossorigin=\"anonymous\"`, self-host immutable bundles, or isolate dynamic widgets in sandboxed iframes.".into(),
            remediation_cmd: None,
        });
    }

    // Check cross-origin iframes (booking/payment/review widgets).
    let mut seen_iframes = BTreeSet::new();
    for el in document.select(&iframe_sel) {
        let Some(src) = el.value().attr("src") else {
            continue;
        };
        let Ok(resolved) = base_url.join(src) else {
            continue;
        };
        let Some(host) = resolved.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };
        if is_same_party(&host, registrable_suffix) || !seen_iframes.insert(host.clone()) {
            continue;
        }
        let has_sandbox = el.value().attr("sandbox").is_some();
        let (vendor_name, category) = match catalog.match_domain(&host) {
            Some(sig) => (sig.name.clone(), sig.category.clone()),
            None => (host.clone(), "External Iframe Embed".to_string()),
        };
        let vid = format!("vendor:{}", slugify(&vendor_name));
        let sev = if has_sandbox {
            Severity::Low
        } else {
            Severity::Medium
        };
        acc.add_vendor_edge(
            &vid,
            &vendor_name,
            NodeKind::ThirdPartyVendor,
            &category,
            sev,
            "embeds_iframe",
            resolved.as_str(),
            Some(("asset:customer-ui", "Customer UI & Checkout Flow")),
            vec!["iframe".to_string()],
        );
        if !has_sandbox {
            let evidence = format!("<iframe src=\"{}\"> (no sandbox attribute)", resolved);
            acc.findings.push(Finding {
                id: String::new(),
                rule_id: "WEB-IFRAME-001".into(),
                fingerprint: Finding::compute_fingerprint("WEB-IFRAME-001", &vendor_name, &host),
                title: format!("Unsandboxed third-party iframe ({vendor_name})"),
                surface: Surface::ExternalWeb,
                severity: Severity::Medium,
                vendor: vendor_name,
                category,
                description: format!("Third-party iframe from {host} is embedded without the HTML `sandbox` attribute."),
                evidence,
                blast_radius_impact: "Embedded third-party portal can trigger top-level navigation or phishing overlays if compromised.".into(),
                remediation: "Restrict the iframe with least-privilege `sandbox=\"allow-scripts allow-forms\"` attributes.".into(),
                remediation_cmd: None,
            });
        }
    }

    // Check cross-origin form submission targets (customer PII / login / checkout posts to 3rd party).
    let mut seen_forms = BTreeSet::new();
    for el in document.select(&form_sel) {
        let Some(action) = el.value().attr("action") else {
            continue;
        };
        let Ok(resolved) = base_url.join(action) else {
            continue;
        };
        let Some(host) = resolved.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };
        if is_same_party(&host, registrable_suffix) || !seen_forms.insert(host.clone()) {
            continue;
        }
        let vendor_name = catalog
            .match_domain(&host)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| host.clone());
        let evidence = format!("<form action=\"{}\"> posts user input to {host}", resolved);
        acc.findings.push(Finding {
            id: String::new(),
            rule_id: "WEB-FORM-001".into(),
            fingerprint: Finding::compute_fingerprint("WEB-FORM-001", &vendor_name, &host),
            title: format!("Form submits customer data directly to third party ({vendor_name})"),
            surface: Surface::ExternalWeb,
            severity: Severity::High,
            vendor: vendor_name.clone(),
            category: "Direct PII Submission".into(),
            description: format!("HTML form posts user-entered data directly to external host {host}."),
            evidence: evidence.clone(),
            blast_radius_impact: "Any compromise of the external form handler immediately exposes submitted customer PII.".into(),
            remediation: "Verify vendor DPA/security posture and enforce CSP `form-action` allowlisting.".into(),
            remediation_cmd: None,
        });
        let vid = format!("vendor:{}", slugify(&vendor_name));
        acc.add_vendor_edge(
            &vid,
            &vendor_name,
            NodeKind::ThirdPartyVendor,
            "Direct Form Handler",
            Severity::High,
            "submits_form_to",
            &evidence,
            Some(("asset:customer-pii", "Customer Submitted PII")),
            vec!["form".to_string()],
        );
    }

    // Detect dynamically injected third-party scripts / tag managers inside inline <script>,
    // <noscript> blocks (which html5ever treats as raw text), Next.js RSC payloads, and <link> preconnects.
    let inline_sel = Selector::parse("script:not([src]), noscript").expect("valid inline selector");
    let link_sel = Selector::parse("link[href]").expect("valid link selector");
    let mut dynamic_vendors: BTreeSet<String> = BTreeSet::new();

    // Collect already-found script vendors so we don't duplicate them.
    let already_script_vendors: BTreeSet<String> = acc
        .findings
        .iter()
        .filter(|f| f.rule_id == "WEB-JS-002")
        .map(|f| f.vendor.clone())
        .collect();

    let mut inspect_text_for_vendors = |text: &str, source_tag: &str| {
        for url_candidate in extract_https_urls(text) {
            let Ok(parsed) = Url::parse(&url_candidate) else {
                continue;
            };
            let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
                continue;
            };
            if is_same_party(&host, registrable_suffix) {
                continue;
            }
            if let Some(sig) = catalog.match_domain(&host) {
                if already_script_vendors.contains(&sig.name)
                    || !dynamic_vendors.insert(sig.name.clone())
                {
                    continue;
                }
                let sev = Severity::from_str_lossy(&sig.data_sensitivity);
                let kind = if sig.category.contains("AI") {
                    NodeKind::AiAgent
                } else {
                    NodeKind::ThirdPartyVendor
                };
                let vid = format!("vendor:{}", slugify(&sig.name));
                acc.add_vendor_edge(
                    &vid,
                    &sig.name,
                    kind,
                    &sig.category,
                    sev,
                    "injects_dynamic_vendor",
                    &url_candidate,
                    Some(("asset:browser-dom", "Customer Browser Session & DOM")),
                    vec![source_tag.to_string()],
                );

                if sev >= Severity::High {
                    let finding_sev = if sig.category.contains("Tag Manager")
                        || sig.category.contains("Session Replay")
                        || sig.category.contains("Payment")
                    {
                        Severity::High
                    } else {
                        Severity::Medium
                    };
                    let evidence = format!("Detected in <{source_tag}>: {url_candidate}");
                    acc.findings.push(Finding {
                        id: String::new(),
                        rule_id: "WEB-JS-003".into(),
                        fingerprint: Finding::compute_fingerprint("WEB-JS-003", &sig.name, &host),
                        title: format!(
                            "Dynamically loaded third-party vendor tether ({} via <{source_tag}>)",
                            sig.name
                        ),
                        surface: Surface::ExternalWeb,
                        severity: finding_sev,
                        vendor: sig.name.clone(),
                        category: sig.category.clone(),
                        description: format!(
                            "Page dynamically embeds or bootstraps {} ({host}) via <{source_tag}>. {}",
                            sig.name, sig.risk_note
                        ),
                        evidence,
                        blast_radius_impact: "Dynamic loaders and tag managers bypass static SRI checks and can pull secondary third-party scripts into customer sessions.".into(),
                        remediation: "Enforce strict CSP script-src/connect-src allowlists, lock down vendor container admin MFA, and audit downstream tags regularly.".into(),
                        remediation_cmd: None,
                    });
                }
            }
        }
    };

    for el in document.select(&inline_sel) {
        let tag = el.value().name();
        let text: String = el.text().collect();
        inspect_text_for_vendors(&text, tag);
    }

    for el in document.select(&link_sel) {
        let rel = el.value().attr("rel").unwrap_or("").to_ascii_lowercase();
        if !rel.contains("preconnect") && !rel.contains("dns-prefetch") && !rel.contains("preload")
        {
            continue;
        }
        if let Some(href) = el.value().attr("href") {
            if href.starts_with("http://") || href.starts_with("https://") {
                inspect_text_for_vendors(href, "link");
            }
        }
    }
}

fn extract_https_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("https://").or_else(|| rest.find("http://")) {
        let slice = &rest[pos..];
        let end = slice
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}' | '\\' | ',')
            })
            .unwrap_or(slice.len());
        let candidate = &slice[..end];
        if candidate.len() > 10 {
            urls.push(candidate.to_string());
        }
        rest = &slice[end.max(1)..];
    }
    urls
}

pub fn registrable_domain(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return host.to_string();
    }
    // Handle common two-level ccTLDs (e.g., .com.au, .org.au, .gov.au, .co.uk, .co.nz).
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let multi_part_tlds = [
        "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "co.uk", "org.uk", "co.nz",
        "com.sg",
    ];
    if multi_part_tlds.contains(&last_two.as_str()) && parts.len() >= 3 {
        return format!("{}.{}", parts[parts.len() - 3], last_two);
    }
    last_two
}

fn is_same_party(host: &str, registrable_suffix: &str) -> bool {
    host == registrable_suffix || host.ends_with(&format!(".{registrable_suffix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_handles_au_cctlds() {
        assert_eq!(
            registrable_domain("shop.woolworths.com.au"),
            "woolworths.com.au"
        );
        assert_eq!(registrable_domain("www.example.com"), "example.com");
    }

    #[test]
    fn html_audit_detects_third_party_script_without_sri() {
        let catalog = Catalog::load(None).unwrap();
        let mut acc = ScanAccumulator::with_org("shop.example.com.au");
        let base = Url::parse("https://shop.example.com.au").unwrap();
        let html = r#"
            <html><head>
                <script src="https://www.googletagmanager.com/gtm.js?id=GTM-123"></script>
                <script src="https://display.ugc.bazaarvoice.com/bv.js"></script>
            </head><body></body></html>
        "#;
        audit_html(&base, "example.com.au", html, &catalog, &mut acc);
        assert!(acc
            .findings
            .iter()
            .any(|f| f.vendor == "Google Tag Manager"));
        assert!(acc.findings.iter().any(|f| f.vendor == "Bazaarvoice"));
    }

    #[test]
    fn html_audit_detects_dynamic_vendor_in_noscript_and_inline_script() {
        let catalog = Catalog::load(None).unwrap();
        let mut acc = ScanAccumulator::with_org("www.example.com");
        let base = Url::parse("https://www.example.com").unwrap();
        let html = r#"
            <html><body>
              <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XYZ"></iframe></noscript>
              <script>window.__cfg = "https://static.hotjar.com/c/hotjar-1.js";</script>
            </body></html>
        "#;
        audit_html(&base, "example.com", html, &catalog, &mut acc);
        assert!(acc
            .findings
            .iter()
            .any(|f| f.vendor == "Google Tag Manager" && f.rule_id == "WEB-JS-003"));
        assert!(acc
            .findings
            .iter()
            .any(|f| f.vendor == "Hotjar / Contentsquare" && f.rule_id == "WEB-JS-003"));
    }

    #[test]
    fn parses_custom_waf_headers_and_rejects_malformed() {
        let map = parse_custom_headers(&[
            "X-ChainRadius-Scan: secret-token".to_string(),
            "X-Env: staging".to_string(),
        ])
        .unwrap();
        assert_eq!(map.get("x-chainradius-scan").unwrap(), "secret-token");
        assert_eq!(map.get("x-env").unwrap(), "staging");
        assert!(parse_custom_headers(&["MissingColon".to_string()]).is_err());
    }
}
