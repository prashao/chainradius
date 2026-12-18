use crate::catalog::Catalog;
use crate::model::{BlastRadiusReport, NodeKind};
use crate::scanner::browser::BrowserSession;
use crate::scanner::external::HttpScanOutcome;
use crate::scanner::{dns, external, ScanAccumulator};
use anyhow::{Context, Result};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub struct BatchTarget {
    pub domain: String,
    pub sector: String,
}

#[derive(Debug, Clone)]
pub struct BatchBrowserOptions {
    pub enabled: bool,
    pub chrome_bin: Option<PathBuf>,
    pub wait_secs: u64,
    pub extra_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorPrevalence {
    pub vendor: String,
    pub count: usize,
    pub pct_of_cohort: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorStats {
    pub sector: String,
    pub domains: usize,
    pub avg_score: f64,
    pub avg_vendors: f64,
    pub ai_dns_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainDigest {
    pub domain: String,
    pub sector: String,
    pub http_status: String,
    pub score: u32,
    pub grade: String,
    pub vendors: usize,
    pub ai_vendors: usize,
    pub runtime_scripts: usize,
    pub runtime_sinks: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchBenchmarkReport {
    pub total_targets: usize,
    pub http_scanned: usize,
    pub http_waf_blocked: usize,
    pub http_timeout: usize,
    pub http_connect_error: usize,
    pub browser_scanned: usize,
    pub total_runtime_scripts: usize,
    pub avg_runtime_scripts_per_org: f64,
    pub fourth_party_chain_orgs: usize,
    pub fourth_party_chain_pct: f64,
    pub runtime_data_sink_orgs: usize,
    pub runtime_data_sink_pct: f64,
    pub avg_blast_radius_score: f64,
    pub avg_vendors_per_org: f64,
    pub grade_distribution: BTreeMap<String, usize>,
    pub missing_csp_count: usize,
    pub missing_csp_pct_of_http: f64,
    pub weak_csp_count: usize,
    pub weak_csp_pct_of_http: f64,
    pub missing_dmarc_count: usize,
    pub missing_dmarc_pct: f64,
    pub monitor_only_dmarc_count: usize,
    pub monitor_only_dmarc_pct: f64,
    pub missing_spf_count: usize,
    pub missing_spf_pct: f64,
    pub spf_sprawl_count: usize,
    pub unsigned_script_or_tag_mgr_count: usize,
    pub unsigned_script_or_tag_mgr_pct_of_http: f64,
    pub verified_ai_dns_count: usize,
    pub verified_ai_dns_pct: f64,
    pub x_powered_by_count: usize,
    pub top_vendors: Vec<VendorPrevalence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_fourth_party_chains: Vec<VendorPrevalence>,
    pub sector_breakdown: Vec<SectorStats>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<DomainDigest>,
}

pub fn load_targets(path: &Path) -> Result<Vec<BatchTarget>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading domain list {}", path.display()))?;
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, ',');
        let domain = parts.next().unwrap_or("").trim().to_string();
        let sector = parts
            .next()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Unspecified".to_string());
        if !domain.is_empty() && seen.insert(domain.to_ascii_lowercase()) {
            targets.push(BatchTarget { domain, sector });
        }
    }
    Ok(targets)
}

pub async fn run_batch(
    targets: Vec<BatchTarget>,
    catalog: Arc<Catalog>,
    concurrency: usize,
    timeout_secs: u64,
    custom_headers: Arc<HeaderMap>,
    browser_opts: BatchBrowserOptions,
    anonymize: bool,
) -> Result<BatchBenchmarkReport> {
    let browser_session = if browser_opts.enabled {
        Some(Arc::new(
            BrowserSession::launch(browser_opts.chrome_bin.as_deref()).await?,
        ))
    } else {
        None
    };

    let effective_concurrency = if browser_session.is_some() {
        concurrency.clamp(1, 6)
    } else {
        concurrency.max(1)
    };
    let sem = Arc::new(Semaphore::new(effective_concurrency));
    let extra_headers = Arc::new(browser_opts.extra_headers);
    let wait_secs = browser_opts.wait_secs;
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let permit = sem.clone().acquire_owned().await?;
        let cat = catalog.clone();
        let hdrs = custom_headers.clone();
        let b_sess = browser_session.clone();
        let b_hdrs = extra_headers.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let clean_target = target
                .domain
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(&target.domain)
                .to_string();

            let mut acc = ScanAccumulator::with_org(&clean_target);

            // Passive homepage GET with classified outcome (2xx / WAF-blocked / Timeout / ConnectError).
            let http_outcome =
                external::scan_web(&target.domain, &cat, timeout_secs, &hdrs, &mut acc)
                    .await
                    .unwrap_or_else(|e| HttpScanOutcome::ConnectError(e.to_string()));

            // Optional headless Chrome runtime pass (captures GTM/SPA 4th-party scripts & data sinks).
            let (browser_ok, rt_scripts, rt_sinks) = if let Some(sess) = &b_sess {
                match sess
                    .scan_domain(&target.domain, &cat, wait_secs, &b_hdrs, &mut acc)
                    .await
                {
                    Ok(out) => (true, out.scripts, out.sinks),
                    Err(_) => (false, vec![], vec![]),
                }
            } else {
                (false, vec![], vec![])
            };

            // Always run passive public apex DNS scan (TXT, SPF, DMARC, MX — no subdomain probing).
            let _ = dns::scan_dns(&clean_target, &cat, false, &mut acc).await;

            let report = BlastRadiusReport::with_runtime(
                clean_target,
                acc.nodes,
                acc.edges,
                acc.findings,
                rt_scripts,
                rt_sinks,
            );
            (target, http_outcome, browser_ok, report)
        }));
    }

    let mut results: Vec<(BatchTarget, HttpScanOutcome, bool, BlastRadiusReport)> = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }

    Ok(aggregate_results(results, anonymize))
}

fn aggregate_results(
    results: Vec<(BatchTarget, HttpScanOutcome, bool, BlastRadiusReport)>,
    anonymize: bool,
) -> BatchBenchmarkReport {
    let total = results.len();
    let mut http_scanned = 0usize;
    let mut http_waf_blocked = 0usize;
    let mut http_timeout = 0usize;
    let mut http_connect_error = 0usize;
    let mut browser_scanned = 0usize;
    let mut total_runtime_scripts = 0usize;
    let mut fourth_party_chain_orgs = 0usize;
    let mut runtime_data_sink_orgs = 0usize;

    let mut total_score = 0u64;
    let mut total_vendors = 0usize;
    let mut grades: BTreeMap<String, usize> = BTreeMap::new();

    let mut missing_csp = 0usize;
    let mut weak_csp = 0usize;
    let mut missing_dmarc = 0usize;
    let mut monitor_dmarc = 0usize;
    let mut missing_spf = 0usize;
    let mut spf_sprawl = 0usize;
    let mut unsigned_js_or_tm = 0usize;
    let mut verified_ai_dns = 0usize;
    let mut x_powered_by = 0usize;

    let mut vendor_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut chain_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut sector_accum: BTreeMap<String, (usize, u64, usize, usize)> = BTreeMap::new();
    let mut digests = Vec::new();

    for (target, http_outcome, browser_ok, report) in results {
        let http_status_label = match &http_outcome {
            HttpScanOutcome::Ok2xx => {
                http_scanned += 1;
                "2xx".to_string()
            }
            HttpScanOutcome::WafOrBlocked(code) => {
                http_waf_blocked += 1;
                format!("waf_or_blocked_{code}")
            }
            HttpScanOutcome::Timeout => {
                http_timeout += 1;
                "timeout".to_string()
            }
            HttpScanOutcome::ConnectError(_) => {
                http_connect_error += 1;
                "connect_error".to_string()
            }
        };

        if browser_ok {
            browser_scanned += 1;
            total_runtime_scripts += report.runtime_scripts.len();
            if !report.runtime_sinks.is_empty() {
                runtime_data_sink_orgs += 1;
            }
            let mut org_chains: BTreeSet<String> = BTreeSet::new();
            for s in &report.runtime_scripts {
                if s.is_fourth_party {
                    if let Some(iv) = &s.initiator_vendor {
                        org_chains.insert(format!("{iv} -> {}", s.vendor));
                    }
                }
            }
            if !org_chains.is_empty() {
                fourth_party_chain_orgs += 1;
                for c in org_chains {
                    *chain_counts.entry(c).or_insert(0) += 1;
                }
            }
        }

        total_score += report.summary.blast_radius_score as u64;
        total_vendors += report.summary.total_vendors;
        *grades.entry(report.summary.risk_grade.clone()).or_insert(0) += 1;

        let rule_ids: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        let has_missing_dmarc = report
            .findings
            .iter()
            .any(|f| f.rule_id == "DNS-EMAIL-002" && f.title.contains("Missing DMARC"));
        let has_monitor_dmarc = report
            .findings
            .iter()
            .any(|f| f.rule_id == "DNS-EMAIL-002" && f.title.contains("p=none"));

        if rule_ids.contains("WEB-CSP-001") {
            missing_csp += 1;
        }
        if rule_ids.contains("WEB-CSP-002") {
            weak_csp += 1;
        }
        if has_missing_dmarc {
            missing_dmarc += 1;
        }
        if has_monitor_dmarc {
            monitor_dmarc += 1;
        }
        if rule_ids.contains("DNS-EMAIL-001") {
            missing_spf += 1;
        }
        if rule_ids.contains("DNS-EMAIL-004") {
            spf_sprawl += 1;
        }
        if rule_ids.contains("WEB-JS-002") || rule_ids.contains("WEB-JS-003") {
            unsigned_js_or_tm += 1;
        }
        let has_ai_dns = rule_ids.contains("DNS-AI-001") || report.summary.shadow_ai_apps > 0;
        if has_ai_dns {
            verified_ai_dns += 1;
        }
        if rule_ids.contains("WEB-HDR-002") {
            x_powered_by += 1;
        }

        // Count unique vendors per org for concentration risk.
        let org_vendors: BTreeSet<String> = report
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    n.kind,
                    NodeKind::ThirdPartyVendor | NodeKind::AiAgent | NodeKind::SubdomainPortal
                )
            })
            .map(|n| n.label.clone())
            .collect();
        for v in org_vendors {
            *vendor_counts.entry(v).or_insert(0) += 1;
        }

        let sec = sector_accum
            .entry(target.sector.clone())
            .or_insert((0, 0, 0, 0));
        sec.0 += 1;
        sec.1 += report.summary.blast_radius_score as u64;
        sec.2 += report.summary.total_vendors;
        if has_ai_dns {
            sec.3 += 1;
        }

        if !anonymize {
            digests.push(DomainDigest {
                domain: report.target,
                sector: target.sector,
                http_status: http_status_label,
                score: report.summary.blast_radius_score,
                grade: report.summary.risk_grade,
                vendors: report.summary.total_vendors,
                ai_vendors: report.summary.shadow_ai_apps,
                runtime_scripts: report.runtime_scripts.len(),
                runtime_sinks: report.runtime_sinks.len(),
                critical: report.summary.critical_count,
                high: report.summary.high_count,
                medium: report.summary.medium_count,
                low: report.summary.low_count,
            });
        }
    }

    let pct = |num: usize, denom: usize| -> f64 {
        if denom == 0 {
            0.0
        } else {
            ((num as f64 / denom as f64) * 1000.0).round() / 10.0
        }
    };

    let mut top_vendors: Vec<VendorPrevalence> = vendor_counts
        .into_iter()
        .map(|(vendor, count)| VendorPrevalence {
            vendor,
            count,
            pct_of_cohort: pct(count, total),
        })
        .collect();
    top_vendors.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.vendor.cmp(&b.vendor)));
    top_vendors.truncate(20);

    let mut top_fourth_party_chains: Vec<VendorPrevalence> = chain_counts
        .into_iter()
        .map(|(vendor, count)| VendorPrevalence {
            vendor,
            count,
            pct_of_cohort: pct(count, browser_scanned),
        })
        .collect();
    top_fourth_party_chains
        .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.vendor.cmp(&b.vendor)));
    top_fourth_party_chains.truncate(15);

    let mut sector_breakdown: Vec<SectorStats> = sector_accum
        .into_iter()
        .map(|(sector, (cnt, score_sum, v_sum, ai_cnt))| SectorStats {
            sector,
            domains: cnt,
            avg_score: ((score_sum as f64 / cnt.max(1) as f64) * 10.0).round() / 10.0,
            avg_vendors: ((v_sum as f64 / cnt.max(1) as f64) * 10.0).round() / 10.0,
            ai_dns_pct: pct(ai_cnt, cnt),
        })
        .collect();
    sector_breakdown.sort_by(|a, b| {
        b.avg_score
            .partial_cmp(&a.avg_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    digests.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.domain.cmp(&b.domain)));

    BatchBenchmarkReport {
        total_targets: total,
        http_scanned,
        http_waf_blocked,
        http_timeout,
        http_connect_error,
        browser_scanned,
        total_runtime_scripts,
        avg_runtime_scripts_per_org: if browser_scanned == 0 {
            0.0
        } else {
            ((total_runtime_scripts as f64 / browser_scanned as f64) * 10.0).round() / 10.0
        },
        fourth_party_chain_orgs,
        fourth_party_chain_pct: pct(fourth_party_chain_orgs, browser_scanned),
        runtime_data_sink_orgs,
        runtime_data_sink_pct: pct(runtime_data_sink_orgs, browser_scanned),
        avg_blast_radius_score: if total == 0 {
            0.0
        } else {
            ((total_score as f64 / total as f64) * 10.0).round() / 10.0
        },
        avg_vendors_per_org: if total == 0 {
            0.0
        } else {
            ((total_vendors as f64 / total as f64) * 10.0).round() / 10.0
        },
        grade_distribution: grades,
        missing_csp_count: missing_csp,
        missing_csp_pct_of_http: pct(missing_csp, http_scanned),
        weak_csp_count: weak_csp,
        weak_csp_pct_of_http: pct(weak_csp, http_scanned),
        missing_dmarc_count: missing_dmarc,
        missing_dmarc_pct: pct(missing_dmarc, total),
        monitor_only_dmarc_count: monitor_dmarc,
        monitor_only_dmarc_pct: pct(monitor_dmarc, total),
        missing_spf_count: missing_spf,
        missing_spf_pct: pct(missing_spf, total),
        spf_sprawl_count: spf_sprawl,
        unsigned_script_or_tag_mgr_count: unsigned_js_or_tm,
        unsigned_script_or_tag_mgr_pct_of_http: pct(unsigned_js_or_tm, http_scanned),
        verified_ai_dns_count: verified_ai_dns,
        verified_ai_dns_pct: pct(verified_ai_dns, total),
        x_powered_by_count: x_powered_by,
        top_vendors,
        top_fourth_party_chains,
        sector_breakdown,
        domains: digests,
    }
}

pub fn to_markdown(r: &BatchBenchmarkReport, title: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {title}\n\n"));
    out.push_str(&format!(
        "- **Cohort scanned (passive homepage GET + public apex DNS):** {} organisations\n\
         - **HTTP Outcomes:** {} returned HTTP 2xx | {} WAF/bot-blocked (non-2xx) | {} timed out | {} DNS/connect error *(public apex DNS analysed for all {})*\n",
        r.total_targets,
        r.http_scanned,
        r.http_waf_blocked,
        r.http_timeout,
        r.http_connect_error,
        r.total_targets,
    ));
    if r.browser_scanned > 0 {
        out.push_str(&format!(
            "- **Runtime Browser Pass (Chrome CDP):** {} organisations rendered | **{}** total third-party JS scripts executed (avg **{}** per org)\n",
            r.browser_scanned, r.total_runtime_scripts, r.avg_runtime_scripts_per_org
        ));
    }
    out.push_str(&format!(
        "- **Average Blast-Radius Score:** {}/100 | **Avg third-party vendors per org:** {}\n\n",
        r.avg_blast_radius_score, r.avg_vendors_per_org
    ));

    out.push_str("## Headline Exposure Metrics\n\n");
    out.push_str("| Metric | Count | % of Applicable Cohort |\n| --- | ---: | ---: |\n");
    out.push_str(&format!(
        "| Missing `Content-Security-Policy` (of HTTP 2xx) | {} / {} | {}% |\n",
        r.missing_csp_count, r.http_scanned, r.missing_csp_pct_of_http
    ));
    out.push_str(&format!(
        "| Weakened CSP (`unsafe-inline` / `unsafe-eval`, of HTTP 2xx) | {} / {} | {}% |\n",
        r.weak_csp_count, r.http_scanned, r.weak_csp_pct_of_http
    ));
    out.push_str(&format!(
        "| Unsigned 3rd-party JS or dynamic Tag Manager (of HTTP 2xx) | {} / {} | {}% |\n",
        r.unsigned_script_or_tag_mgr_count,
        r.http_scanned,
        r.unsigned_script_or_tag_mgr_pct_of_http
    ));
    if r.browser_scanned > 0 {
        out.push_str(&format!(
            "| **Runtime 4th-party JS injection chains** (`Vendor A -> Vendor B`, of browser-scanned) | {} / {} | **{}%** |\n",
            r.fourth_party_chain_orgs, r.browser_scanned, r.fourth_party_chain_pct
        ));
        out.push_str(&format!(
            "| **Live runtime 3rd-party data sinks** (`POST`/`Fetch`/`XHR`/`Beacon`, of browser-scanned) | {} / {} | **{}%** |\n",
            r.runtime_data_sink_orgs, r.browser_scanned, r.runtime_data_sink_pct
        ));
    }
    out.push_str(&format!(
        "| Missing `DMARC` record | {} / {} | {}% |\n",
        r.missing_dmarc_count, r.total_targets, r.missing_dmarc_pct
    ));
    out.push_str(&format!(
        "| Monitor-only `DMARC` (`p=none`) | {} / {} | {}% |\n",
        r.monitor_only_dmarc_count, r.total_targets, r.monitor_only_dmarc_pct
    ));
    out.push_str(&format!(
        "| Missing `SPF` record | {} / {} | {}% |\n",
        r.missing_spf_count, r.total_targets, r.missing_spf_pct
    ));
    out.push_str(&format!(
        "| High SPF third-party sender sprawl (8+ includes) | {} / {} | {}% |\n",
        r.spf_sprawl_count,
        r.total_targets,
        if r.total_targets == 0 {
            0.0
        } else {
            ((r.spf_sprawl_count as f64 / r.total_targets as f64) * 1000.0).round() / 10.0
        }
    ));
    out.push_str(&format!(
        "| Verified AI vendor footprint in DNS (OpenAI / Anthropic) | {} / {} | {}% |\n",
        r.verified_ai_dns_count, r.total_targets, r.verified_ai_dns_pct
    ));
    out.push_str(&format!(
        "| `X-Powered-By` stack disclosure (of HTTP 2xx) | {} / {} | {}% |\n\n",
        r.x_powered_by_count,
        r.http_scanned,
        if r.http_scanned == 0 {
            0.0
        } else {
            ((r.x_powered_by_count as f64 / r.http_scanned as f64) * 1000.0).round() / 10.0
        }
    ));

    if !r.top_fourth_party_chains.is_empty() {
        out.push_str(
            "## Top Hidden 4th-Party Runtime Script Chains (`Loader -> Downstream Vendor`)\n\n",
        );
        out.push_str(
            "| 4th-Party Chain | Orgs Affected | % of Browser Cohort |\n| --- | ---: | ---: |\n",
        );
        for c in r.top_fourth_party_chains.iter().take(15) {
            out.push_str(&format!(
                "| `{}` | {} | {}% |\n",
                c.vendor, c.count, c.pct_of_cohort
            ));
        }
        out.push('\n');
    }

    out.push_str("## Third-Party Vendor Concentration Risk (Top 15)\n\n");
    out.push_str("| Vendor | Orgs Tethered | % of Cohort |\n| --- | ---: | ---: |\n");
    for v in r.top_vendors.iter().take(15) {
        out.push_str(&format!(
            "| {} | {} | {}% |\n",
            v.vendor, v.count, v.pct_of_cohort
        ));
    }

    if !r.sector_breakdown.is_empty() {
        out.push_str("\n## Exposure by Sector\n\n");
        out.push_str("| Sector | Orgs | Avg Score | Avg Vendors | Verified AI in DNS |\n| --- | ---: | ---: | ---: | ---: |\n");
        for s in &r.sector_breakdown {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {}% |\n",
                s.sector, s.domains, s.avg_score, s.avg_vendors, s.ai_dns_pct
            ));
        }
    }

    out.push_str("\n## Grade Distribution\n\n");
    for grade in ["A", "B", "C", "D", "F"] {
        let count = r.grade_distribution.get(grade).copied().unwrap_or(0);
        out.push_str(&format!("- **Grade {grade}:** {count}\n"));
    }

    out
}
