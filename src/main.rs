use anyhow::{Context, Result};
use chainradius::ai::{analyze_report, AiAnalyzeConfig, AiProvider};
use chainradius::batch;
use chainradius::catalog::Catalog;
use chainradius::diff::{diff_reports, exceeds_threshold};
use chainradius::model::{BlastRadiusReport, Severity};
use chainradius::report::{html, sarif, terminal};
use chainradius::scanner::{browser, dns, external, tenant, ScanAccumulator};
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "chainradius",
    version,
    about = "Read-only external + internal supply-chain & Shadow-AI blast-radius scanner"
)]
struct Cli {
    /// Optional directory containing custom vendors.json / ai_scopes.json catalog overrides.
    #[arg(long, global = true)]
    catalog_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum TenantProviderArg {
    File,
    Entra,
    Google,
}

#[derive(Clone, Copy, ValueEnum)]
enum AiProviderArg {
    Gemini,
    Vertex,
    Anthropic,
    OpenaiCompat,
}

impl From<AiProviderArg> for AiProvider {
    fn from(p: AiProviderArg) -> Self {
        match p {
            AiProviderArg::Gemini => AiProvider::Gemini,
            AiProviderArg::Vertex => AiProvider::Vertex,
            AiProviderArg::Anthropic => AiProvider::Anthropic,
            AiProviderArg::OpenaiCompat => AiProvider::OpenAiCompat,
        }
    }
}

#[derive(clap::Args, Clone)]
struct OutputFlags {
    /// Write structured JSON report to this path (use '-' for stdout).
    #[arg(long)]
    json: Option<PathBuf>,

    /// Write self-contained interactive HTML blast-radius graph to this path.
    #[arg(long)]
    html: Option<PathBuf>,

    /// Write GitHub Code Scanning SARIF 2.1.0 report to this path.
    #[arg(long)]
    sarif: Option<PathBuf>,

    /// Suppress terminal summary table (useful in CI pipes).
    #[arg(long)]
    quiet: bool,

    /// Exit with code 2 if any finding meets or exceeds this severity.
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a zero-credentials synthetic demo combining external web/DNS and Shadow-AI OAuth grants.
    Demo {
        #[command(flatten)]
        out: OutputFlags,
    },

    /// Scan a public domain's external supply-chain footprint (scripts, SRI, CSP, DNS TXT/SPF/DMARC, portals).
    Scan {
        /// Target domain or URL (e.g., example.com).
        domain: String,

        /// Probe high-signal third-party / BI / portal subdomains (metabase, loyalty, booking, staging, etc.).
        #[arg(long)]
        subdomains: bool,

        /// Skip HTTP/HTML scanning and only inspect DNS records.
        #[arg(long)]
        dns_only: bool,

        /// HTTP request timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,

        /// Custom HTTP header for authorized WAF allowlisting (repeatable, e.g. `--header "X-ChainRadius-Scan: token"`).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,

        /// Launch headless Chrome via CDP to capture runtime-injected GTM/SPA scripts (with SHA-384 hashes), 4th-party chains, runtime POST/Fetch data sinks & PCI-DSS 6.4.3/11.6.1 findings.
        #[arg(long)]
        browser: bool,

        /// Additional paths to inspect in `--browser` mode (repeatable, e.g. `--path / --path /login --path /checkout`).
        #[arg(long = "path")]
        paths: Vec<String>,

        /// Seconds to wait after page load for GTM/SPA dynamic scripts & beacons to settle (`--browser` mode).
        #[arg(long, default_value_t = 5)]
        wait_secs: u64,

        /// Explicit path to Chrome/Chromium binary (`--browser` mode; auto-discovered if omitted).
        #[arg(long)]
        chrome_bin: Option<PathBuf>,

        /// Connect to an existing Chrome DevTools WebSocket URL instead of launching Chrome (`--browser` mode).
        #[arg(long)]
        cdp_url: Option<String>,

        /// Write a standalone PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1 runtime script & data-sink manifest JSON.
        #[arg(long)]
        script_manifest: Option<PathBuf>,

        #[command(flatten)]
        out: OutputFlags,
    },

    /// Audit internal SaaS & Shadow-AI OAuth grants (Entra ID, Google Workspace, or offline JSON export).
    Tenant {
        #[arg(long, value_enum)]
        provider: TenantProviderArg,

        /// Tenant name / primary domain (required for live Entra / Google scans).
        #[arg(long, default_value = "my-tenant")]
        tenant: String,

        /// Path to offline OAuth grant export JSON (used with --provider file).
        #[arg(long)]
        input: Option<PathBuf>,

        #[command(flatten)]
        out: OutputFlags,
    },

    /// Compare two JSON scan reports to detect newly added vendors, Shadow AI grants, or escalated risk.
    Diff {
        /// Baseline JSON report path.
        baseline: PathBuf,

        /// Current JSON report path.
        current: PathBuf,

        /// Print diff as JSON instead of terminal summary.
        #[arg(long)]
        json: bool,

        /// Exit with code 2 if any newly introduced finding meets or exceeds this severity.
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
    },

    /// Run an optional AI breach-scenario & remediation briefing over a redacted JSON report (Gemini / Vertex Gemini Titanium / Anthropic / Ollama).
    Analyze {
        /// Path to a chainradius JSON report.
        report: PathBuf,

        #[arg(long, value_enum, default_value_t = AiProviderArg::Gemini)]
        provider: AiProviderArg,

        /// Model ID (defaults per provider: gemini-2.5-pro, claude-sonnet-4-5, llama3.1; pass `gemini-titanium` on Vertex for Fairwind Beacon partners).
        #[arg(long)]
        model: Option<String>,

        /// Optional custom endpoint URL (Vertex AI / Fairwind Beacon / Anthropic proxy / local Ollama).
        #[arg(long)]
        endpoint: Option<String>,

        /// Optional path to write the Markdown briefing.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Run a passive, read-only batch benchmark over a file of domains (one per line, optional `domain,sector` CSV).
    Batch {
        /// Path to domain list file.
        input: PathBuf,

        /// Max concurrent scans.
        #[arg(long, default_value_t = 10)]
        concurrency: usize,

        /// Per-request HTTP timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,

        /// Custom HTTP header for authorized WAF allowlisting (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,

        /// Also execute each domain in headless Chrome (single shared browser, isolated tabs) to capture runtime 4th-party scripts & data sinks.
        #[arg(long)]
        browser: bool,

        /// Seconds to wait after page load in `--browser` batch mode.
        #[arg(long, default_value_t = 3)]
        wait_secs: u64,

        /// Explicit path to Chrome/Chromium binary (`--browser` mode).
        #[arg(long)]
        chrome_bin: Option<PathBuf>,

        /// Strip individual domain names from JSON/Markdown output (aggregate benchmark stats only).
        #[arg(long)]
        anonymize: bool,

        /// Report title for Markdown output.
        #[arg(long, default_value = "ChainRadius Supply-Chain Benchmark Report")]
        title: String,

        /// Optional path to write aggregate JSON output.
        #[arg(long)]
        json: Option<PathBuf>,

        /// Optional path to write Markdown benchmark summary.
        #[arg(long)]
        md: Option<PathBuf>,
    },
}

fn emit_report(report: &BlastRadiusReport, out: &OutputFlags) -> Result<ExitCode> {
    if !out.quiet {
        terminal::print_report(report);
    }

    if let Some(json_path) = &out.json {
        let pretty = serde_json::to_string_pretty(report)?;
        if json_path.as_os_str() == "-" {
            println!("{pretty}");
        } else {
            fs::write(json_path, pretty).with_context(|| {
                format!("failed writing JSON report to {}", json_path.display())
            })?;
            if !out.quiet {
                eprintln!("Wrote JSON report -> {}", json_path.display());
            }
        }
    }

    if let Some(html_path) = &out.html {
        let rendered = html::to_html(report);
        fs::write(html_path, rendered)
            .with_context(|| format!("failed writing HTML report to {}", html_path.display()))?;
        if !out.quiet {
            eprintln!("Wrote interactive HTML graph -> {}", html_path.display());
        }
    }

    if let Some(sarif_path) = &out.sarif {
        let sarif_json = serde_json::to_string_pretty(&sarif::to_sarif(report))?;
        fs::write(sarif_path, sarif_json)
            .with_context(|| format!("failed writing SARIF report to {}", sarif_path.display()))?;
        if !out.quiet {
            eprintln!("Wrote SARIF 2.1.0 report -> {}", sarif_path.display());
        }
    }

    if let Some(threshold) = out.fail_on {
        if exceeds_threshold(&report.findings, threshold.into()) {
            return Ok(ExitCode::from(2));
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let catalog = Catalog::load(cli.catalog_dir.as_deref())?;

    match cli.command {
        Commands::Demo { out } => {
            let report = tenant::build_demo_report(&catalog)?;
            emit_report(&report, &out)
        }
        Commands::Scan {
            domain,
            subdomains,
            dns_only,
            timeout,
            headers,
            browser: use_browser,
            paths,
            wait_secs,
            chrome_bin,
            cdp_url,
            script_manifest,
            out,
        } => {
            let custom_headers = external::parse_custom_headers(&headers)?;
            let clean_target = domain
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(&domain)
                .to_string();

            let mut acc = ScanAccumulator::with_org(&clean_target);

            if !dns_only {
                match external::scan_web(&domain, &catalog, timeout, &custom_headers, &mut acc)
                    .await
                {
                    Ok(external::HttpScanOutcome::Ok2xx) => {}
                    Ok(external::HttpScanOutcome::WafOrBlocked(code)) => {
                        eprintln!(
                            "warning: {domain} returned HTTP {code} (WAF/bot challenge or error page) — skipping HTML/header findings; DNS scan still runs. Tip: pass `--header \"X-ChainRadius-Scan: <token>\"` if scanning your own WAF-protected origin."
                        );
                    }
                    Ok(external::HttpScanOutcome::Timeout) => {
                        eprintln!(
                            "warning: {domain} timed out after {timeout}s — skipping HTML/header findings; DNS scan still runs"
                        );
                    }
                    Ok(external::HttpScanOutcome::ConnectError(msg)) => {
                        eprintln!(
                            "warning: {domain} failed to connect ({msg}) — DNS scan still runs"
                        );
                    }
                    Err(err) => {
                        eprintln!("warning: web scan failed for {domain}: {err:#}");
                    }
                }
            }

            let mut runtime_out = browser::BrowserScanOutput::default();
            if use_browser && !dns_only {
                let extra_headers: Vec<(String, String)> = headers
                    .iter()
                    .filter_map(|h| {
                        h.split_once(':')
                            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    })
                    .collect();
                let bcfg = browser::BrowserScanConfig {
                    chrome_bin,
                    cdp_url,
                    wait_secs,
                    paths,
                    extra_headers,
                };
                match browser::scan_browser(&domain, &catalog, &bcfg, &mut acc).await {
                    Ok(res) => runtime_out = res,
                    Err(err) => {
                        eprintln!("warning: browser runtime scan failed for {domain}: {err:#}");
                    }
                }
            }

            if let Err(err) = dns::scan_dns(&clean_target, &catalog, subdomains, &mut acc).await {
                eprintln!("warning: dns scan failed for {clean_target}: {err:#}");
            }

            if let Some(manifest_path) = &script_manifest {
                let manifest = browser::PciScriptManifest {
                    schema_version: "1.0.0".to_string(),
                    standard: "PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1".to_string(),
                    target: clean_target.clone(),
                    total_third_party_scripts: runtime_out.scripts.len(),
                    total_data_sinks: runtime_out.sinks.len(),
                    scripts: runtime_out.scripts.clone(),
                    data_sinks: runtime_out.sinks.clone(),
                };
                fs::write(manifest_path, serde_json::to_string_pretty(&manifest)?)?;
                if !out.quiet {
                    eprintln!(
                        "Wrote PCI-DSS 6.4.3/11.6.1 script manifest -> {}",
                        manifest_path.display()
                    );
                }
            }

            let report = BlastRadiusReport::with_runtime(
                clean_target,
                acc.nodes,
                acc.edges,
                acc.findings,
                runtime_out.scripts,
                runtime_out.sinks,
            );
            emit_report(&report, &out)
        }
        Commands::Tenant {
            provider,
            tenant: tenant_name,
            input,
            out,
        } => {
            let report = match provider {
                TenantProviderArg::File => {
                    let path =
                        input.context("--input <file.json> is required for --provider file")?;
                    tenant::scan_grants_file(&path, &catalog)?
                }
                TenantProviderArg::Entra => tenant::scan_entra_live(&tenant_name, &catalog).await?,
                TenantProviderArg::Google => {
                    tenant::scan_google_live(&tenant_name, &catalog).await?
                }
            };
            emit_report(&report, &out)
        }
        Commands::Diff {
            baseline,
            current,
            json,
            fail_on,
        } => {
            let base: BlastRadiusReport = serde_json::from_str(
                &fs::read_to_string(&baseline)
                    .with_context(|| format!("failed reading {}", baseline.display()))?,
            )
            .context("invalid baseline JSON report")?;
            let curr: BlastRadiusReport = serde_json::from_str(
                &fs::read_to_string(&current)
                    .with_context(|| format!("failed reading {}", current.display()))?,
            )
            .context("invalid current JSON report")?;

            let diff = diff_reports(&base, &curr);
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                terminal::print_diff(&diff);
            }

            if let Some(threshold) = fail_on {
                if exceeds_threshold(&diff.new_findings, threshold.into()) {
                    return Ok(ExitCode::from(2));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Analyze {
            report: report_path,
            provider,
            model,
            endpoint,
            out,
        } => {
            let raw = fs::read_to_string(&report_path)
                .with_context(|| format!("failed reading {}", report_path.display()))?;
            let report: BlastRadiusReport =
                serde_json::from_str(&raw).context("invalid chainradius JSON report")?;

            let ai_provider: AiProvider = provider.into();
            let cfg = AiAnalyzeConfig {
                provider: ai_provider,
                model: model.unwrap_or_else(|| ai_provider.default_model().to_string()),
                endpoint,
            };

            let briefing = analyze_report(&report, &cfg).await?;
            if let Some(out_path) = out {
                fs::write(&out_path, &briefing.analysis_markdown)?;
                eprintln!("Wrote AI briefing -> {}", out_path.display());
            } else {
                println!("{}", briefing.analysis_markdown);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Batch {
            input,
            concurrency,
            timeout,
            headers,
            browser: use_browser,
            wait_secs,
            chrome_bin,
            anonymize,
            title,
            json,
            md,
        } => {
            let custom_headers = std::sync::Arc::new(external::parse_custom_headers(&headers)?);
            let extra_headers: Vec<(String, String)> = headers
                .iter()
                .filter_map(|h| {
                    h.split_once(':')
                        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                })
                .collect();
            let targets = batch::load_targets(&input)?;
            eprintln!(
                "Scanning {} domains passively (concurrency={}, timeout={}s, browser={}, anonymize={})...",
                targets.len(),
                concurrency,
                timeout,
                use_browser,
                anonymize
            );
            let report = batch::run_batch(
                targets,
                std::sync::Arc::new(catalog),
                concurrency,
                timeout,
                custom_headers,
                batch::BatchBrowserOptions {
                    enabled: use_browser,
                    chrome_bin,
                    wait_secs,
                    extra_headers,
                },
                anonymize,
            )
            .await?;

            let markdown = batch::to_markdown(&report, &title);
            println!("{markdown}");

            if let Some(md_path) = md {
                fs::write(&md_path, &markdown)?;
                eprintln!("Wrote Markdown benchmark -> {}", md_path.display());
            }
            if let Some(json_path) = json {
                fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
                eprintln!("Wrote JSON benchmark -> {}", json_path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
