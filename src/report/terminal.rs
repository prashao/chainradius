use crate::diff::DiffReport;
use crate::model::{BlastRadiusReport, Severity};
use colored::*;

pub fn print_report(report: &BlastRadiusReport) {
    println!();
    println!(
        "{} {}",
        "CHAINRADIUS".bold().cyan(),
        format!(
            "v{} — Supply-Chain & Shadow-AI Blast-Radius Report",
            report.governance.version
        )
        .dimmed()
    );
    println!("{}", "═".repeat(78).dimmed());

    let grade_colored = match report.summary.risk_grade.as_str() {
        "A" => report.summary.risk_grade.green().bold(),
        "B" => report.summary.risk_grade.cyan().bold(),
        "C" => report.summary.risk_grade.yellow().bold(),
        "D" => report.summary.risk_grade.truecolor(255, 140, 0).bold(),
        _ => report.summary.risk_grade.red().bold(),
    };

    println!("  Target:             {}", report.target.bold().white());
    println!(
        "  Blast Radius Score: {}/100  (Grade {})",
        report.summary.blast_radius_score.to_string().bold(),
        grade_colored
    );
    println!(
        "  Surface Inventory:  {} third-party vendors/portals  |  {} AI apps/agents",
        report.summary.total_vendors.to_string().bold(),
        report.summary.shadow_ai_apps.to_string().bold()
    );
    println!(
        "  Findings:           {} {}  {} {}  {} {}  {} {}",
        report.summary.critical_count.to_string().red().bold(),
        "CRITICAL".red(),
        report
            .summary
            .high_count
            .to_string()
            .truecolor(255, 140, 0)
            .bold(),
        "HIGH".truecolor(255, 140, 0),
        report.summary.medium_count.to_string().yellow().bold(),
        "MEDIUM".yellow(),
        report.summary.low_count.to_string().blue().bold(),
        "LOW".blue()
    );
    println!(
        "  Governance:         read-only={}  audit_hash={}",
        report.governance.read_only,
        &report.governance.scan_audit_hash[..16]
    );

    let vendor_names: Vec<String> = report
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.kind,
                crate::model::NodeKind::ThirdPartyVendor
                    | crate::model::NodeKind::AiAgent
                    | crate::model::NodeKind::SubdomainPortal
            )
        })
        .map(|n| n.label.clone())
        .collect();
    if !vendor_names.is_empty() {
        let shown: Vec<String> = vendor_names.iter().take(12).cloned().collect();
        let suffix = if vendor_names.len() > 12 {
            format!(" (+{} more)", vendor_names.len() - 12)
        } else {
            String::new()
        };
        println!(
            "  Discovered Tethers: {}{}",
            shown.join(", ").cyan(),
            suffix.dimmed()
        );
    }
    if !report.runtime_scripts.is_empty() || !report.runtime_sinks.is_empty() {
        println!(
            "  Runtime Browser:    {} third-party JS executed (SHA-384 hashed)  |  {} external data sinks",
            report.runtime_scripts.len().to_string().bold(),
            report.runtime_sinks.len().to_string().bold()
        );
    }
    println!("{}", "─".repeat(78).dimmed());

    if report.findings.is_empty() {
        println!(
            "  {} No supply-chain or Shadow-AI blast-radius findings detected.",
            "✓".green().bold()
        );
        println!();
        return;
    }

    for f in &report.findings {
        let badge = match f.severity {
            Severity::Critical => " CRIT ".on_red().white().bold(),
            Severity::High => " HIGH ".on_truecolor(200, 90, 0).white().bold(),
            Severity::Medium => " MED  ".on_yellow().black().bold(),
            Severity::Low => " LOW  ".on_blue().white().bold(),
        };

        println!();
        println!(
            "  {} {} {} {}",
            badge,
            f.id.dimmed(),
            f.title.bold(),
            format!("[{}]", f.surface).dimmed()
        );
        println!(
            "         Vendor:   {} ({})",
            f.vendor.cyan(),
            f.category.dimmed()
        );
        println!("         Evidence: {}", f.evidence.dimmed());
        println!("         Impact:   {}", f.blast_radius_impact);
        println!("         Fix:      {}", f.remediation.green());
        if let Some(cmd) = &f.remediation_cmd {
            println!("         Cmd:      {}", cmd.bright_black());
        }
    }

    println!();
    println!("{}", "═".repeat(78).dimmed());
    println!(
        "  Tip: export an interactive visual graph with {} or GitHub SARIF with {}",
        "--html report.html".cyan(),
        "--sarif report.sarif".cyan()
    );
    println!();
}

pub fn print_diff(diff: &DiffReport) {
    println!();
    println!(
        "{} {} -> {}",
        "CHAINRADIUS DIFF".bold().cyan(),
        diff.baseline_target,
        diff.current_target
    );
    println!("{}", "═".repeat(78).dimmed());
    let delta_str = if diff.score_delta > 0 {
        format!("+{}", diff.score_delta).red().bold()
    } else if diff.score_delta < 0 {
        format!("{}", diff.score_delta).green().bold()
    } else {
        "0".dimmed()
    };
    println!("  Blast Radius Score Delta: {delta_str}");
    println!("  New Vendors/AI Agents:    {}", diff.new_vendors.len());
    for v in &diff.new_vendors {
        println!("    {} {v}", "+".red());
    }
    println!("  Removed Vendors:          {}", diff.removed_vendors.len());
    for v in &diff.removed_vendors {
        println!("    {} {v}", "-".green());
    }
    println!("  New Findings:             {}", diff.new_findings.len());
    for f in &diff.new_findings {
        println!(
            "    {} [{}] {} ({})",
            "+".red(),
            f.severity,
            f.title,
            f.vendor
        );
    }
    println!(
        "  Resolved Findings:        {}",
        diff.resolved_findings.len()
    );
    for f in &diff.resolved_findings {
        println!(
            "    {} [{}] {} ({})",
            "-".green(),
            f.severity,
            f.title,
            f.vendor
        );
    }
    if !diff.changed_script_hashes.is_empty() {
        println!(
            "  {} Runtime Script Integrity Changes (PCI-DSS 11.6.1): {}",
            "!".on_red().white().bold(),
            diff.changed_script_hashes.len()
        );
        for s in &diff.changed_script_hashes {
            println!(
                "    {} {} ({}) {} -> {}",
                "~".red().bold(),
                s.script_url,
                s.vendor,
                &s.baseline_sha384[..18.min(s.baseline_sha384.len())],
                &s.current_sha384[..18.min(s.current_sha384.len())]
            );
        }
    }
    if !diff.new_runtime_scripts.is_empty() {
        println!(
            "  New Runtime Scripts:      {}",
            diff.new_runtime_scripts.len()
        );
        for s in &diff.new_runtime_scripts {
            println!("    {} {s}", "+".red());
        }
    }
    println!();
}
