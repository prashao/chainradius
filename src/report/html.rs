use crate::model::BlastRadiusReport;

/// Renders a completely self-contained, offline interactive HTML Blast-Radius Graph report.
/// Zero external CDNs or network requests when opened in a browser.
pub fn to_html(report: &BlastRadiusReport) -> String {
    let report_json = serde_json::to_string(report)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</script>", "<\\/script>");

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ChainRadius — {target} Blast-Radius Report</title>
<style>
  :root {{
    --bg: #0b1020; --panel: #131a2e; --border: #243052; --text: #e6ecff; --muted: #8ea0c8;
    --crit: #ff4d6d; --high: #ff8c42; --med: #f9c74f; --low: #4ea8de; --ok: #2ec4b6;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  header {{ padding: 20px 28px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; background: #0f162b; }}
  .brand {{ font-weight: 800; letter-spacing: 0.08em; color: #5ce1e6; font-size: 14px; }}
  h1 {{ margin: 4px 0 0; font-size: 22px; }}
  .meta {{ color: var(--muted); font-size: 12px; }}
  .container {{ max-width: 1320px; margin: 0 auto; padding: 24px; display: grid; gap: 20px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .kpi-label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .kpi-val {{ font-size: 28px; font-weight: 800; margin-top: 6px; }}
  .graph-wrap {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .graph-head {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 10px; }}
  .hint {{ color: var(--muted); font-size: 13px; }}
  button.reset {{ background: #1e2a4a; color: var(--text); border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; }}
  button.reset:hover {{ background: #2a3a66; }}
  svg#graph {{ width: 100%; height: 480px; background: radial-gradient(circle at center, #16203d 0%, #0d1326 75%); border-radius: 10px; border: 1px solid #1d2847; }}
  .toolbar {{ display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }}
  input.search, select.filter {{ background: #0d1326; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  input.search {{ flex: 1; min-width: 240px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 11px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .sev-critical {{ background: rgba(255,77,109,0.2); color: var(--crit); border: 1px solid var(--crit); }}
  .sev-high {{ background: rgba(255,140,66,0.2); color: var(--high); border: 1px solid var(--high); }}
  .sev-medium {{ background: rgba(249,199,79,0.2); color: var(--med); border: 1px solid var(--med); }}
  .sev-low {{ background: rgba(78,168,222,0.2); color: var(--low); border: 1px solid var(--low); }}
  code {{ background: #090e1c; padding: 2px 6px; border-radius: 5px; font-size: 12px; color: #9be7ff; word-break: break-all; }}
  .cmd {{ display: block; margin-top: 6px; padding: 6px 8px; border-left: 3px solid #5ce1e6; }}
  .legend {{ display: flex; gap: 16px; font-size: 12px; color: var(--muted); flex-wrap: wrap; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; margin-right: 6px; }}
</style>
</head>
<body>
<header>
  <div>
    <div class="brand">CHAINRADIUS // READ-ONLY SUPPLY-CHAIN &amp; SHADOW-AI BLAST RADIUS</div>
    <h1 id="target-title">{target}</h1>
    <div class="meta" id="meta-line"></div>
  </div>
  <div class="legend">
    <span><i class="dot" style="background:#5ce1e6"></i>Organization</span>
    <span><i class="dot" style="background:#ff4d6d"></i>Critical</span>
    <span><i class="dot" style="background:#ff8c42"></i>High</span>
    <span><i class="dot" style="background:#f9c74f"></i>Medium</span>
    <span><i class="dot" style="background:#4ea8de"></i>Low</span>
  </div>
</header>

<div class="container">
  <div class="kpis" id="kpis"></div>

  <div class="graph-wrap">
    <div class="graph-head">
      <div>
        <strong>Interactive Blast-Radius Graph</strong>
        <div class="hint" id="sim-banner">Click any vendor, portal, or AI agent node to simulate a breach of that tether and filter its findings below.</div>
      </div>
      <button class="reset" onclick="resetSelection()">Reset Simulation</button>
    </div>
    <svg id="graph" viewBox="0 0 1200 480"></svg>
  </div>

  <div class="card">
    <div class="toolbar">
      <input class="search" id="search" placeholder="Filter by vendor, rule, scope, or impact..." oninput="renderTable()" />
      <select class="filter" id="sev-filter" onchange="renderTable()">
        <option value="all">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <select class="filter" id="surf-filter" onchange="renderTable()">
        <option value="all">All Surfaces</option>
        <option value="external_web">External Web</option>
        <option value="runtime_browser">Runtime Browser (PCI-DSS)</option>
        <option value="external_dns">External DNS</option>
        <option value="shadow_ai">Shadow AI</option>
        <option value="internal_oauth">Internal OAuth</option>
      </select>
    </div>
    <table>
      <thead>
        <tr>
          <th style="width:90px">Severity</th>
          <th style="width:180px">Vendor / Tether</th>
          <th>Finding &amp; Evidence</th>
          <th style="width:280px">Blast Radius &amp; Remediation</th>
        </tr>
      </thead>
      <tbody id="findings-body"></tbody>
    </table>
  </div>
</div>

<script>
const REPORT = {report_json};
let SELECTED_VENDOR = null;

const SEV_COLOR = {{ critical: '#ff4d6d', high: '#ff8c42', medium: '#f9c74f', low: '#4ea8de' }};

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function init() {{
  document.getElementById('meta-line').textContent =
    `Generated ${{REPORT.generated_at}} • Schema v${{REPORT.schema_version}} • Audit SHA-256: ${{REPORT.governance.scan_audit_hash.slice(0,16)}}`;

  const s = REPORT.summary;
  const kpis = [
    ['Blast Radius Score', `${{s.blast_radius_score}}/100 (${{s.risk_grade}})`, s.blast_radius_score >= 60 ? 'var(--crit)' : 'var(--high)'],
    ['Third-Party Tethers', s.total_vendors, '#5ce1e6'],
    ['Shadow AI / Agents', s.shadow_ai_apps, s.shadow_ai_apps > 0 ? 'var(--high)' : 'var(--ok)'],
    ['Critical Findings', s.critical_count, s.critical_count > 0 ? 'var(--crit)' : 'var(--ok)'],
    ['High Findings', s.high_count, s.high_count > 0 ? 'var(--high)' : 'var(--ok)'],
  ];
  document.getElementById('kpis').innerHTML = kpis.map(([l,v,c]) =>
    `<div class="card"><div class="kpi-label">${{l}}</div><div class="kpi-val" style="color:${{c}}">${{v}}</div></div>`
  ).join('');

  renderGraph();
  renderTable();
}}

function renderGraph() {{
  const svg = document.getElementById('graph');
  const cx = 600, cy = 240;
  const orgNode = REPORT.nodes.find(n => n.kind === 'organization') || {{ id: 'org:root', label: REPORT.target }};
  const midNodes = REPORT.nodes.filter(n => n.kind !== 'organization' && n.kind !== 'data_asset');
  const assetNodes = REPORT.nodes.filter(n => n.kind === 'data_asset');

  const pos = {{}};
  pos[orgNode.id] = {{ x: cx, y: cy }};

  // Left & right arcs for vendors/AI agents, outer columns for reachable assets.
  midNodes.forEach((n, i) => {{
    const angle = (2 * Math.PI * i) / Math.max(midNodes.length, 1) - Math.PI / 2;
    const rx = 255, ry = 165;
    pos[n.id] = {{ x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) }};
  }});

  assetNodes.forEach((n, i) => {{
    const leftSide = i % 2 === 0;
    const idx = Math.floor(i / 2);
    const totalPerSide = Math.max(Math.ceil(assetNodes.length / 2), 1);
    const y = 60 + ((360) * (idx + 0.5)) / totalPerSide;
    pos[n.id] = {{ x: leftSide ? 115 : 1085, y }};
  }});

  const activeIds = new Set();
  if (SELECTED_VENDOR) {{
    activeIds.add(orgNode.id);
    activeIds.add(SELECTED_VENDOR.id);
    REPORT.edges.forEach(e => {{
      if (e.from === SELECTED_VENDOR.id) activeIds.add(e.to);
      if (e.to === SELECTED_VENDOR.id) activeIds.add(e.from);
    }});
  }}

  let html = '';
  for (const e of REPORT.edges) {{
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) continue;
    const highlighted = !SELECTED_VENDOR || (activeIds.has(e.from) && activeIds.has(e.to));
    const color = SEV_COLOR[e.severity] || '#4ea8de';
    html += `<line x1="${{a.x}}" y1="${{a.y}}" x2="${{b.x}}" y2="${{b.y}}" stroke="${{color}}" stroke-width="${{highlighted ? 2 : 1}}" stroke-opacity="${{highlighted ? 0.65 : 0.12}}" />`;
  }}

  const drawNode = (n, r, fill, shape) => {{
    const p = pos[n.id];
    if (!p) return;
    const dimmed = SELECTED_VENDOR && !activeIds.has(n.id);
    const op = dimmed ? 0.18 : 1;
    const shortLabel = n.label.length > 26 ? n.label.slice(0, 24) + '…' : n.label;
    const clickable = n.kind !== 'organization' && n.kind !== 'data_asset';
    const onclick = clickable ? `onclick="selectNode('${{esc(n.id)}}')"` : '';
    const cursor = clickable ? 'cursor:pointer;' : '';
    html += `<g style="${{cursor}}opacity:${{op}}" ${{onclick}}>`;
    if (shape === 'rect') {{
      html += `<rect x="${{p.x - 95}}" y="${{p.y - 16}}" width="190" height="32" rx="6" fill="#131c36" stroke="${{fill}}" stroke-width="1.5" />`;
      html += `<text x="${{p.x}}" y="${{p.y + 4}}" fill="#e6ecff" font-size="11" text-anchor="middle">${{esc(shortLabel)}}</text>`;
    }} else {{
      html += `<circle cx="${{p.x}}" cy="${{p.y}}" r="${{r}}" fill="${{fill}}" stroke="#0b1020" stroke-width="2" />`;
      html += `<text x="${{p.x}}" y="${{p.y + r + 14}}" fill="#e6ecff" font-size="11" font-weight="${{n.kind==='organization'?700:500}}" text-anchor="middle">${{esc(shortLabel)}}</text>`;
    }}
    html += `</g>`;
  }};

  assetNodes.forEach(n => drawNode(n, 10, SEV_COLOR[n.severity] || '#4ea8de', 'rect'));
  midNodes.forEach(n => drawNode(n, n.kind === 'ai_agent' ? 14 : 11, SEV_COLOR[n.severity] || '#4ea8de', 'circle'));
  drawNode(orgNode, 22, '#5ce1e6', 'circle');

  svg.innerHTML = html;
}}

function selectNode(nodeId) {{
  const node = REPORT.nodes.find(n => n.id === nodeId);
  if (!node) return;
  SELECTED_VENDOR = node;
  document.getElementById('sim-banner').innerHTML =
    `<strong>Breach Simulation Active:</strong> If <code>${{esc(node.label)}}</code> (${{esc(node.category)}}) is compromised, highlighted assets are directly in blast radius.`;
  renderGraph();
  renderTable();
}}

function resetSelection() {{
  SELECTED_VENDOR = null;
  document.getElementById('sim-banner').textContent =
    'Click any vendor, portal, or AI agent node to simulate a breach of that tether and filter its findings below.';
  renderGraph();
  renderTable();
}}

function renderTable() {{
  const q = document.getElementById('search').value.trim().toLowerCase();
  const sev = document.getElementById('sev-filter').value;
  const surf = document.getElementById('surf-filter').value;

  const rows = REPORT.findings.filter(f => {{
    if (sev !== 'all' && f.severity !== sev) return false;
    if (surf !== 'all' && f.surface !== surf) return false;
    if (SELECTED_VENDOR) {{
      const lbl = SELECTED_VENDOR.label.toLowerCase();
      if (!lbl.includes(f.vendor.toLowerCase()) && !f.vendor.toLowerCase().includes(lbl)) return false;
    }}
    if (q) {{
      const hay = `${{f.vendor}} ${{f.title}} ${{f.rule_id}} ${{f.evidence}} ${{f.blast_radius_impact}} ${{f.category}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});

  document.getElementById('findings-body').innerHTML = rows.length ? rows.map(f => `
    <tr>
      <td><span class="pill sev-${{f.severity}}">${{f.severity}}</span><div class="meta" style="margin-top:4px">${{esc(f.rule_id)}}</div></td>
      <td><strong>${{esc(f.vendor)}}</strong><div class="meta">${{esc(f.category)}} • ${{esc(f.surface)}}</div></td>
      <td><strong>${{esc(f.title)}}</strong><div style="margin-top:4px">${{esc(f.description)}}</div><div style="margin-top:6px"><code>${{esc(f.evidence)}}</code></div></td>
      <td><div>${{esc(f.blast_radius_impact)}}</div><div style="margin-top:6px;color:#80ed99"><strong>Fix:</strong> ${{esc(f.remediation)}}</div>${{f.remediation_cmd ? `<code class="cmd">${{esc(f.remediation_cmd)}}</code>` : ''}}</td>
    </tr>
  `).join('') : `<tr><td colspan="4" class="meta">No findings match the current filter.</td></tr>`;
}}

init();
</script>
</body>
</html>
"##,
        target = report.target,
        report_json = report_json
    )
}
