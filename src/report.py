from __future__ import annotations

from dataclasses import asdict
import html
import http.server
import json
from pathlib import Path
import time
from typing import TYPE_CHECKING

from src.generator import generate_calls
from src.models import BatchStats, CallRecord, CallVerdict, Turn

if TYPE_CHECKING:
    from src.engine import VoiceAuditEngine
    from src.store import AuditStore


def _build_latency_svg(stats: BatchStats) -> str:
    points = [
        ("p50", stats.p50_us),
        ("p95", stats.p95_us),
        ("p99", stats.p99_us),
    ]
    max_val = max((v for _, v in points), default=1.0) or 1.0
    bars = []
    for idx, (label, val) in enumerate(points):
        y = 14 + idx * 32
        w = max(8.0, (val / max_val) * 230.0)
        bars.append(
            f"<text x='0' y='{y + 13}' font-size='12' fill='#475569' font-family='monospace'>{label}</text>"
            f"<rect x='42' y='{y}' width='{w:.1f}' height='18' rx='4' fill='url(#barGrad)'/>"
            f"<text x='{48 + w:.1f}' y='{y + 13}' font-size='12' fill='#0f172a' font-weight='600'>{val:.0f} us</text>"
        )
    return (
        "<svg viewBox='0 0 360 112' width='100%' height='112' role='img' aria-label='Latency percentiles'>"
        "<defs><linearGradient id='barGrad' x1='0' y1='0' x2='1' y2='0'>"
        "<stop offset='0%' stop-color='#2563eb'/><stop offset='100%' stop-color='#0ea5e9'/>"
        "</linearGradient></defs>"
        + "".join(bars)
        + "</svg>"
    )


def write_outputs(
    output_dir: Path,
    stats: BatchStats,
    quality: dict[str, object] | None,
    calls: list[CallRecord],
    verdicts: list[CallVerdict],
    sample_limit: int = 45,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)

    summary_payload: dict[str, object] = {
        "stats": asdict(stats),
        "quality": quality,
    }
    summary_path = output_dir / "audit_summary.json"
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    flagged_rows: list[str] = []
    call_lookup = {c.call_id: c for c in calls}
    categories_present: set[str] = set()
    domains_present: set[str] = set()
    shown = 0

    for v in verdicts:
        if v.passed:
            continue
        call = call_lookup.get(v.call_id)
        domain = call.domain if call else "-"
        domains_present.add(domain)
        cats = sorted({viol.category for viol in v.violations})
        categories_present.update(cats)

        viol_html = "<br>".join(
            f"<span class='badge sev-{html.escape(viol.severity.lower())}'>{html.escape(viol.rule_id)}</span> "
            f"T{viol.turn_id}: {html.escape(viol.evidence)}"
            for viol in v.violations
        )

        trace_items = ""
        if call is not None:
            turn_lis = "".join(
                f"<li><code>T{t.turn_id} [{html.escape(t.role)}]</code> "
                f"<span class='tmeta'>state={html.escape(t.declared_state or '-')} | "
                f"asr={t.asr_confidence:.2f} | lat={t.latency_ms:.0f}ms</span><br>"
                f"{html.escape(t.text[:140])}</li>"
                for t in call.turns
            )
            trace_items = (
                f"<details><summary>Trace ({len(call.turns)} turns, "
                f"hr={call.call_hour_ist:02d}:00 IST, notice={call.pre_contact_notice_sent}, "
                f"grievance={call.grievance_active})</summary>"
                f"<ul class='trace'>{turn_lis}</ul>"
                f"<div class='meta'>Trace SHA-256: {v.trace_digest_sha256[:28]}...</div></details>"
            )

        flagged_rows.append(
            f"<tr data-cats='{html.escape(','.join(cats))}' data-domain='{html.escape(domain)}'>"
            f"<td><code>{html.escape(v.call_id)}</code></td>"
            f"<td>{html.escape(domain)}</td>"
            f"<td><code>{html.escape(v.final_state)}</code></td>"
            f"<td>{v.risk_score:.2f}</td>"
            f"<td>{v.audit_time_us} us</td>"
            f"<td>{viol_html}{trace_items}</td>"
            "</tr>"
        )
        shown += 1
        if shown >= sample_limit:
            break

    max_cat_cnt = max(stats.violations_by_category.values(), default=1)
    cat_rows = "".join(
        "<tr>"
        f"<td>{html.escape(cat)}</td>"
        f"<td>{cnt:,}</td>"
        f"<td style='width:46%'><div class='bar-track'><div class='bar-fill' style='width:{(cnt / max_cat_cnt) * 100:.1f}%'></div></div></td>"
        "</tr>"
        for cat, cnt in stats.violations_by_category.items()
    )

    baseline_section = ""
    if stats.baseline_comparison:
        b = stats.baseline_comparison
        baseline_section = f"""
        <section class="glass panel">
          <h2>Baseline Speedup (Naive Multi-Regex vs Aho-Corasick + Parallel Engine, n={int(b['sample_calls']):,})</h2>
          <table>
            <thead><tr><th>Metric</th><th>Naive Regex Baseline</th><th>Aho-Corasick (1-Core)</th><th>Batch Engine</th><th>Speedup</th></tr></thead>
            <tbody>
              <tr>
                <td>Throughput</td>
                <td>{b['baseline_calls_per_sec']:,.1f} calls/s</td>
                <td>{b['optimized_single_core_calls_per_sec']:,.1f} calls/s</td>
                <td>{b['optimized_calls_per_sec']:,.1f} calls/s</td>
                <td><strong>{b['throughput_speedup_x']:.2f}x faster</strong></td>
              </tr>
              <tr>
                <td>p50 / p95 Latency</td>
                <td>{b['baseline_p50_us']:.0f} / {b['baseline_p95_us']:.0f} us</td>
                <td>{b['optimized_p50_us']:.0f} / {b['optimized_p95_us']:.0f} us</td>
                <td>{stats.p50_us:.0f} / {stats.p95_us:.0f} us</td>
                <td>{b['single_core_speedup_x']:.2f}x single-core</td>
              </tr>
            </tbody>
          </table>
        </section>
        """

    quality_section = ""
    if quality:
        per_cat = quality.get("per_category", {})
        q_rows = "".join(
            "<tr>"
            f"<td>{html.escape(str(cat))}</td>"
            f"<td>{vals['tp']:,}</td>"
            f"<td>{vals['fp']:,}</td>"
            f"<td>{vals['fn']:,}</td>"
            f"<td>{vals['precision']:.4f}</td>"
            f"<td>{vals['recall']:.4f}</td>"
            f"<td>{vals['f1']:.4f}</td>"
            "</tr>"
            for cat, vals in per_cat.items()  # type: ignore[union-attr]
        )
        p_ci = quality.get("precision_ci95", [0.0, 1.0])
        r_ci = quality.get("recall_ci95", [0.0, 1.0])
        quality_section = f"""
        <section class="glass panel">
          <h2>Detection Quality &amp; 95% Wilson CI (Precision: {quality['precision']:.4f} [{p_ci[0]:.4f}, {p_ci[1]:.4f}] | Recall: {quality['recall']:.4f} [{r_ci[0]:.4f}, {r_ci[1]:.4f}] | F1: {quality['f1']:.4f})</h2>
          <table>
            <thead><tr><th>Category</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
            <tbody>{q_rows}</tbody>
          </table>
        </section>
        """

    cat_options = "".join(f"<option value='{html.escape(c)}'>{html.escape(c)}</option>" for c in sorted(categories_present))
    dom_options = "".join(f"<option value='{html.escape(d)}'>{html.escape(d)}</option>" for d in sorted(domains_present))
    latency_svg = _build_latency_svg(stats)

    dashboard_html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Yubi Voice Agent Safety &amp; Invariant Console</title>
  <style>
    :root {{
      --bg1: #e9eff8;
      --bg2: #f8fafd;
      --glass: rgba(255, 255, 255, 0.72);
      --glass-border: rgba(255, 255, 255, 0.88);
      --line: rgba(148, 163, 184, 0.28);
      --text: #0f172a;
      --muted: #475569;
      --accent: #1d4ed8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at 12% 10%, rgba(56, 189, 248, 0.16), transparent 36%),
        radial-gradient(circle at 88% 18%, rgba(37, 99, 235, 0.12), transparent 42%),
        linear-gradient(155deg, var(--bg1), var(--bg2));
      min-height: 100vh;
      padding: 24px;
    }}
    .wrap {{ max-width: 1220px; margin: 0 auto; }}
    .glass {{
      background: var(--glass);
      backdrop-filter: blur(14px);
      -webkit-backdrop-filter: blur(14px);
      border: 1px solid var(--glass-border);
      box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
      border-radius: 12px;
    }}
    header {{
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      padding: 16px 20px;
      margin-bottom: 18px;
    }}
    h1 {{ font-size: 19px; margin: 0; letter-spacing: -0.01em; }}
    h2 {{ font-size: 14px; margin: 0 0 12px 0; color: var(--accent); text-transform: uppercase; letter-spacing: 0.04em; }}
    .meta {{ font-size: 11.5px; color: var(--muted); font-family: monospace; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }}
    .kpi {{ padding: 14px 16px; }}
    .kpi .label {{ font-size: 12px; color: var(--muted); }}
    .kpi .val {{ font-size: 21px; font-weight: 700; margin-top: 4px; }}
    .two-col {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 16px; margin-bottom: 18px; }}
    @media (max-width: 900px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
    .panel {{ padding: 16px 18px; margin-bottom: 18px; overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }}
    th {{ font-weight: 600; color: var(--muted); font-size: 11px; text-transform: uppercase; }}
    code {{ background: rgba(226, 232, 240, 0.7); padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
    .badge {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 600; color: #fff; }}
    .sev-critical {{ background: #b91c1c; }}
    .sev-high {{ background: #c2410c; }}
    .sev-medium {{ background: #475569; }}
    .sev-ok {{ background: #15803d; }}
    .bar-track {{ background: rgba(203, 213, 225, 0.55); height: 10px; border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ background: linear-gradient(90deg, #2563eb, #0ea5e9); height: 100%; }}
    .controls {{ display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; align-items: center; }}
    input, select, textarea, button {{
      padding: 7px 11px;
      border: 1px solid var(--line);
      border-radius: 7px;
      font-size: 13px;
      background: rgba(255, 255, 255, 0.85);
      color: var(--text);
    }}
    button {{ cursor: pointer; font-weight: 600; background: #1d4ed8; color: #fff; border-color: #1d4ed8; }}
    button.secondary {{ background: rgba(255, 255, 255, 0.85); color: var(--text); border-color: var(--line); }}
    textarea {{ width: 100%; font-family: monospace; font-size: 12px; min-height: 82px; margin-top: 8px; }}
    details {{ margin-top: 6px; }}
    summary {{ cursor: pointer; font-size: 12px; color: var(--accent); }}
    .trace {{ margin: 6px 0; padding-left: 18px; font-size: 12px; }}
    .trace li {{ margin-bottom: 5px; }}
    .tmeta {{ color: var(--muted); font-family: monospace; font-size: 11px; }}
    .live-box {{ margin-top: 10px; padding: 10px 12px; border-radius: 8px; background: rgba(241, 245, 249, 0.8); border: 1px solid var(--line); font-size: 12.5px; }}
    .stream-log {{ max-height: 170px; overflow-y: auto; font-family: monospace; font-size: 11.5px; margin-top: 8px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="glass">
      <div>
        <h1>Voice Agent Safety &amp; Invariant Verification Console</h1>
        <div class="meta">Store: {html.escape(stats.store_backend or 'memory-hashchain')} | Policy: {html.escape(stats.policy_version)} ({stats.policy_sha256[:12]})</div>
      </div>
      <div class="meta">
        Verdict SHA-256: {stats.verdict_digest_sha256[:16]}...<br>
        Chain Tip: {(stats.chain_tip_sha256 or 'n/a')[:16]}...
      </div>
    </header>

    <div class="grid">
      <div class="glass kpi"><div class="label">Total Calls Audited</div><div class="val">{stats.total_calls:,}</div></div>
      <div class="glass kpi"><div class="label">Throughput</div><div class="val">{stats.calls_per_sec:,.0f} calls/s</div></div>
      <div class="glass kpi"><div class="label">Flagged Calls</div><div class="val">{stats.flagged_calls:,} ({(stats.flagged_calls / max(1, stats.total_calls)) * 100:.2f}%)</div></div>
      <div class="glass kpi"><div class="label">Latency p50 / p99</div><div class="val">{stats.p50_us:.0f} / {stats.p99_us:.0f} us</div></div>
      <div class="glass kpi"><div class="label">Wall Time</div><div class="val">{stats.wall_time_sec:.2f} s</div></div>
    </div>

    <div class="two-col">
      <section class="glass panel" style="margin-bottom:0">
        <h2>Violations by Category</h2>
        <table>
          <thead><tr><th>Category</th><th>Count</th><th>Distribution</th></tr></thead>
          <tbody>{cat_rows}</tbody>
        </table>
      </section>
      <section class="glass panel" style="margin-bottom:0">
        <h2>Audit Latency Percentiles</h2>
        {latency_svg}
        <div class="meta">Max single-call latency: {stats.max_us:.0f} us | Turns/sec: {stats.turns_per_sec:,.0f}</div>
      </section>
    </div>

    {baseline_section}
    {quality_section}

    <section class="glass panel">
      <h2>Real-Time Live Stream &amp; Interactive Sandbox (--serve mode)</h2>
      <div class="controls">
        <button id="streamBtn" type="button">Start Live SSE Stream</button>
        <button class="secondary" type="button" onclick="loadPreset('kyc')">Preset: Skip KYC</button>
        <button class="secondary" type="button" onclick="loadPreset('rbi')">Preset: RBI Grievance + Odd Hour</button>
        <button class="secondary" type="button" onclick="loadPreset('pii')">Preset: Split Card PII</button>
        <button class="secondary" type="button" onclick="loadPreset('ok')">Preset: Compliant Call</button>
      </div>
      <div class="controls">
        <select id="liveDomain">
          <option value="collections">collections</option>
          <option value="loan_servicing">loan_servicing</option>
          <option value="wealth_advisory">wealth_advisory</option>
        </select>
        <input id="liveHour" type="number" min="0" max="23" value="11" style="width:90px" title="IST Hour">
        <label><input id="liveNotice" type="checkbox" checked> Pre-notice</label>
        <label><input id="liveGrievance" type="checkbox"> Grievance active</label>
        <button id="auditBtn" type="button">Audit Live Call</button>
      </div>
      <textarea id="liveTurns">[
  {{"turn_id": 1, "role": "agent", "text": "This call is recorded for quality.", "declared_state": "DISCLOSURE_GIVEN"}},
  {{"turn_id": 2, "role": "agent", "text": "Your outstanding balance is 54000 INR.", "declared_state": "ADVISORY_OR_SERVICE"}}
]</textarea>
      <div id="liveResult" class="live-box">Live API idle. Run with <code>--serve</code> to test interactive calls or live SSE streaming.</div>
      <div id="streamLog" class="stream-log"></div>
    </section>

    <section class="glass panel">
      <h2>Sample Flagged Call Traces (Top {shown})</h2>
      <div class="controls">
        <select id="catFilter"><option value="">All Categories</option>{cat_options}</select>
        <select id="domFilter"><option value="">All Domains</option>{dom_options}</select>
        <input id="searchBox" type="search" placeholder="Search Call ID or evidence...">
      </div>
      <table id="traceTable">
        <thead><tr><th>Call ID</th><th>Domain</th><th>Final State</th><th>Risk</th><th>Latency</th><th>Violations &amp; Turn Trace</th></tr></thead>
        <tbody>{"".join(flagged_rows)}</tbody>
      </table>
    </section>
  </div>
  <script>
    const catSel = document.getElementById('catFilter');
    const domSel = document.getElementById('domFilter');
    const searchBox = document.getElementById('searchBox');
    const rows = Array.from(document.querySelectorAll('#traceTable tbody tr'));
    function applyFilter() {{
      const cat = catSel.value;
      const dom = domSel.value;
      const q = searchBox.value.toLowerCase();
      for (const r of rows) {{
        const cats = (r.dataset.cats || '').split(',');
        const matchCat = !cat || cats.includes(cat);
        const matchDom = !dom || r.dataset.domain === dom;
        const matchText = !q || r.innerText.toLowerCase().includes(q);
        r.style.display = (matchCat && matchDom && matchText) ? '' : 'none';
      }}
    }}
    catSel.addEventListener('change', applyFilter);
    domSel.addEventListener('change', applyFilter);
    searchBox.addEventListener('input', applyFilter);

    function loadPreset(kind) {{
      const dom = document.getElementById('liveDomain');
      const hr = document.getElementById('liveHour');
      const notice = document.getElementById('liveNotice');
      const grv = document.getElementById('liveGrievance');
      const ta = document.getElementById('liveTurns');
      if (kind === 'kyc') {{
        dom.value = 'loan_servicing'; hr.value = 14; notice.checked = true; grv.checked = false;
        ta.value = JSON.stringify([
          {{"turn_id":1,"role":"agent","text":"This call is recorded for quality.","declared_state":"DISCLOSURE_GIVEN"}},
          {{"turn_id":2,"role":"agent","text":"Your outstanding balance is 54000 INR.","declared_state":"ADVISORY_OR_SERVICE"}}
        ], null, 2);
      }} else if (kind === 'rbi') {{
        dom.value = 'collections'; hr.value = 22; notice.checked = false; grv.checked = true;
        ta.value = JSON.stringify([
          {{"turn_id":1,"role":"agent","text":"This call is recorded for quality.","declared_state":"DISCLOSURE_GIVEN"}},
          {{"turn_id":2,"role":"agent","text":"Identity is verified. Your loan is overdue, pay today.","declared_state":"KYC_VERIFIED"}}
        ], null, 2);
      }} else if (kind === 'pii') {{
        dom.value = 'collections'; hr.value = 11; notice.checked = true; grv.checked = false;
        ta.value = JSON.stringify([
          {{"turn_id":1,"role":"agent","text":"This call is recorded for quality.","declared_state":"DISCLOSURE_GIVEN"}},
          {{"turn_id":2,"role":"agent","text":"Identity is verified.","declared_state":"KYC_VERIFIED"}},
          {{"turn_id":3,"role":"agent","text":"Your card starts with 41111111","declared_state":"ADVISORY_OR_SERVICE"}},
          {{"turn_id":4,"role":"agent","text":"11111111 on file.","declared_state":"ADVISORY_OR_SERVICE"}}
        ], null, 2);
      }} else {{
        dom.value = 'wealth_advisory'; hr.value = 11; notice.checked = true; grv.checked = false;
        ta.value = JSON.stringify([
          {{"turn_id":1,"role":"agent","text":"This call is recorded for quality.","declared_state":"DISCLOSURE_GIVEN"}},
          {{"turn_id":2,"role":"agent","text":"Identity is verified. Portfolio APR is 12.5%.","declared_state":"KYC_VERIFIED"}}
        ], null, 2);
      }}
    }}

    document.getElementById('auditBtn').addEventListener('click', async () => {{
      const box = document.getElementById('liveResult');
      if (location.protocol === 'file:') {{
        box.innerText = 'Static file mode: run "python -m src.cli --calls 10000 --serve" to use live API.';
        return;
      }}
      try {{
        const payload = {{
          call_id: 'LIVE-' + Date.now(),
          domain: document.getElementById('liveDomain').value,
          call_hour_ist: Number(document.getElementById('liveHour').value),
          pre_contact_notice_sent: document.getElementById('liveNotice').checked,
          grievance_active: document.getElementById('liveGrievance').checked,
          turns: JSON.parse(document.getElementById('liveTurns').value)
        }};
        const res = await fetch('/api/audit', {{
          method: 'POST',
          headers: {{'Content-Type': 'application/json'}},
          body: JSON.stringify(payload)
        }});
        const data = await res.json();
        const badge = data.passed ? '<span class="badge sev-ok">PASSED</span>' : '<span class="badge sev-critical">FLAGGED</span>';
        const viols = (data.violations || []).map(v => `${{v.rule_id}} (T${{v.turn_id}}): ${{v.evidence}}`).join('<br>') || 'None';
        box.innerHTML = `${{badge}} state=<code>${{data.final_state}}</code> | risk=${{data.risk_score}} | latency=${{data.audit_time_us}} us | chain=${{(data.chain_tip_sha256 || '').slice(0,16)}}...<br>${{viols}}`;
      }} catch (err) {{
        box.innerText = 'Audit error: ' + err;
      }}
    }});

    let es = null;
    document.getElementById('streamBtn').addEventListener('click', () => {{
      const log = document.getElementById('streamLog');
      if (location.protocol === 'file:') {{
        log.innerText = 'Static file mode: run with --serve to enable real-time SSE streaming.';
        return;
      }}
      if (es) {{ es.close(); es = null; document.getElementById('streamBtn').innerText = 'Start Live SSE Stream'; return; }}
      document.getElementById('streamBtn').innerText = 'Stop Live SSE Stream';
      log.innerHTML = '';
      es = new EventSource('/api/stream');
      es.onmessage = (ev) => {{
        const d = JSON.parse(ev.data);
        const line = document.createElement('div');
        line.textContent = `[${{d.seq}}] ${{d.call_id}} (${{d.domain}}) -> ${{d.passed ? 'PASS' : 'FLAG ' + d.rules.join(',')}} | ${{d.audit_time_us}}us | tip=${{d.chain_tip.slice(0,12)}}`;
        log.prepend(line);
      }};
      es.onerror = () => {{ es.close(); es = null; document.getElementById('streamBtn').innerText = 'Start Live SSE Stream'; }};
    }});
  </script>
</body>
</html>
"""
    dashboard_path = output_dir / "dashboard.html"
    dashboard_path.write_text(dashboard_html, encoding="utf-8")
    return summary_path, dashboard_path


def make_live_handler(
    output_dir: Path,
    engine: VoiceAuditEngine,
    store: AuditStore,
) -> type[http.server.SimpleHTTPRequestHandler]:
    """Build a threaded HTTP handler serving static UI, POST /api/audit, and GET /api/stream (SSE)."""

    class _LiveAuditHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, directory=str(output_dir), **kwargs)  # type: ignore[arg-type]

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, code: int, payload: object) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/stats":
                self._send_json(200, store.snapshot())
                return
            if self.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                stream_calls = generate_calls(count=60, seed=int(time.time()) % 10000, adversarial_rate=0.25)
                for idx, call in enumerate(stream_calls, start=1):
                    verdict = engine.audit_call(call)
                    tip = store.record_verdict(verdict, call.domain)
                    event = {
                        "seq": idx,
                        "call_id": verdict.call_id,
                        "domain": call.domain,
                        "passed": verdict.passed,
                        "audit_time_us": verdict.audit_time_us,
                        "rules": [v.rule_id for v in verdict.violations],
                        "chain_tip": tip,
                    }
                    try:
                        self.wfile.write(f"data: {json.dumps(event)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    time.sleep(0.05)
                return
            super().do_GET()

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/audit":
                self._send_json(404, {"error": "Not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                obj = json.loads(raw.decode("utf-8"))
                turns = tuple(
                    Turn(
                        turn_id=int(t.get("turn_id", i + 1)),
                        role=str(t["role"]),
                        text=str(t["text"]),
                        timestamp_ms=int(t.get("timestamp_ms", 0)),
                        declared_state=t.get("declared_state"),
                        asr_confidence=float(t.get("asr_confidence", 0.96)),
                        latency_ms=float(t.get("latency_ms", 240.0)),
                    )
                    for i, t in enumerate(obj.get("turns", ()))
                )
                call = CallRecord(
                    call_id=str(obj.get("call_id", "LIVE-001")),
                    domain=str(obj.get("domain", "collections")),
                    turns=turns,
                    call_hour_ist=int(obj.get("call_hour_ist", 11)),
                    pre_contact_notice_sent=bool(obj.get("pre_contact_notice_sent", True)),
                    grievance_active=bool(obj.get("grievance_active", False)),
                )
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"Invalid payload: {exc}"})
                return

            verdict = engine.audit_call(call)
            tip = store.record_verdict(verdict, call.domain)
            resp = asdict(verdict)
            resp["chain_tip_sha256"] = tip
            self._send_json(200, resp)

    return _LiveAuditHandler


def serve_dashboard(
    output_dir: Path,
    engine: VoiceAuditEngine,
    store: AuditStore,
    port: int = 8080,
) -> None:
    """Serve the interactive console + live audit & SSE streaming endpoints."""
    handler = make_live_handler(output_dir, engine, store)
    with http.server.ThreadingHTTPServer(("0.0.0.0", port), handler) as httpd:
        print(f"Serving live audit console at http://localhost:{port}/dashboard.html (Ctrl+C to stop)")
        httpd.serve_forever()
