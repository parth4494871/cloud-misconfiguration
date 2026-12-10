/* dashboard.js — run a scan, show per-scanner progress, summarise the result. */
(function () {
  const btn = $('#scan-btn'), roster = $('#roster'), result = $('#result'), lastLine = $('#last-line');
  let scannerNames = [];

  const STATE_TEXT = { ok: 'Finished', skipped: 'Skipped', error: 'Failed', running: 'Checking…', idle: 'Waiting' };
  function drawRoster(rows) {
    if (!rows.length) { roster.innerHTML = '<li><span></span><span class="muted">The scanner list appears here after your first scan.</span><span></span></li>'; return; }
    roster.innerHTML = rows.map((r) => `<li class="st-${esc(r.status)}"><span class="lamp"></span>
      <span>${esc(r.name)}${r.message && r.status !== 'ok' ? `<br><span class="muted" style="font-size:.85rem">${esc(r.message)}</span>` : ''}</span>
      <span class="state">${r.status === 'ok' || r.status === 'skipped' ? `${esc(STATE_TEXT[r.status])}${r.count != null ? `, ${r.count} found` : ''}` : esc(STATE_TEXT[r.status] || r.status)}</span></li>`).join('');
  }
  const rowsFromStatus = (st) => Object.entries(st || {}).map(([name, v]) => ({ name, status: v.status || 'ok', message: v.message || (v.errors || [])[0] || '', count: v.findings_count }));

  function renderResult(d) {
    const findings = d.findings || [], counts = sevCounts(findings);
    result.hidden = false; lastLine.hidden = true;
    result.innerHTML = `
      ${d.partial_scan ? `<div class="partial-note"${Object.keys(d.failed_scanners || {}).length ? ' style="border-color:var(--crit);background:var(--crit-bg)"' : ''}><strong>Partial scan.</strong> At least one scanner was skipped or failed, so this score only reflects what was checked, not your whole account.${Object.entries(d.failed_scanners || {}).map(([n, c]) => `<br>${esc(n)}: ${esc((c || []).join(', ') || 'failed')}`).join('')}${d.permission_hint ? `<br><strong>${esc(d.permission_hint)}</strong>` : ''}</div>` : ''}
      <div class="score-block">
        <span class="stamp land grade-${esc(d.grade)}" role="img" aria-label="Grade ${esc(d.grade)}"><b>${esc(d.grade)}</b><small>GRADE</small></span>
        <div><div class="score-num">${esc(d.score)}<small>/100</small></div>
          <p class="muted">${findings.length} finding${findings.length === 1 ? '' : 's'}${d.scan_duration_ms ? ` in ${(d.scan_duration_ms / 1000).toFixed(1)} s` : ''}</p></div>
      </div>
      <div style="margin-top:1.5rem" id="r-ribbon"></div>
      <h3 style="margin-top:1.75rem">Fix these first</h3>
      <div id="r-top"></div>
      <p style="margin-top:1.25rem"><a class="btn btn-primary" href="/scan/${esc(d.scan_id)}">Open full report</a>
        <a class="btn" href="/report/${esc(d.scan_id)}">Download PDF</a></p>`;
    drawRibbon($('#r-ribbon'), counts);
    const top = topRisks(findings, 5);
    $('#r-top').innerHTML = top.length ? `<ol style="padding-left:1.2rem;margin:.6rem 0 0">${top.map((f) => `<li style="margin-bottom:.6rem">${sevBadge(f.severity)} <strong>${esc(f.issue)}</strong><br><span class="resource mono muted">${esc(f.service)} / ${esc(f.resource)}</span></li>`).join('')}</ol>` : (d.partial_scan ? '<p class="muted" style="margin-top:.5rem">No findings in the checks that ran. Some checks did not run, see the note above.</p>' : '<p class="muted" style="margin-top:.5rem">Nothing to fix. Every enabled check passed.</p>');
    result.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function runScan() {
    btn.disabled = true; btn.textContent = 'Scanning…'; result.hidden = true;
    // Progress is indicative: the API answers once, so we step through the known scanners while we wait.
    let i = 0, timer;
    if (scannerNames.length) {
      const tick = () => drawRoster(scannerNames.map((n, k) => ({ name: n, status: k < i ? 'ok' : k === i ? 'running' : 'idle' })));
      tick(); timer = setInterval(() => { i = Math.min(i + 1, scannerNames.length - 1); tick(); }, 1100);
    }
    try {
      const d = await api('/api/scan', { method: 'POST' });
      clearInterval(timer);
      scannerNames = Object.keys(d.scanner_status || {});
      drawRoster(rowsFromStatus(d.scanner_status)); renderResult(d); toast('Scan saved as #' + d.scan_id);
      loadRecent(); loadSummary();
    } catch (e) {
      clearInterval(timer);
      const st = e.data && e.data.scanner_status;
      if (st) drawRoster(rowsFromStatus(st)); else if (scannerNames.length) drawRoster(scannerNames.map((n) => ({ name: n, status: 'idle' })));
      result.hidden = false;
      result.innerHTML = `<div class="partial-note" style="border-color:var(--crit);background:var(--crit-bg)"><strong>The scan did not finish.</strong> ${esc(e.message)}<br>Check the AWS connection on the <a href="${$('#connect-url').value}">Configure AWS</a> page, then run it again.</div>`;
    } finally { btn.disabled = false; btn.textContent = 'Run scan'; }
  }

  async function loadRecent() {
    try {
      const { scans } = await api('/api/scans?limit=6');
      const body = $('#recent-body');
      if (!scans.length) { body.innerHTML = '<div class="empty"><strong>No scans yet.</strong>Hit “Run scan” and your first report will show up here.</div>'; return; }
      const latest = scans[0];
      if (!scannerNames.length && latest.scanner_status) { scannerNames = latest.scanner_order && latest.scanner_order.length ? latest.scanner_order : Object.keys(latest.scanner_status); drawRoster(scannerNames.map((n) => ({ name: n, status: 'idle' }))); }
      if (result.hidden) lastLine.innerHTML = `Last scan #${latest.id}: <strong>${latest.score}/100</strong> ${gradeBadge(latest.grade)} on ${fmtDate(latest.created_at)}`;
      body.innerHTML = `<div class="table-scroll"><table class="t"><thead><tr><th>Scan</th><th>Score</th><th>Findings</th><th>When</th><th></th></tr></thead><tbody>` +
        scans.map((s) => `<tr><td class="mono">#${s.id}</td><td>${s.score}/100 ${gradeBadge(s.grade)}${s.partial_scan ? ' <span class="chip">partial</span>' : ''}</td><td>${s.findings_count}</td><td>${fmtDate(s.created_at)}</td><td><a href="/scan/${s.id}">Open</a></td></tr>`).join('') + '</tbody></table></div>';
    } catch (e) { $('#recent-body').innerHTML = `<div class="empty"><strong>Could not load recent scans.</strong>${esc(e.message)}</div>`; }
  }

  async function loadSummary() {
    try {
      const { counts } = await api('/api/findings/summary');
      $$('#lc-tiles [data-count]').forEach((b) => { b.textContent = counts[b.dataset.count] ?? 0; });
    } catch (e) { /* tiles keep their placeholder */ }
  }

  btn.addEventListener('click', runScan);
  drawRoster([]); loadRecent(); loadSummary();
})();
