/* scan_detail.js — one scan: score, charts, filterable findings table. */
(function () {
  const id = document.body.dataset.scanId;
  let findings = [], sortKey = 'severity', sortDir = 1;
  const q = { sev: '', svc: '', text: '' };

  function visible() {
    const t = q.text.toLowerCase();
    const rows = findings.filter((f) => (!q.sev || f.severity === q.sev) && (!q.svc || f.service === q.svc) &&
      (!t || [f.issue, f.resource, f.service, f.id, f.impact, cisOf(f), f.finding_uid, f.lifecycle && f.lifecycle.status].join(' ').toLowerCase().includes(t)));
    const key = (f) => sortKey === 'severity' ? (SEV_RANK[f.severity] ?? 9) : String(f[sortKey] ?? '').toLowerCase();
    return rows.sort((a, b) => (key(a) > key(b) ? 1 : key(a) < key(b) ? -1 : 0) * sortDir);
  }

  function drawTable() {
    const rows = visible(), body = $('#f-body');
    $('#f-count').textContent = `${rows.length} of ${findings.length} shown`;
    if (!rows.length) { body.innerHTML = `<tr><td colspan="4"><div class="empty"><strong>${findings.length ? 'No findings match these filters.' : 'No findings in this scan.'}</strong>${findings.length ? 'Clear a filter or the search box to see more.' : 'Every check that ran came back clean.'}</div></td></tr>`; return; }
    body.innerHTML = rows.map((f, i) => `
      <tr class="finding" data-sev="${esc(f.severity)}" data-i="${i}" tabindex="0" role="button" aria-expanded="false" aria-controls="d-${i}">
        <td>${sevBadge(f.severity)}</td>
        <td><span class="twist" aria-hidden="true">&#9656;</span>${esc(f.issue)}${f.id ? ` <span class="chip">${esc(f.id)}</span>` : ''}${f.lifecycle && f.lifecycle.status_in_scan && f.lifecycle.status_in_scan !== 'OPEN' ? ' ' + statusChip(f.lifecycle.status_in_scan) : ''}</td>
        <td>${esc(f.service)}</td><td class="resource">${esc(f.resource)}</td></tr>
      <tr class="detail" id="d-${i}" hidden><td colspan="4"><div class="detail-grid">
        <div><h4>Why it matters</h4><p>${esc(f.impact || 'No impact text recorded.')}</p>
          ${evidenceHtml(f.evidence) ? `<h4 style="margin-top:1rem">Evidence</h4>${evidenceHtml(f.evidence)}` : ''}
          ${f.finding_uid ? `<p style="margin-top:.75rem"><span class="muted">Unique ID</span> <span class="chip mono">${esc(f.finding_uid)}</span></p>` : ''}
          ${lifecycleHtml(f)}
          ${cisOf(f) ? `<p style="margin-top:.75rem"><span class="muted">CIS reference</span> <span class="chip">${esc(cisOf(f))}</span></p>` : ''}
          <p class="muted" style="margin-top:.75rem;font-size:.85rem">${f.region ? 'Region ' + esc(f.region) : ''}${f.detected_at ? ' &middot; detected ' + fmtDate(f.detected_at) : ''}</p></div>
        <div><h4>How to fix it</h4>
          ${remediationHtml(f)}</div>
      </div></td></tr>`).join('');
    rows.forEach((f, i) => { $(`#d-${i} .copy`).onclick = (e) => { e.stopPropagation(); copyText(remediationText(f), 'Fix copied'); }; });
  }

  function lifecycleHtml(f) {
    const l = f.lifecycle;
    if (!l) return '';
    return `<dl class="lc-meta">
      <dt>Status now</dt><dd>${statusChip(l.status)}${l.status_in_scan ? ` <span class="muted">(${esc(LC_TEXT[l.status_in_scan] || l.status_in_scan)} in this scan)</span>` : ''}</dd>
      <dt>First seen</dt><dd>${fmtDate(l.first_seen)}</dd>
      <dt>Last seen</dt><dd>${fmtDate(l.last_seen)}</dd>
      ${l.resolved_at ? `<dt>Resolved</dt><dd>${fmtDate(l.resolved_at)}</dd>` : ''}
      <dt>Seen in</dt><dd>${esc(l.occurrences ?? 0)} scan${l.occurrences === 1 ? '' : 's'} &middot; <a href="/findings/${encodeURIComponent(l.finding_uid)}">View history</a></dd>
    </dl>`;
  }

  function drawResolved(items) {
    $('#resolved').hidden = !items.length;
    $('#resolved-body').innerHTML = items.map((r) => `<li style="margin-bottom:.5rem">${statusChip('RESOLVED')} ${esc(r.latest_issue || r.rule_id)} <span class="chip">${esc(r.rule_id)}</span><br><span class="mono muted">${esc(r.resource_name || r.resource_id)}</span> &middot; <a href="/findings/${encodeURIComponent(r.finding_uid)}">History</a></li>`).join('');
  }

  function toggleRow(tr) {
    const open = tr.getAttribute('aria-expanded') === 'true';
    tr.setAttribute('aria-expanded', String(!open));
    $('#d-' + tr.dataset.i).hidden = open;
  }
  $('#f-body').addEventListener('click', (e) => { const tr = e.target.closest('tr.finding'); if (tr) toggleRow(tr); });
  $('#f-body').addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr.finding')) { e.preventDefault(); toggleRow(e.target); } });
  $$('[data-sort]').forEach((b) => b.addEventListener('click', () => { const k = b.dataset.sort; sortDir = sortKey === k ? -sortDir : 1; sortKey = k; drawTable(); }));
  $('#f-sev').onchange = (e) => { q.sev = e.target.value; drawTable(); };
  $('#f-svc').onchange = (e) => { q.svc = e.target.value; drawTable(); };
  $('#f-text').oninput = (e) => { q.text = e.target.value; drawTable(); };
  $('#expand-all').onclick = () => $$('tr.finding').forEach((tr) => { if (tr.getAttribute('aria-expanded') !== 'true') toggleRow(tr); });

  function drawHeader(d) {
    const counts = sevCounts(findings);
    $('#stamp').className = `stamp land grade-${d.grade}`; $('#stamp b').textContent = d.grade;
    $('#score').innerHTML = `${esc(d.score)}<small>/100</small>`;
    $('#meta').innerHTML = [`Scan #${esc(d.id)}`, fmtDate(d.created_at), d.region ? 'Region ' + esc(d.region) : '', d.scan_duration_ms ? (d.scan_duration_ms / 1000).toFixed(1) + ' s' : '', d.owner ? 'Run by ' + esc(d.owner) : ''].filter(Boolean).join('&emsp;');
    drawDonut($('#donut'), counts);
    $('#sev-legend').innerHTML = SEVERITIES.map((s) => `<div style="display:flex;justify-content:space-between;gap:1rem">${sevBadge(s)}<strong>${counts[s]}</strong></div>`).join('');
    drawServiceBars($('#svc-bars'), serviceBreakdown(findings));
    const top = topRisks(findings, 3);
    $('#top').innerHTML = top.length ? top.map((f) => `<li style="margin-bottom:.5rem">${sevBadge(f.severity)} ${esc(f.issue)}<br><span class="mono muted">${esc(f.resource)}</span></li>`).join('') : '<li class="muted">Nothing flagged.</li>';
    // scanner coverage
    const st = d.scanner_status || {};
    const names = d.scanner_order && d.scanner_order.length ? d.scanner_order : Object.keys(st);
    $('#coverage').innerHTML = names.length ? names.map((n) => { const v = st[n]; return `<li class="st-${esc(v.status)}"><span class="lamp"></span><span>${esc(n)}${v.status !== 'ok' && v.message ? `<br><span class="muted" style="font-size:.85rem">${esc(v.message)}</span>` : ''}</span><span class="state">${esc(v.status)}${v.findings_count != null ? `, ${v.findings_count}` : ''}</span></li>`; }).join('') : '<li><span></span><span class="muted">This scan was saved before per-scanner status was recorded.</span><span></span></li>';
    $('#partial').hidden = !d.partial_scan;
    const svcs = [...new Set(findings.map((f) => f.service))].sort();
    $('#f-svc').innerHTML = '<option value="">All services</option>' + svcs.map((s) => `<option>${esc(s)}</option>`).join('');
  }

  async function load() {
    try {
      const d = await api(`/api/scans/${id}`);
      findings = d.findings || []; drawHeader(d); drawTable(); drawResolved(d.resolved_findings || []);
      $('#loading').hidden = true; $('#content').hidden = false;
    } catch (e) { $('#loading').innerHTML = `<div class="empty"><strong>Could not load this scan.</strong>${esc(e.message)}</div>`; }
  }
  load();
})();
