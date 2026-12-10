/* findings.js: persistent findings list with status filter. */
(function () {
  let rows = [];
  const sel = $('#fl-status'), text = $('#fl-text');
  sel.value = new URLSearchParams(location.search).get('status') || '';

  function draw() {
    const t = text.value.toLowerCase();
    const shown = rows.filter((f) => !t || [f.finding_uid, f.rule_id, f.service, f.resource_name, f.resource_id, f.latest_issue].join(' ').toLowerCase().includes(t));
    const body = $('#fl-body');
    if (!shown.length) { body.innerHTML = `<tr><td colspan="7"><div class="empty"><strong>${rows.length ? 'No findings match.' : 'No findings tracked yet.'}</strong>${rows.length ? 'Clear the search box.' : 'Lifecycle tracking starts with the next scan.'}</div></td></tr>`; return; }
    body.innerHTML = shown.map((f) => `<tr>
      <td>${statusChip(f.status)}</td>
      <td>${f.latest_severity ? sevBadge(f.latest_severity) + ' ' : ''}<a href="/findings/${encodeURIComponent(f.finding_uid)}">${esc(f.latest_issue || f.rule_id)}</a><br><span class="chip mono">${esc(f.finding_uid)}</span></td>
      <td class="resource">${esc(f.resource_name || f.resource_id)}</td>
      <td class="mono">${esc(f.account_id)} / ${esc(f.region)}</td>
      <td>${fmtDate(f.first_seen)}</td>
      <td>${fmtDate(f.last_seen)}${f.resolved_at ? `<br><span class="muted">resolved ${fmtDate(f.resolved_at)}</span>` : ''}</td>
      <td>${esc(f.occurrences ?? 0)}</td></tr>`).join('');
  }

  async function load() {
    try {
      const q = sel.value ? `?status=${encodeURIComponent(sel.value)}` : '';
      rows = (await api('/api/findings' + q)).findings || [];
      draw();
    } catch (e) { $('#fl-body').innerHTML = `<tr><td colspan="7"><div class="empty"><strong>Could not load findings.</strong>${esc(e.message)}</div></td></tr>`; }
  }
  sel.onchange = () => { history.replaceState(null, '', sel.value ? `?status=${sel.value}` : location.pathname); load(); };
  text.oninput = draw;
  load();
})();
