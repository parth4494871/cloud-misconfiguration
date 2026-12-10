/* finding_detail.js: one persistent finding, its status changes and every scan occurrence. */
(function () {
  const uid = document.body.dataset.findingUid;

  /* Occurrence snapshot: AWS configuration seen at that scan (`config`),
     else the identity fields older occurrences carry. */
  function occurrenceEvidence(ev) {
    if (!ev || typeof ev !== 'object') return '';
    if (ev.config && Object.keys(ev.config).length) return evidenceHtml(ev.config);
    const keys = ['resource', 'resource_id', 'region', 'account_id', 'cis_control'];
    return `<dl class="lc-meta">${keys.filter((k) => ev[k]).map((k) => `<dt>${esc(k.replace('_', ' '))}</dt><dd class="mono">${esc(ev[k])}</dd>`).join('')}</dl>`;
  }

  async function load() {
    try {
      const d = await api(`/api/findings/${encodeURIComponent(uid)}`);
      const f = d.finding, occ = d.occurrences || [], latest = occ[0] || {};
      $('#fd-title').innerHTML = `${esc(latest.issue || f.rule_id)} ${statusChip(f.status)}`;
      $('#fd-sub').innerHTML = `<span class="chip mono">${esc(f.finding_uid)}</span> <span class="chip">${esc(f.rule_id)}</span> ${esc(f.service)} &middot; <span class="mono">${esc(f.resource_name || f.resource_id)}</span>`;
      $('#fd-meta').innerHTML = `
        <dt>Status</dt><dd>${statusChip(f.status)}</dd>
        <dt>Account</dt><dd class="mono">${esc(f.account_id)}</dd>
        <dt>Region</dt><dd class="mono">${esc(f.region)}</dd>
        <dt>Resource ID</dt><dd class="mono">${esc(f.resource_id)}</dd>
        <dt>First seen</dt><dd>${fmtDate(f.first_seen)}${f.first_scan_id ? ` (scan #${esc(f.first_scan_id)})` : ''}</dd>
        <dt>Last seen</dt><dd>${fmtDate(f.last_seen)}${f.last_scan_id ? ` (scan #${esc(f.last_scan_id)})` : ''}</dd>
        ${f.resolved_at ? `<dt>Resolved</dt><dd>${fmtDate(f.resolved_at)}</dd>` : ''}
        <dt>Occurrences</dt><dd>${esc(f.occurrences ?? occ.length)}</dd>`;
      $('#fd-events').innerHTML = (d.events || []).map((e) => `<li>${statusChip(e.event)} ${fmtDate(e.at)}${e.scan_id ? ` &middot; <a href="/scan/${esc(e.scan_id)}">scan #${esc(e.scan_id)}</a>` : ''}</li>`).join('') || '<li class="muted">No status changes recorded.</li>';
      $('#fd-fix').innerHTML = latest.remediation || latest.remediation_detail ? remediationHtml(latest) : '<p class="muted">No remediation text recorded.</p>';
      const copy = $('#fd-fix .copy'); if (copy) copy.onclick = () => copyText(remediationText(latest), 'Fix copied');
      $('#fd-occ').innerHTML = occ.length ? occ.map((o) => `<tr>
        <td class="mono">${o.scan_available ? `<a href="/scan/${esc(o.scan_id)}">#${esc(o.scan_id)}</a>` : `#${esc(o.scan_id)} <span class="muted">(deleted)</span>`}</td>
        <td>${fmtDate(o.detected_at)}</td><td>${o.severity ? sevBadge(o.severity) : ''}</td><td>${statusChip(o.status_at_detection)}</td>
        <td>${esc(o.issue || '')}${o.impact ? `<br><span class="muted">${esc(o.impact)}</span>` : ''}${occurrenceEvidence(o.evidence)}</td></tr>`).join('')
        : '<tr><td colspan="5"><div class="empty">No occurrences visible to you.</div></td></tr>';
      $('#fd-loading').hidden = true; $('#fd-content').hidden = false;
    } catch (e) { $('#fd-loading').innerHTML = `<div class="empty"><strong>Could not load this finding.</strong>${esc(e.message)}</div>`; }
  }
  load();
})();
