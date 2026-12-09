/* history.js — trend chart, date filter, pagination, delete, pick two to compare. */
(function () {
  const PER = 10; let all = [], page = 1; const picked = new Set();
  const canDelete = (s) => document.body.dataset.role === 'admin' || String(s.user_id) === document.body.dataset.userId;

  const filtered = () => {
    const from = $('#d-from').value ? new Date($('#d-from').value + 'T00:00:00') : null;
    const to = $('#d-to').value ? new Date($('#d-to').value + 'T23:59:59') : null;
    return all.filter((s) => { const d = new Date(s.created_at); return (!from || d >= from) && (!to || d <= to); });
  };

  function draw() {
    const rows = filtered(), pages = Math.max(1, Math.ceil(rows.length / PER)); page = Math.min(page, pages);
    drawTrend($('#trend'), [...rows].sort((a, b) => new Date(a.created_at) - new Date(b.created_at)).slice(-30));
    const slice = rows.slice((page - 1) * PER, page * PER), body = $('#h-body');
    if (!rows.length) {
      body.innerHTML = `<tr><td colspan="7"><div class="empty"><strong>${all.length ? 'No scans in that date range.' : 'No scans yet.'}</strong>${all.length ? 'Widen the dates or clear them.' : 'Run one from the dashboard and it will be listed here.'}</div></td></tr>`;
    } else body.innerHTML = slice.map((s) => `<tr>
      <td><input type="checkbox" class="pick" value="${s.id}" aria-label="Select scan ${s.id} to compare" ${picked.has(s.id) ? 'checked' : ''}></td>
      <td class="mono"><a href="/scan/${s.id}">#${s.id}</a></td>
      <td><strong>${s.score}</strong>/100 ${gradeBadge(s.grade)}${s.partial_scan ? ' <span class="chip">partial</span>' : ''}</td>
      <td>${s.findings_count} <span class="muted">(${s.severity_counts.CRITICAL} critical, ${s.severity_counts.HIGH} high)</span></td>
      <td>${fmtDate(s.created_at)}</td>${$('#h-owner') ? `<td>${esc(s.owner || '')}</td>` : ''}
      <td style="white-space:nowrap"><a class="btn btn-sm" href="/report/${s.id}">PDF</a> <a class="btn btn-sm" href="/scan/${s.id}/export.csv">CSV</a> <a class="btn btn-sm" href="/scan/${s.id}/export.json">JSON</a>
        ${canDelete(s) ? `<button class="btn btn-sm btn-danger del" data-id="${s.id}">Delete</button>` : ''}</td></tr>`).join('');
    $('#pg-info').textContent = rows.length ? `Page ${page} of ${pages}, ${rows.length} scan${rows.length === 1 ? '' : 's'}` : '';
    $('#pg-prev').disabled = page <= 1; $('#pg-next').disabled = page >= pages;
    syncCompare();
  }

  function syncCompare() {
    const b = $('#cmp-btn'), ids = [...picked].sort((x, y) => x - y);
    b.disabled = ids.length !== 2;
    b.textContent = ids.length === 2 ? `Compare #${ids[0]} with #${ids[1]}` : ids.length === 1 ? 'Pick one more scan to compare' : 'Pick two scans to compare';
    b.dataset.href = ids.length === 2 ? `/compare?a=${ids[0]}&b=${ids[1]}` : '';
  }

  $('#h-body').addEventListener('change', (e) => {
    if (!e.target.matches('.pick')) return;
    const id = +e.target.value;
    if (e.target.checked) { if (picked.size >= 2) { e.target.checked = false; toast('Compare works on two scans. Untick one first.'); return; } picked.add(id); } else picked.delete(id);
    syncCompare();
  });
  $('#h-body').addEventListener('click', async (e) => {
    const b = e.target.closest('.del'); if (!b) return;
    if (b.dataset.armed !== '1') { b.dataset.armed = '1'; b.textContent = 'Click again to delete'; setTimeout(() => { b.dataset.armed = ''; b.textContent = 'Delete'; }, 3000); return; }
    try { await api(`/api/scans/${b.dataset.id}`, { method: 'DELETE' }); all = all.filter((s) => s.id !== +b.dataset.id); picked.delete(+b.dataset.id); toast('Scan deleted'); draw(); }
    catch (err) { toast(err.message); }
  });
  $('#cmp-btn').onclick = (e) => { if (e.target.dataset.href) location.href = e.target.dataset.href; };
  $('#pg-prev').onclick = () => { page--; draw(); }; $('#pg-next').onclick = () => { page++; draw(); };
  ['#d-from', '#d-to'].forEach((s) => $(s).addEventListener('change', () => { page = 1; draw(); }));
  $('#d-clear').onclick = () => { $('#d-from').value = $('#d-to').value = ''; page = 1; draw(); };

  api('/api/scans?limit=500').then((d) => { all = d.scans; draw(); }).catch((e) => { $('#h-body').innerHTML = `<tr><td colspan="7"><div class="empty"><strong>Could not load history.</strong>${esc(e.message)}</div></td></tr>`; });
})();
