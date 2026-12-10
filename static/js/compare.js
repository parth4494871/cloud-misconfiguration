/* compare.js — what's new, fixed and unchanged between two scans. */
(function () {
  const A = $('#cmp-a'), B = $('#cmp-b'), out = $('#cmp-out');
  const params = new URLSearchParams(location.search);
  const item = (f) => `<li>${sevBadge(f.severity)} <strong>${esc(f.issue)}</strong>${f.id ? ` <span class="chip">${esc(f.id)}</span>` : ''}<div class="where">${esc(f.service)} / <span class="mono">${esc(f.resource)}</span></div></li>`;
  const col = (cls, title, list, empty) => `<section class="sheet cmp-col"><h3>${title}<span>${list.length}</span></h3>${list.length ? `<ul class="cmp-list ${cls}">${list.map(item).join('')}</ul>` : `<div class="empty">${empty}</div>`}</section>`;

  async function run() {
    if (!A.value || !B.value) return;
    if (A.value === B.value) { out.innerHTML = '<div class="empty"><strong>Pick two different scans.</strong>Comparing a scan with itself would show nothing new.</div>'; return; }
    history.replaceState(null, '', `?a=${A.value}&b=${B.value}`);
    out.innerHTML = '<p class="muted">Comparing…</p>';
    try {
      const d = await api(`/api/compare?a=${A.value}&b=${B.value}`), delta = d.b.score - d.a.score;
      out.innerHTML = `<div class="sheet"><div class="sheet-body score-block">
          <div>${gradeBadge(d.a.grade)} <strong>${d.a.score}</strong> <span class="muted">scan #${d.a.id}, ${fmtDate(d.a.created_at)}</span></div>
          <div class="mark"><strong>${delta > 0 ? '+' : ''}${delta} points</strong></div>
          <div>${gradeBadge(d.b.grade)} <strong>${d.b.score}</strong> <span class="muted">scan #${d.b.id}, ${fmtDate(d.b.created_at)}</span></div></div></div>
        <div class="grid-3" style="margin-top:1.5rem">
          ${col('cmp-new', 'New since baseline', d.new, 'Nothing new appeared.')}
          ${col('cmp-fixed', 'Fixed', d.fixed, 'Nothing was fixed between these scans.')}
          ${col('cmp-same', 'Still open', d.unchanged, 'No findings carried over.')}</div>`;
    } catch (e) { out.innerHTML = `<div class="empty"><strong>Could not compare.</strong>${esc(e.message)}</div>`; }
  }

  api('/api/scans?limit=500').then(({ scans }) => {
    if (scans.length < 2) { out.innerHTML = '<div class="empty"><strong>You need two scans to compare.</strong>Run another scan from the dashboard first.</div>'; return; }
    const opt = (s) => `<option value="${s.id}">#${s.id}  ${s.score}/100 ${s.grade}  ${new Date(s.created_at).toLocaleDateString()}</option>`;
    A.innerHTML = B.innerHTML = scans.map(opt).join('');
    A.value = params.get('a') || scans[1].id; B.value = params.get('b') || scans[0].id;
    A.onchange = B.onchange = run; $('#swap').onclick = () => { [A.value, B.value] = [B.value, A.value]; run(); };
    run();
  }).catch((e) => { out.innerHTML = `<div class="empty"><strong>Could not load scans.</strong>${esc(e.message)}</div>`; });
})();
