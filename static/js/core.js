/* core.js — shared helpers: api(), escaping, toast, and the hand-drawn charts. */
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SEV_VAR = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--mark)', LOW: 'var(--low)' };
const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const csrfToken = () => document.querySelector('meta[name="csrf-token"]')?.content || '';

async function api(url, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken()) headers['X-CSRFToken'] = csrfToken();
  const res = await fetch(url, { method, headers, credentials: 'same-origin', body: body !== undefined ? JSON.stringify(body) : undefined });
  if (!(res.headers.get('content-type') || '').includes('json')) {
    if (res.redirected || res.status === 401) location.href = document.body.dataset.loginUrl || '/auth/login';
    throw new Error('Your session may have expired. Log in again.');
  }
  const data = await res.json();
  if (!res.ok) { const e = new Error(data.error || data.message || `Request failed (${res.status})`); e.data = data; e.status = res.status; throw e; }
  return data;
}

let toastTimer;
function toast(msg) {
  const t = $('#toast'); if (!t) return;
  t.textContent = msg; t.classList.add('on');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('on'), 2200);
}
async function copyText(text, okMsg = 'Copied') {
  try { await navigator.clipboard.writeText(text); toast(okMsg); }
  catch { const ta = document.createElement('textarea'); ta.value = text; document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast(okMsg); }
}

const sevBadge = (s) => `<span class="sev sev-${esc(s)}">${esc(s[0] + s.slice(1).toLowerCase())}</span>`;
const gradeBadge = (g) => `<span class="grade grade-${esc(g)}">${esc(g)}</span>`;
const fmtDate = (iso) => { const d = new Date(iso); return isNaN(d) ? esc(iso || '') : d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }); };
const sevCounts = (findings) => { const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }; findings.forEach((f) => { const s = String(f.severity || 'LOW').toUpperCase(); c[s] = (c[s] || 0) + 1; }); return c; };

/* Phase 2 adds a compliance reference; accept the likely spellings. */
function cisOf(f) {
  const v = f.cis ?? f.cis_reference ?? f.cis_id ?? f.compliance ?? f.cis_control ?? '';
  if (Array.isArray(v)) return v.join(', ');
  if (v && typeof v === 'object') return Object.values(v).join(', ');
  return String(v || '');
}

function serviceBreakdown(findings) {
  const map = {};
  findings.forEach((f) => {
    const svc = f.service || 'Other';
    const s = String(f.severity || 'LOW').toUpperCase();
    map[svc] = map[svc] || { service: svc, total: 0, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    map[svc][s] = (map[svc][s] || 0) + 1; map[svc].total++;
  });
  return Object.values(map).sort((a, b) => b.CRITICAL - a.CRITICAL || b.HIGH - a.HIGH || b.total - a.total);
}
const topRisks = (findings, n = 5) => [...findings].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)).slice(0, n);

/* ---- Charts -------------------------------------------------------------- */
function drawRibbon(el, counts) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0);
  el.innerHTML = `<div class="ribbon" role="img" aria-label="${SEVERITIES.map((s) => `${counts[s] || 0} ${s.toLowerCase()}`).join(', ')}">` +
    (total ? SEVERITIES.filter((s) => counts[s]).map((s) => `<i class="r-${s}" style="flex-grow:${counts[s]}"></i>`).join('') : '') + '</div>' +
    `<div class="legend">${SEVERITIES.map((s) => `<span>${sevBadge(s).replace('</span>', ` ${counts[s] || 0}</span>`)}</span>`).join('')}</div>`;
}

function drawDonut(el, counts) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0), R = 54, C = 2 * Math.PI * R;
  let off = 0, arcs = '';
  if (total) SEVERITIES.forEach((s) => {
    const len = (counts[s] || 0) / total * C; if (!len) return;
    arcs += `<circle r="${R}" cx="70" cy="70" fill="none" stroke="${SEV_VAR[s]}" stroke-width="22" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 70 70)"/>`;
    off += len;
  });
  el.innerHTML = `<svg class="donut" viewBox="0 0 140 140" role="img" aria-label="Findings by severity" width="170" height="170">
    <circle r="${R}" cx="70" cy="70" fill="none" stroke="var(--paper-2)" stroke-width="22"/>${arcs}
    <text x="70" y="78" text-anchor="middle" font-size="30" font-weight="800">${total}</text></svg>`;
}

function drawServiceBars(el, rows) {
  if (!rows.length) { el.innerHTML = '<p class="muted">No findings to break down.</p>'; return; }
  const max = Math.max(...rows.map((r) => r.total));
  el.innerHTML = rows.map((r) => `<div class="svc-row"><span>${esc(r.service)}</span>
    <span class="bar" style="width:${Math.max(8, r.total / max * 100)}%">${SEVERITIES.filter((s) => r[s]).map((s) => `<i style="flex-grow:${r[s]};background:${SEV_VAR[s]}" title="${r[s]} ${s.toLowerCase()}"></i>`).join('')}</span>
    <span class="n">${r.total}</span></div>`).join('');
}

function drawTrend(el, scans) {            // scans: oldest -> newest, each {score, grade, created_at, id}
  if (scans.length < 2) { el.innerHTML = '<p class="muted">Run at least two scans to see how your score moves over time.</p>'; return; }
  const W = 960, H = 240, L = 34, R = 12, T = 14, B = 26;
  const x = (i) => L + i * (W - L - R) / (scans.length - 1), y = (v) => T + (100 - v) * (H - T - B) / 100;
  const grid = [0, 25, 50, 75, 100].map((v) => `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`).join('');
  const pts = scans.map((s, i) => `${x(i)},${y(s.score)}`).join(' ');
  const dots = scans.map((s, i) => `<a href="/scan/${s.id}"><circle cx="${x(i)}" cy="${y(s.score)}" r="6" fill="var(--${{ A: 'low', B: 'low', C: 'med', D: 'high', F: 'crit' }[s.grade] || 'low'})"><title>Scan #${s.id}: ${s.score}/100 (${s.grade}) on ${new Date(s.created_at).toLocaleDateString()}</title></circle></a>`).join('');
  el.innerHTML = `<svg class="trend" viewBox="0 0 ${W} ${H}" role="img" aria-label="Score trend over ${scans.length} scans">${grid}<polyline class="line" points="${pts}"/>${dots}</svg>`;
}

/* Flash messages can be dismissed on every page. */
document.addEventListener('click', (e) => { const b = e.target.closest('.flash button'); if (b) b.parentElement.remove(); });

/* Finding lifecycle + structured remediation (shared by scan detail and finding history). */
const LC_TEXT = { NEW: 'New', OPEN: 'Open', REOPENED: 'Reopened', RESOLVED: 'Resolved' };
const statusChip = (s) => s ? `<span class="st-chip st-${esc(s)}">${esc(LC_TEXT[s] || s)}</span>` : '';
const safeUrl = (u) => /^https:\/\//.test(String(u || '')) ? u : '';

/* Render remediation. Older findings only carry the plain `remediation` string. */
function remediationHtml(f) {
  const d = f.remediation_detail;
  const summary = esc(f.remediation || (d && d.summary) || 'No remediation text recorded.');
  if (!d || typeof d !== 'object') return `<div class="fix"><span class="fix-text">${summary}</span><button type="button" class="btn btn-sm copy">Copy</button></div>`;
  const list = (tag, items) => (items || []).length ? `<${tag}>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</${tag}>` : '';
  const refs = (d.references || []).map(safeUrl).filter(Boolean);
  return `<div class="fix"><span class="fix-text">${esc(d.summary || f.remediation || '')}</span><button type="button" class="btn btn-sm copy">Copy</button></div>
    <div class="remed">
      ${(d.steps || []).length ? `<h5>Steps</h5>${list('ol', d.steps)}` : ''}
      ${(d.verify || []).length ? `<h5>Verify the fix</h5>${list('ul', d.verify)}` : ''}
      ${refs.length || d.cis ? `<h5>References</h5><ul>${d.cis ? `<li>${esc(d.cis)}</li>` : ''}${refs.map((u) => `<li><a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u.replace('https://docs.aws.amazon.com/', 'AWS docs: '))}</a></li>`).join('')}</ul>` : ''}
    </div>`;
}

/* Evidence: the AWS configuration values that triggered the rule.
   Keys are AWS API field names where one exists; everything is escaped. */
function evidenceValue(v) {
  if (v === null || v === undefined || v === '') return '<span class="muted">not set</span>';
  if (Array.isArray(v)) {
    if (!v.length) return '<span class="muted">none</span>';
    if (v.every((x) => x === null || typeof x !== 'object')) return esc(v.join(', '));
  }
  if (typeof v === 'object') return esc(JSON.stringify(v));
  return esc(String(v));
}

function evidenceHtml(ev) {
  const keys = ev && typeof ev === 'object' && !Array.isArray(ev) ? Object.keys(ev) : [];
  if (!keys.length) return '';
  return `<dl class="lc-meta evidence">${keys.map((k) => `<dt>${esc(k)}</dt><dd class="mono">${evidenceValue(ev[k])}</dd>`).join('')}</dl>`;
}

/* Plain-text version for the Copy button. */
function remediationText(f) {
  const d = f.remediation_detail;
  if (!d || typeof d !== 'object') return f.remediation || '';
  const out = [d.summary || f.remediation || ''];
  if ((d.steps || []).length) out.push('', 'Steps:', ...d.steps.map((s, i) => `${i + 1}. ${s}`));
  if ((d.verify || []).length) out.push('', 'Verify:', ...d.verify.map((s) => `- ${s}`));
  if (d.cis || (d.references || []).length) out.push('', 'References:', ...(d.cis ? [d.cis] : []), ...(d.references || []));
  return out.join('\n');
}
