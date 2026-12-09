# Phase 3 frontend: how to drop it in

This is an overlay. Copy it over your repo root; every file lands in a place Git can diff,
so `git diff` shows exactly what changed and `git checkout -- <file>` undoes any of it.

## New files
- `ui_api.py`            one blueprint: JSON API, CSV/JSON export, compare, delete, test-connection, 403/404/500 handlers
- `static/css/app.css`   the whole design system (no Tailwind, no CDN scripts)
- `static/js/*.js`       theme, core (api, charts), dashboard, scan_detail, history, compare, connect
- `templates/errors/`    403, 404, 500

## Replaced files (review the diff before committing)
- `templates/base.html, index.html, history.html, connect.html, login.html, register.html, scan_detail.html`
- `templates/compare.html` (new)
- `report_generator.py`  PDF v2. Same function name and signature as before.

## The only edit you make by hand: app.py
```python
from ui_api import ui_bp            # with the other imports
app.register_blueprint(ui_bp)       # right after app = Flask(...) / the auth blueprint
```

## Optional: richer PDF
In `download_report`, add three keys to `scan_data` so the PDF shows scan number, region and scanner coverage:
```python
'scan_id': scan_id, 'region': scan.get('region'), 'scanner_status': scan.get('scanner_status'),
```

## Things to check against your real clone
1. `base.html`: if Shreyas added admin links, a CSRF meta tag or other chrome, merge it in. CSRF is already handled
   if Flask-WTF's `csrf_token()` exists (hidden inputs + `X-CSRFToken` header are emitted automatically).
2. `ui_api.py` -> `OPTIONAL_NAV`: put the real endpoint names of the admin / audit-log / schedule pages there and
   the nav links appear for the right roles.
3. `report_generator.py`: if Sarthak's version passes other keys for the partial-scan label, keep them. The new one
   accepts `partial_scan` or works it out from `scanner_status`.
4. Delete leftovers if they still exist: `static/style.css`, `static/dashboard.js`.
5. If Parth named the CIS field something other than `cis`, `cis_reference`, `cis_id` or `compliance`, add it to
   `cisOf()` in `static/js/core.js` and `_cis()` in `report_generator.py`.

## Design decisions worth knowing
- Charts are hand-drawn SVG/CSS (`core.js`), not Chart.js. The plan says Chart.js; swapping is easy if your team requires it.
- Per-service numbers are counted from the findings, not from Parth's `get_service_breakdown()`. Ask him to confirm the totals match.
- Scan progress on the dashboard is indicative: `/api/scan` answers once, so the roster steps through scanners while it waits,
  then shows the real status per scanner.
- Deleting a scan is owner-or-admin. There is no audit-log hook for it yet; add one in `api_delete_scan` if Phase 4 has an audit table.
