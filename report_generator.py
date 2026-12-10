"""
report_generator.py — PDF report v2 (Phase 3).

Same entry point as before:  generate_pdf_report(scan_data) -> BytesIO
scan_data needs: score, grade, findings, timestamp
scan_data may also carry (all optional): scan_id, region, scan_duration_ms,
                                         scanner_status (dict or JSON string), partial_scan, owner

Layout: cover page, executive summary (charts + top risks), per-service findings
with CIS references and fix steps, scanner coverage, "Page X of Y" footer.
Built with ReportLab platypus; charts are drawn natively, so no extra packages are needed.
"""
import json
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Circle, Drawing, Rect, String
from reportlab.lib.colors import HexColor, white
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, Frame, NextPageTemplate, PageBreak,
                                PageTemplate, Paragraph, Spacer, Table, TableStyle)

INK, INK2, INK3 = HexColor('#1D212A'), HexColor('#474E5C'), HexColor('#6B7282')
RULE, PAPER2, MARK = HexColor('#C7CDD8'), HexColor('#ECEFF3'), HexColor('#F4D43C')
SEV_COLOR = {'CRITICAL': HexColor('#C8233A'), 'HIGH': HexColor('#D9621B'), 'MEDIUM': HexColor('#F4D43C'), 'LOW': HexColor('#3F6B8F')}
SEV_TEXT = {'CRITICAL': HexColor('#C8233A'), 'HIGH': HexColor('#D9621B'), 'MEDIUM': HexColor('#8A6900'), 'LOW': HexColor('#3F6B8F')}
GRADE_COLOR = {'A': HexColor('#3F6B8F'), 'B': HexColor('#3F6B8F'), 'C': HexColor('#8A6900'), 'D': HexColor('#D9621B'), 'F': HexColor('#C8233A')}
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
PAGE_W, PAGE_H = A4
MARGIN = 20 * mm


def _t(v):
    """Escape for Paragraph markup and keep to characters the built-in fonts can draw."""
    s = '' if v is None else str(v)
    s = s.replace('\u2192', '->').replace('\u2019', "'").replace('\u201c', '"').replace('\u201d', '"').replace('\u2022', '-')
    return escape(s.encode('latin-1', 'replace').decode('latin-1')).replace('\n', '<br/>')


S = {
    'body': ParagraphStyle('body', fontName='Helvetica', fontSize=9.5, leading=13.5, textColor=INK, alignment=TA_LEFT),
    'small': ParagraphStyle('small', fontName='Helvetica', fontSize=8.5, leading=12, textColor=INK3),
    'h1': ParagraphStyle('h1', fontName='Helvetica-Bold', fontSize=20, leading=24, textColor=INK, spaceAfter=4),
    'h2': ParagraphStyle('h2', fontName='Helvetica-Bold', fontSize=13, leading=16, textColor=INK, spaceBefore=14, spaceAfter=6, keepWithNext=1),
    'issue': ParagraphStyle('issue', fontName='Helvetica-Bold', fontSize=10, leading=13, textColor=INK),
    'mono': ParagraphStyle('mono', fontName='Courier', fontSize=8.5, leading=11.5, textColor=INK2),
    'fix': ParagraphStyle('fix', fontName='Courier', fontSize=8, leading=11, textColor=white),
    'label': ParagraphStyle('label', fontName='Helvetica-Bold', fontSize=8.5, leading=11, textColor=INK3),
}


# ------------------------------------------------------------------ small helpers
def _counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[str(f.get('severity', 'LOW')).upper()] = c.get(str(f.get('severity', 'LOW')).upper(), 0) + 1
    return c


def _cis(f):
    v = f.get('cis') or f.get('cis_reference') or f.get('cis_id') or f.get('compliance') or ''
    if isinstance(v, (list, tuple)):
        return ', '.join(map(str, v))
    if isinstance(v, dict):
        return ', '.join(map(str, v.values()))
    return str(v)


def _evidence_text(f):
    """One line per evidence field, e.g. 'IpProtocol: tcp'. '' when none recorded."""
    ev = f.get('evidence')
    if not isinstance(ev, dict) or not ev:
        return ''
    lines = []
    for key, value in ev.items():
        if value is None or value == '':
            value = 'not set'
        elif isinstance(value, (list, dict)):
            value = json.dumps(value, default=str)
        lines.append(f'{key}: {value}')
    return '\n'.join(lines)[:1500]


def _status(scan_data):
    st = scan_data.get('scanner_status')
    if isinstance(st, str):
        try:
            st = json.loads(st)
        except ValueError:
            st = None
    return st if isinstance(st, dict) else None


def _service_rows(findings):
    rows = {}
    for f in findings:
        svc = f.get('service') or 'Other'
        r = rows.setdefault(svc, {s: 0 for s in SEVERITIES})
        r[str(f.get('severity', 'LOW')).upper()] += 1
    return sorted(rows.items(), key=lambda kv: (-kv[1]['CRITICAL'], -kv[1]['HIGH'], -sum(kv[1].values())))


# ------------------------------------------------------------------ drawings
def _stamp(grade, score, size=46 * mm):
    d = Drawing(size, size)
    c, col = size / 2, GRADE_COLOR.get(grade, INK)
    d.add(Circle(c, c, c - 2, strokeColor=col, strokeWidth=3, fillColor=None))
    d.add(Circle(c, c, c - 7, strokeColor=col, strokeWidth=1.2, fillColor=None))
    d.add(String(c, c - 4 * mm, str(grade), fontName='Helvetica-Bold', fontSize=64, fillColor=col, textAnchor='middle'))
    d.add(String(c, 7 * mm, f'{score} / 100', fontName='Helvetica-Bold', fontSize=9, fillColor=col, textAnchor='middle'))
    return d


def _ribbon(counts, width):
    h = 16
    d = Drawing(width, h + 22)
    d.add(Rect(0, 22, width, h, fillColor=PAPER2, strokeColor=INK, strokeWidth=1.2))
    total = sum(counts.values())
    x = 0
    for s in SEVERITIES:
        if counts[s] and total:
            w = width * counts[s] / total
            d.add(Rect(x, 22, w, h, fillColor=SEV_COLOR[s], strokeColor=None))
            x += w
    d.add(Rect(0, 22, width, h, fillColor=None, strokeColor=INK, strokeWidth=1.2))
    lx = 0
    for s in SEVERITIES:
        d.add(Rect(lx, 6, 7, 7, fillColor=SEV_COLOR[s], strokeColor=INK if s == 'MEDIUM' else None, strokeWidth=.5))
        label = f'{s.title()} {counts[s]}'
        d.add(String(lx + 11, 6, label, fontName='Helvetica', fontSize=8.5, fillColor=INK2))
        lx += 11 + len(label) * 4.9 + 14
    return d


def _service_chart(rows, width):
    if not rows:
        return Spacer(1, 1)
    row_h, label_w = 15, 84
    d = Drawing(width, row_h * len(rows) + 4)
    mx = max(sum(r.values()) for _, r in rows)
    bar_max = width - label_w - 28
    for i, (svc, r) in enumerate(rows):
        y = (len(rows) - 1 - i) * row_h + 3
        d.add(String(0, y + 2, svc[:20], fontName='Helvetica', fontSize=8.5, fillColor=INK))
        x, tot = label_w, sum(r.values())
        for s in SEVERITIES:
            if r[s]:
                w = bar_max * r[s] / mx
                d.add(Rect(x, y, w, 9, fillColor=SEV_COLOR[s], strokeColor=white, strokeWidth=.6))
                x += w
        d.add(String(x + 5, y + 1, str(tot), fontName='Helvetica-Bold', fontSize=8.5, fillColor=INK))
    return d


# ------------------------------------------------------------------ page furniture
class _NumberedCanvas(rl_canvas.Canvas):
    """Two-pass canvas so the footer can say 'Page X of Y'."""
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._saved = []

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            if self._pageNumber > 1:          # cover page stays clean
                self.setStrokeColor(RULE)
                self.setLineWidth(.6)
                self.line(MARGIN, 16 * mm, PAGE_W - MARGIN, 16 * mm)
                self.setFont('Helvetica', 8)
                self.setFillColor(INK3)
                self.drawString(MARGIN, 11 * mm, 'Cloud Scanner security report')
                self.drawRightString(PAGE_W - MARGIN, 11 * mm, f'Page {self._pageNumber} of {total}')
            super().showPage()
        super().save()


def _cover(canv, doc):
    canv.saveState()
    canv.setFillColor(MARK)
    canv.rect(0, PAGE_H - 14 * mm, PAGE_W, 14 * mm, stroke=0, fill=1)
    canv.setFillColor(INK)
    canv.setFont('Helvetica-Bold', 10)
    canv.drawString(MARGIN, PAGE_H - 9 * mm, 'Cloud Scanner')
    canv.restoreState()


# ------------------------------------------------------------------ main entry
def generate_pdf_report(scan_data):
    findings = scan_data.get('findings') or []
    score, grade = scan_data.get('score', 0), str(scan_data.get('grade', 'F'))
    counts = _counts(findings)
    status = _status(scan_data)
    partial = bool(scan_data.get('partial_scan')) or (bool(status) and any((v or {}).get('status') != 'ok' for v in status.values()))
    when = scan_data.get('timestamp') or datetime.now().isoformat()
    try:
        when_txt = datetime.fromisoformat(str(when)).strftime('%d %b %Y, %H:%M')
    except ValueError:
        when_txt = str(when)
    scan_id = scan_data.get('scan_id')
    width = PAGE_W - 2 * MARGIN

    buf = BytesIO()
    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=MARGIN, bottomMargin=24 * mm,
                          title=f'Cloud security report{f" - scan {scan_id}" if scan_id else ""}', author='Cloud Scanner')
    frame = Frame(MARGIN, 24 * mm, width, PAGE_H - MARGIN - 24 * mm, id='f', leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate('cover', [frame], onPage=_cover), PageTemplate('body', [frame])])

    story = []
    # ---- cover
    story += [Spacer(1, 38 * mm),
              Paragraph('Cloud security<br/>assessment', ParagraphStyle('t', fontName='Helvetica-Bold', fontSize=40, leading=42, textColor=INK)),
              Spacer(1, 8 * mm),
              Paragraph(_t(f'Scan #{scan_id}  |  {when_txt}' if scan_id else when_txt), S['body']),
              Spacer(1, 22 * mm), _stamp(grade, score), Spacer(1, 10 * mm)]
    meta = [('Findings', str(len(findings))), ('Critical / High', f'{counts["CRITICAL"]} / {counts["HIGH"]}')]
    if scan_data.get('region'):
        meta.append(('Region', scan_data['region']))
    if scan_data.get('owner'):
        meta.append(('Run by', scan_data['owner']))
    mt = Table([[Paragraph(_t(k), S['label']), Paragraph(_t(v), S['body'])] for k, v in meta], colWidths=[34 * mm, 80 * mm])
    mt.hAlign = 'LEFT'
    mt.setStyle(TableStyle([('LINEBELOW', (0, 0), (-1, -1), .5, RULE), ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 5), ('LEFTPADDING', (0, 0), (-1, -1), 0)]))
    story += [mt, NextPageTemplate('body'), PageBreak()]

    # ---- executive summary
    verdict = {'A': 'in good shape', 'B': 'in reasonable shape with a few gaps', 'C': 'carrying meaningful risk', 'D': 'carrying serious risk', 'F': 'in urgent need of attention'}.get(grade, 'reviewed')
    story += [Paragraph('Executive summary', S['h1']),
              Paragraph(_t(f'This scan scored {score} out of 100 (grade {grade}) and found {len(findings)} issue{"" if len(findings) == 1 else "s"}. '
                           f'The environment looks {verdict}. '
                           + (f'{counts["CRITICAL"]} critical finding{"s need" if counts["CRITICAL"] != 1 else " needs"} action first.' if counts['CRITICAL'] else 'No critical findings were detected.')), S['body'])]
    if partial:
        story += [Spacer(1, 6), Table([[Paragraph('<b>Partial scan.</b> Some scanners were skipped or failed (see Scanner coverage at the end). '
                                                  'The score only reflects what was actually checked.', S['body'])]], colWidths=[width],
                                      style=TableStyle([('BACKGROUND', (0, 0), (-1, -1), HexColor('#F6EBC2')), ('LINEBEFORE', (0, 0), (0, -1), 4, SEV_COLOR['MEDIUM']),
                                                        ('LEFTPADDING', (0, 0), (-1, -1), 9), ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))]
    story += [Paragraph('Findings by severity', S['h2']), _ribbon(counts, width)]
    rows = _service_rows(findings)
    story += [Paragraph('Findings by service', S['h2']), _service_chart(rows, width)]

    order = {s: i for i, s in enumerate(SEVERITIES)}
    top = sorted(findings, key=lambda f: order.get(str(f.get('severity', 'LOW')).upper(), 9))[:5]
    if top:
        story.append(Paragraph('Fix these first', S['h2']))
        for f in top:
            sev = str(f.get('severity', 'LOW')).upper()
            story.append(Paragraph(f'<font color="{SEV_TEXT.get(sev, INK).hexval().replace("0x", "#")}"><b>{sev.title()}</b></font>&nbsp; {_t(f.get("issue"))} '
                                   f'<font color="#6B7282">({_t(f.get("service"))}: {_t(f.get("resource"))})</font>', S['body']))
            story.append(Spacer(1, 3))
    story.append(PageBreak())

    # ---- findings grouped by service
    story.append(Paragraph('Findings by service', S['h1']))
    if not findings:
        story.append(Paragraph('Nothing to report. Every enabled check passed.', S['body']))
    by_service = {}
    for f in sorted(findings, key=lambda f: order.get(str(f.get('severity', 'LOW')).upper(), 9)):
        by_service.setdefault(f.get('service') or 'Other', []).append(f)
    for svc, items in sorted(by_service.items(), key=lambda kv: (order.get(str(kv[1][0].get('severity', 'LOW')).upper(), 9), kv[0])):
        story.append(Paragraph(f'{_t(svc)} <font size="9" color="#6B7282">({len(items)} finding{"" if len(items) == 1 else "s"})</font>', S['h2']))
        for f in items:
            sev = str(f.get('severity', 'LOW')).upper()
            head = [Paragraph(f'<font color="{SEV_TEXT.get(sev, INK).hexval().replace("0x", "#")}"><b>{sev.title()}</b></font>' + (f' &nbsp;<font color="#6B7282">{_t(f.get("id"))}</font>' if f.get('id') else ''), S['small']),
                    Paragraph(_t(f.get('issue')), S['issue']),
                    Paragraph(_t(f.get('resource')), S['mono'])]
            body = [Paragraph('<b>Why it matters.</b> ' + _t((f.get('impact') or 'Not recorded.')[:1200]), S['body'])]
            if _cis(f):
                body.append(Paragraph('<b>CIS reference.</b> ' + _t(_cis(f)), S['body']))
            if _evidence_text(f):
                body += [Spacer(1, 2), Paragraph('<b>Evidence</b>', S['small']),
                         Paragraph(_t(_evidence_text(f)), S['mono'])]
            fix = Table([[Paragraph(_t((f.get('remediation') or 'Not recorded.')[:2500]), S['fix'])]], colWidths=[width - 14])
            fix.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), INK), ('LEFTPADDING', (0, 0), (-1, -1), 7), ('RIGHTPADDING', (0, 0), (-1, -1), 7), ('TOPPADDING', (0, 0), (-1, -1), 5), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))
            card = Table([[head + body + [Spacer(1, 3), Paragraph('<b>How to fix it</b>', S['small']), fix]]], colWidths=[width])
            card.setStyle(TableStyle([('LINEBEFORE', (0, 0), (0, -1), 4, SEV_COLOR.get(sev, RULE)), ('BOX', (0, 0), (-1, -1), .5, RULE),
                                      ('LEFTPADDING', (0, 0), (-1, -1), 8), ('RIGHTPADDING', (0, 0), (-1, -1), 7), ('TOPPADDING', (0, 0), (-1, -1), 6), ('BOTTOMPADDING', (0, 0), (-1, -1), 7)]))
            story += [card, Spacer(1, 7)]

    # ---- scanner coverage
    if status:
        story += [Paragraph('Scanner coverage', S['h1'] if not findings else S['h2'])]
        data = [[Paragraph('Scanner', S['label']), Paragraph('Result', S['label']), Paragraph('Findings', S['label']), Paragraph('Note', S['label'])]]
        for name, v in status.items():
            v = v or {}
            data.append([Paragraph(_t(name), S['body']), Paragraph(_t(v.get('status', '')), S['body']), Paragraph(_t(v.get('findings_count', '')), S['body']),
                         Paragraph(_t(v.get('message') or (v.get('errors') or [''])[0]), S['small'])])
        ct = Table(data, colWidths=[40 * mm, 24 * mm, 20 * mm, width - 84 * mm], repeatRows=1)
        ct.setStyle(TableStyle([('LINEBELOW', (0, 0), (-1, 0), 1, INK), ('LINEBELOW', (0, 1), (-1, -1), .4, RULE), ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (0, -1), 0)]))
        story.append(ct)

    story.append(Spacer(1, 10))
    story.append(Paragraph('Generated automatically. Scores reflect only the checks that ran at the time of the scan.', S['small']))
    doc.build(story, canvasmaker=_NumberedCanvas)
    buf.seek(0)
    return buf
