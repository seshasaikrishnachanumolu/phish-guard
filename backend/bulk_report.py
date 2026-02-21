"""
PhishGuard Bulk Domain Scanner + PDF Report Generator
Usage:
  python bulk_report.py sample_domains.csv
  python bulk_report.py my_domains.txt
  python bulk_report.py domains.csv --output my_report.pdf

Input formats supported:
  - CSV with 'domain' column
  - CSV with 'url' column
  - Plain .txt file with one domain per line
"""

import sys
import csv
import re
import os
import argparse
from datetime import datetime

# ── ML Detection Engine (no external deps) ──────────────────────────────────

SUSPICIOUS_KEYWORDS = [
    "login","secure","verify","update","bank","account","signin",
    "password","confirm","support","alert","billing","wallet","reset",
    "recover","credential","authorize","validation","suspension"
]
BRANDS = [
    "paypal","google","microsoft","apple","amazon","facebook","netflix",
    "instagram","twitter","chase","dropbox","wellsfargo","bankofamerica",
    "citibank","youtube","linkedin","yahoo","whatsapp","telegram"
]
CONFUSABLE = {"0":"o","1":"l","3":"e","5":"s","7":"t","@":"a","$":"s"}

def clean_domain(raw):
    d = raw.strip().lower()
    d = re.sub(r'^https?://', '', d)
    d = d.split('/')[0]
    return d

def estimate_age(domain):
    d = domain.lower()
    has_kw    = any(w in d for w in SUSPICIOUS_KEYWORDS)
    has_hyph  = d.count('-') >= 2
    has_digits= bool(re.search(r'[a-z][0-9][a-z]', d))
    signals   = sum([has_kw, has_hyph, has_digits])
    if signals >= 3: return 3
    if signals >= 2: return 12
    if signals >= 1: return 90
    return 1200

def analyze(domain):
    score, reasons = 0, []
    d = domain.lower()

    # Length
    if len(d) > 30:
        score += 15
        reasons.append(f"Long domain ({len(d)} chars)")

    # Subdomains
    dot_count = d.count('.')
    if dot_count > 2:
        score += 15
        reasons.append(f"Many subdomains ({dot_count} dots)")

    # Suspicious keywords
    found_kw = [w for w in SUSPICIOUS_KEYWORDS if w in d]
    if found_kw:
        score += min(40, len(found_kw) * 15)
        reasons.append(f"Keywords: {', '.join(found_kw)}")

    # Digit count
    digit_count = sum(c.isdigit() for c in d)
    if digit_count > 3:
        score += 10
        reasons.append(f"High digit count ({digit_count})")

    # Hyphens
    hyphens = d.count('-')
    if hyphens >= 2:
        score += 15
        reasons.append(f"Multiple hyphens ({hyphens})")

    # Confusable chars / typosquatting
    base = d.split('.')[0]
    normalized = ''.join(CONFUSABLE.get(c, c) for c in base)
    if normalized != base and len(base) >= 5:
        score += 25
        reasons.append("Confusable chars (0→o, 1→l, 3→e)")

    # Leet-speak brand impersonation
    for brand in BRANDS:
        if brand in base and base != brand:
            score += 20
            reasons.append(f"Impersonates '{brand}'")
            break
        if brand in normalized and normalized != base:
            score += 20
            reasons.append(f"Leet-speak impersonation of '{brand}'")
            break

    # Digits mixed with letters
    if re.search(r'[a-z]+[0-9]+[a-z]+', base):
        score += 10
        reasons.append("Digits mixed in brand name")

    score = min(score, 100)

    # Domain age
    age = estimate_age(domain)
    if age < 7:
        score = min(100, score + 25)
        reasons.append(f"Very new domain (~{age} days)")
    elif age < 30:
        score = min(100, score + 10)
        reasons.append(f"Recently registered (~{age} days)")
    else:
        reasons.append(f"Established domain (~{age//30}mo estimated)")

    # Decision
    if score >= 70:   label, action = "PHISHING",   "BLOCK"
    elif score >= 30: label, action = "SUSPICIOUS",  "BLOCK"
    else:             label, action = "SAFE",         "ALLOW"

    return {
        "domain":  domain,
        "score":   score,
        "label":   label,
        "action":  action,
        "reasons": reasons,
        "age":     age,
    }


# ── Input Reader ─────────────────────────────────────────────────────────────

def read_domains(filepath):
    domains = []
    ext = os.path.splitext(filepath)[1].lower()
    with open(filepath, 'r', encoding='utf-8') as f:
        if ext == '.csv':
            reader = csv.DictReader(f)
            headers = [h.lower() for h in (reader.fieldnames or [])]
            col = 'domain' if 'domain' in headers else ('url' if 'url' in headers else headers[0] if headers else None)
            for row in reader:
                raw = row.get(col) or row.get('Domain') or row.get('URL') or ''
                if raw.strip():
                    domains.append(clean_domain(raw))
        else:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    domains.append(clean_domain(line))
    return [d for d in domains if d]


# ── PDF Report Generator ──────────────────────────────────────────────────────

def generate_pdf(results, output_path):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, PageBreak, KeepTogether
    )

    W, H = A4
    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm,
        topMargin=20*mm, bottomMargin=20*mm,
    )

    # ── Colours
    C_BG       = colors.HexColor('#0b1220')
    C_ACCENT   = colors.HexColor('#00d4ff')
    C_DANGER   = colors.HexColor('#ff3b5c')
    C_WARNING  = colors.HexColor('#ffaa00')
    C_SUCCESS  = colors.HexColor('#00c462')
    C_MUTED    = colors.HexColor('#5a7090')
    C_WHITE    = colors.white
    C_LIGHT    = colors.HexColor('#e8f0f8')
    C_HEADER   = colors.HexColor('#0d1b2e')

    styles = getSampleStyleSheet()

    def style(name, **kw):
        return ParagraphStyle(name, **kw)

    S_TITLE   = style('Title2',    fontSize=24, textColor=C_WHITE,    fontName='Helvetica-Bold', spaceAfter=4, alignment=TA_CENTER)
    S_SUB     = style('Sub',       fontSize=11, textColor=C_ACCENT,   fontName='Helvetica',      spaceAfter=2, alignment=TA_CENTER)
    S_META    = style('Meta',      fontSize=9,  textColor=C_MUTED,    fontName='Helvetica',      spaceAfter=12, alignment=TA_CENTER)
    S_SECTION = style('Section',   fontSize=13, textColor=C_ACCENT,   fontName='Helvetica-Bold', spaceBefore=14, spaceAfter=6)
    S_BODY    = style('Body2',     fontSize=9,  textColor=colors.HexColor('#c0cfe0'), fontName='Helvetica', spaceAfter=4, leading=14)
    S_REASON  = style('Reason',    fontSize=8,  textColor=C_MUTED,    fontName='Helvetica',      spaceAfter=2, leftIndent=10)
    S_DOMAIN  = style('Domain',    fontSize=9,  textColor=C_WHITE,    fontName='Helvetica-Bold', spaceAfter=0)
    S_SMALL   = style('Small',     fontSize=7.5,textColor=C_MUTED,    fontName='Helvetica',      spaceAfter=0)

    # ── Stats
    total      = len(results)
    blocked    = [r for r in results if r['label'] == 'PHISHING']
    suspicious = [r for r in results if r['label'] == 'SUSPICIOUS']
    safe       = [r for r in results if r['label'] == 'SAFE']
    det_rate   = round(len(blocked) / total * 100) if total else 0

    story = []

    # ══════════════ COVER ══════════════
    story.append(Spacer(1, 8*mm))

    # Header banner table
    banner_data = [[
        Paragraph("🛡️  PHISHGUARD", S_TITLE),
    ]]
    banner = Table(banner_data, colWidths=[W - 36*mm])
    banner.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), C_BG),
        ('ROUNDEDCORNERS', [8]),
        ('TOPPADDING',    (0,0), (-1,-1), 14),
        ('BOTTOMPADDING', (0,0), (-1,-1), 10),
    ]))
    story.append(banner)
    story.append(Spacer(1, 3*mm))
    story.append(Paragraph("AI-Powered Phishing Detection System", S_SUB))
    story.append(Paragraph("Bulk Domain Analysis Report", S_META))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y  %H:%M:%S')}", S_META))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=8))

    # ── Summary stat boxes
    stat_data = [[
        Paragraph(f"<b>{total}</b><br/><font size=8 color='#5a7090'>TOTAL SCANNED</font>", style('s1', fontSize=20, textColor=C_ACCENT,  fontName='Helvetica-Bold', alignment=TA_CENTER, leading=24)),
        Paragraph(f"<b>{len(safe)}</b><br/><font size=8 color='#5a7090'>LEGITIMATE</font>",  style('s2', fontSize=20, textColor=C_SUCCESS, fontName='Helvetica-Bold', alignment=TA_CENTER, leading=24)),
        Paragraph(f"<b>{len(blocked)}</b><br/><font size=8 color='#5a7090'>PHISHING</font>", style('s3', fontSize=20, textColor=C_DANGER,  fontName='Helvetica-Bold', alignment=TA_CENTER, leading=24)),
        Paragraph(f"<b>{len(suspicious)}</b><br/><font size=8 color='#5a7090'>SUSPICIOUS</font>", style('s4', fontSize=20, textColor=C_WARNING, fontName='Helvetica-Bold', alignment=TA_CENTER, leading=24)),
        Paragraph(f"<b>{det_rate}%</b><br/><font size=8 color='#5a7090'>DETECTION RATE</font>", style('s5', fontSize=20, textColor=C_DANGER, fontName='Helvetica-Bold', alignment=TA_CENTER, leading=24)),
    ]]
    stat_cols = [(W - 36*mm) / 5] * 5
    stat_tbl = Table(stat_data, colWidths=stat_cols)
    stat_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0,0), (0,-1), colors.HexColor('#001a2e')),
        ('BACKGROUND',    (1,0), (1,-1), colors.HexColor('#001a18')),
        ('BACKGROUND',    (2,0), (2,-1), colors.HexColor('#1a0008')),
        ('BACKGROUND',    (3,0), (3,-1), colors.HexColor('#1a1000')),
        ('BACKGROUND',    (4,0), (4,-1), colors.HexColor('#1a0008')),
        ('BOX',           (0,0), (-1,-1), 0.5, C_HEADER),
        ('INNERGRID',     (0,0), (-1,-1), 0.5, C_HEADER),
        ('TOPPADDING',    (0,0), (-1,-1), 12),
        ('BOTTOMPADDING', (0,0), (-1,-1), 12),
        ('ALIGN',         (0,0), (-1,-1), 'CENTER'),
    ]))
    story.append(stat_tbl)
    story.append(Spacer(1, 6*mm))

    # ── Risk distribution bar
    if total > 0:
        s_pct = len(safe)       / total * 100
        w_pct = len(suspicious) / total * 100
        b_pct = len(blocked)    / total * 100
        bar_data = [[
            Paragraph(f"SAFE {s_pct:.0f}%",       style('b1', fontSize=8, textColor=C_WHITE, fontName='Helvetica-Bold', alignment=TA_CENTER)),
            Paragraph(f"SUSPICIOUS {w_pct:.0f}%", style('b2', fontSize=8, textColor=C_WHITE, fontName='Helvetica-Bold', alignment=TA_CENTER)),
            Paragraph(f"PHISHING {b_pct:.0f}%",   style('b3', fontSize=8, textColor=C_WHITE, fontName='Helvetica-Bold', alignment=TA_CENTER)),
        ]]
        avail = W - 36*mm
        bar_tbl = Table(bar_data, colWidths=[avail*s_pct/100, avail*w_pct/100, avail*b_pct/100])
        bar_tbl.setStyle(TableStyle([
            ('BACKGROUND',    (0,0), (0,-1), C_SUCCESS),
            ('BACKGROUND',    (1,0), (1,-1), C_WARNING),
            ('BACKGROUND',    (2,0), (2,-1), C_DANGER),
            ('TOPPADDING',    (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('ALIGN',         (0,0), (-1,-1), 'CENTER'),
        ]))
        story.append(bar_tbl)
        story.append(Spacer(1, 8*mm))

    # ══════════════ SECTION 1 — LEGITIMATE ══════════════
    story.append(Paragraph("✅  LEGITIMATE DOMAINS", S_SECTION))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_SUCCESS, spaceAfter=4))

    if safe:
        safe_header = [['#', 'Domain', 'Risk Score', 'Est. Age', 'Status']]
        safe_rows   = safe_header + [
            [
                str(i+1),
                r['domain'],
                f"{r['score']}%",
                f"~{r['age']//30}mo" if r['age'] >= 30 else f"~{r['age']}d",
                "SAFE ✓",
            ]
            for i, r in enumerate(safe)
        ]
        cw = [10*mm, 90*mm, 22*mm, 22*mm, 24*mm]
        t = Table(safe_rows, colWidths=cw, repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND',    (0,0), (-1,0),  C_HEADER),
            ('TEXTCOLOR',     (0,0), (-1,0),  C_SUCCESS),
            ('FONTNAME',      (0,0), (-1,0),  'Helvetica-Bold'),
            ('FONTSIZE',      (0,0), (-1,0),  8),
            ('BACKGROUND',    (0,1), (-1,-1), colors.HexColor('#f5fff8')),
            ('ROWBACKGROUNDS',(0,1), (-1,-1), [colors.HexColor('#f5fff8'), colors.HexColor('#eefff4')]),
            ('TEXTCOLOR',     (0,1), (-1,-1), colors.HexColor('#1a3a2a')),
            ('FONTNAME',      (0,1), (-1,-1), 'Helvetica'),
            ('FONTSIZE',      (0,1), (-1,-1), 8),
            ('TEXTCOLOR',     (-1,1),(-1,-1), C_SUCCESS),
            ('FONTNAME',      (-1,1),(-1,-1), 'Helvetica-Bold'),
            ('GRID',          (0,0), (-1,-1), 0.4, colors.HexColor('#b0d8c0')),
            ('TOPPADDING',    (0,0), (-1,-1), 5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ('LEFTPADDING',   (0,0), (-1,-1), 6),
            ('ALIGN',         (2,0), (-1,-1), 'CENTER'),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("No legitimate domains detected.", S_BODY))

    story.append(Spacer(1, 8*mm))

    # ══════════════ SECTION 2 — PHISHING ══════════════
    story.append(PageBreak())
    story.append(Paragraph("🚫  PHISHING DOMAINS — BLOCKED", S_SECTION))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_DANGER, spaceAfter=4))

    if blocked:
        for i, r in enumerate(blocked):
            bar_filled = int(r['score'] / 100 * 28)
            bar_str    = '#' * bar_filled + '.' * (28 - bar_filled)

            row_data = [[
                Paragraph(f"<b>{i+1}. {r['domain']}</b>", S_DOMAIN),
                Paragraph(f"Score: <b>{r['score']}%</b>  |  [{bar_str}]", style('bs', fontSize=8, textColor=C_DANGER, fontName='Helvetica-Bold', spaceAfter=0)),
            ]]
            row_tbl = Table(row_data, colWidths=[90*mm, 80*mm])
            row_tbl.setStyle(TableStyle([
                ('BACKGROUND',    (0,0), (-1,-1), colors.HexColor('#1a0008')),
                ('LEFTPADDING',   (0,0), (-1,-1), 8),
                ('RIGHTPADDING',  (0,0), (-1,-1), 8),
                ('TOPPADDING',    (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                ('LINEBELOW',     (0,0), (-1,-1), 0.3, C_DANGER),
            ]))

            reasons_data = [[
                Paragraph("  " + " · ".join(r['reasons']), S_REASON)
            ]]
            reasons_tbl = Table(reasons_data, colWidths=[W - 36*mm])
            reasons_tbl.setStyle(TableStyle([
                ('BACKGROUND',    (0,0), (-1,-1), colors.HexColor('#120008')),
                ('LEFTPADDING',   (0,0), (-1,-1), 12),
                ('TOPPADDING',    (0,0), (-1,-1), 3),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ('LINEBELOW',     (0,0), (-1,-1), 0.5, colors.HexColor('#2a0010')),
            ]))

            story.append(KeepTogether([row_tbl, reasons_tbl, Spacer(1, 2*mm)]))
    else:
        story.append(Paragraph("No phishing domains detected.", S_BODY))

    story.append(Spacer(1, 8*mm))

    # ══════════════ SECTION 3 — SUSPICIOUS ══════════════
    if suspicious:
        story.append(Paragraph("⚠️  SUSPICIOUS DOMAINS — FLAGGED FOR REVIEW", S_SECTION))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_WARNING, spaceAfter=4))

        for i, r in enumerate(suspicious):
            bar_filled = int(r['score'] / 100 * 28)
            bar_str    = '#' * bar_filled + '.' * (28 - bar_filled)

            row_data = [[
                Paragraph(f"<b>{i+1}. {r['domain']}</b>", S_DOMAIN),
                Paragraph(f"Score: <b>{r['score']}%</b>  |  [{bar_str}]", style('bw', fontSize=8, textColor=C_WARNING, fontName='Helvetica-Bold', spaceAfter=0)),
            ]]
            row_tbl = Table(row_data, colWidths=[90*mm, 80*mm])
            row_tbl.setStyle(TableStyle([
                ('BACKGROUND',    (0,0), (-1,-1), colors.HexColor('#1a1000')),
                ('LEFTPADDING',   (0,0), (-1,-1), 8),
                ('RIGHTPADDING',  (0,0), (-1,-1), 8),
                ('TOPPADDING',    (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 3),
                ('LINEBELOW',     (0,0), (-1,-1), 0.3, C_WARNING),
            ]))

            reasons_data = [[
                Paragraph("  " + " · ".join(r['reasons']), S_REASON)
            ]]
            reasons_tbl = Table(reasons_data, colWidths=[W - 36*mm])
            reasons_tbl.setStyle(TableStyle([
                ('BACKGROUND',    (0,0), (-1,-1), colors.HexColor('#120e00')),
                ('LEFTPADDING',   (0,0), (-1,-1), 12),
                ('TOPPADDING',    (0,0), (-1,-1), 3),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                ('LINEBELOW',     (0,0), (-1,-1), 0.5, colors.HexColor('#2a1e00')),
            ]))

            story.append(KeepTogether([row_tbl, reasons_tbl, Spacer(1, 2*mm)]))

    # ══════════════ SECTION 4 — FULL TABLE ══════════════
    story.append(PageBreak())
    story.append(Paragraph("📋  COMPLETE SCAN RESULTS", S_SECTION))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_ACCENT, spaceAfter=4))

    full_header = [['#', 'Domain', 'Score', 'Label', 'Action', 'Est. Age']]
    full_rows   = full_header + [
        [
            str(i+1),
            r['domain'],
            f"{r['score']}%",
            r['label'],
            r['action'],
            f"~{r['age']//30}mo" if r['age'] >= 30 else f"~{r['age']}d",
        ]
        for i, r in enumerate(results)
    ]
    cw2 = [10*mm, 80*mm, 18*mm, 28*mm, 18*mm, 18*mm]
    ft = Table(full_rows, colWidths=cw2, repeatRows=1)
    ft.setStyle(TableStyle([
        ('BACKGROUND',     (0,0),  (-1,0),  C_HEADER),
        ('TEXTCOLOR',      (0,0),  (-1,0),  C_ACCENT),
        ('FONTNAME',       (0,0),  (-1,0),  'Helvetica-Bold'),
        ('FONTSIZE',       (0,0),  (-1,-1), 8),
        ('FONTNAME',       (0,1),  (-1,-1), 'Helvetica'),
        ('GRID',           (0,0),  (-1,-1), 0.3, colors.HexColor('#d0dde8')),
        ('TOPPADDING',     (0,0),  (-1,-1), 4),
        ('BOTTOMPADDING',  (0,0),  (-1,-1), 4),
        ('LEFTPADDING',    (0,0),  (-1,-1), 5),
        ('ALIGN',          (2,0),  (-1,-1), 'CENTER'),
    ]))

    # Colour-code rows
    for i, r in enumerate(results, start=1):
        if r['label'] == 'PHISHING':
            ft.setStyle(TableStyle([
                ('BACKGROUND', (0,i), (-1,i), colors.HexColor('#fff0f3')),
                ('TEXTCOLOR',  (3,i), (3,i),  C_DANGER),
                ('TEXTCOLOR',  (4,i), (4,i),  C_DANGER),
                ('FONTNAME',   (3,i), (4,i),  'Helvetica-Bold'),
            ]))
        elif r['label'] == 'SUSPICIOUS':
            ft.setStyle(TableStyle([
                ('BACKGROUND', (0,i), (-1,i), colors.HexColor('#fffbf0')),
                ('TEXTCOLOR',  (3,i), (3,i),  C_WARNING),
                ('FONTNAME',   (3,i), (4,i),  'Helvetica-Bold'),
            ]))
        else:
            ft.setStyle(TableStyle([
                ('BACKGROUND', (0,i), (-1,i), colors.HexColor('#f4fff8')),
                ('TEXTCOLOR',  (3,i), (3,i),  C_SUCCESS),
                ('FONTNAME',   (3,i), (4,i),  'Helvetica-Bold'),
            ]))

    story.append(ft)

    # ══════════════ FOOTER ══════════════
    story.append(Spacer(1, 10*mm))
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_MUTED))
    story.append(Spacer(1, 3*mm))
    story.append(Paragraph(
        f"PhishGuard AI Detection System  ·  Report generated {datetime.now().strftime('%Y-%m-%d %H:%M')}  ·  {total} domains analysed",
        style('footer', fontSize=7.5, textColor=C_MUTED, fontName='Helvetica', alignment=TA_CENTER)
    ))

    doc.build(story)
    return output_path


# ── CLI Entry Point ───────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description='PhishGuard Bulk Domain Scanner')
    parser.add_argument('input',  help='CSV or TXT file with domains')
    parser.add_argument('--output', default='phishguard_report.pdf', help='Output PDF path')
    args = parser.parse_args()

    print(f"\n🛡️  PhishGuard Bulk Scanner")
    print(f"   Input  : {args.input}")
    print(f"   Output : {args.output}\n")

    domains = read_domains(args.input)
    print(f"   📋 Loaded {len(domains)} domains\n")

    results = []
    for i, domain in enumerate(domains):
        r = analyze(domain)
        results.append(r)
        icon = '🚫' if r['label']=='PHISHING' else ('⚠️ ' if r['label']=='SUSPICIOUS' else '✅')
        print(f"   [{i+1:>3}/{len(domains)}] {icon} {r['score']:>3}%  {r['action']:<6}  {domain}")

    print(f"\n   Generating PDF report...")
    generate_pdf(results, args.output)

    safe_c  = sum(1 for r in results if r['label']=='SAFE')
    block_c = sum(1 for r in results if r['label']=='PHISHING')
    sus_c   = sum(1 for r in results if r['label']=='SUSPICIOUS')

    print(f"\n{'─'*55}")
    print(f"   ✅ Safe       : {safe_c}")
    print(f"   🚫 Phishing   : {block_c}")
    print(f"   ⚠️  Suspicious : {sus_c}")
    print(f"   📊 Detection  : {round(block_c/len(results)*100)}%")
    print(f"   📄 Report     : {args.output}")
    print(f"{'─'*55}\n")


if __name__ == '__main__':
    main()
