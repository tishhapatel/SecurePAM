"""
Build the complete, publication-grade, official NFSU-formatted M.Tech Cybersecurity Thesis
(SecurePAM_MTech_Thesis.docx) from the drafted Markdown chapters, 18 architecture diagrams,
6 quantitative Matplotlib charts, and 4 live deployment screenshots.
"""
from __future__ import annotations

import re
from pathlib import Path

from PIL import Image
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Mm, Pt, RGBColor

DRAFTS_DIR = Path(r"D:\SecurePAM_Thesis\04_Chapter_Drafts")
OUT_DOCX = Path(r"D:\SecurePAM_Thesis\10_Final_Thesis\SecurePAM_MTech_Thesis.docx")
OUT_DOCX.parent.mkdir(parents=True, exist_ok=True)

NAVY = RGBColor(0x1B, 0x36, 0x5D)
SLATE = RGBColor(0x33, 0x41, 0x55)
RED_DEGREE = RGBColor(0xB9, 0x1C, 0x1C)
MUTED = RGBColor(0x47, 0x55, 0x69)
BLACK = RGBColor(0x00, 0x00, 0x00)


# ---------------------------------------------------------------------------
# Low-level XML styling helpers
# ---------------------------------------------------------------------------
def set_cell_shading(cell, hex_color: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=80, bottom=80, left=110, right=110) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for m, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_borders(table, color="CBD5E1", sz="4") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'  <w:top w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'  <w:bottom w:val="single" w:sz="8" w:space="0" w:color="1B365D"/>'
        f'  <w:insideH w:val="single" w:sz="{sz}" w:space="0" w:color="{color}"/>'
        f'  <w:left w:val="none"/>'
        f'  <w:right w:val="none"/>'
        f'  <w:insideV w:val="single" w:sz="2" w:space="0" w:color="E2E8F0"/>'
        f'</w:tblBorders>'
    )
    tblPr.append(borders)


def set_borderless_table(table) -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'  <w:top w:val="none"/><w:bottom w:val="none"/>'
        f'  <w:left w:val="none"/><w:right w:val="none"/>'
        f'  <w:insideH w:val="none"/><w:insideV w:val="none"/>'
        f'</w:tblBorders>'
    )
    tblPr.append(borders)


def set_para_bottom_border(paragraph, color="1B365D", sz="8") -> None:
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'  <w:bottom w:val="single" w:sz="{sz}" w:space="4" w:color="{color}"/>'
        f'</w:pBdr>'
    )
    pPr.append(pBdr)


def set_para_box(paragraph, fill="F8FAFC", left_color="1B365D") -> None:
    pPr = paragraph._p.get_or_add_pPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill}"/>')
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'  <w:left w:val="single" w:sz="18" w:space="8" w:color="{left_color}"/>'
        f'  <w:top w:val="single" w:sz="4" w:space="4" w:color="E2E8F0"/>'
        f'  <w:bottom w:val="single" w:sz="4" w:space="4" w:color="E2E8F0"/>'
        f'  <w:right w:val="single" w:sz="4" w:space="8" w:color="E2E8F0"/>'
        f'</w:pBdr>'
    )
    pPr.append(shd)
    pPr.append(pBdr)


def add_field(paragraph, instruction: str, placeholder_text: str = "") -> None:
    run = paragraph.add_run()
    fldChar1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instrText = parse_xml(r'<w:instrText %s xml:space="preserve"> %s </w:instrText>' % (nsdecls("w"), instruction))
    fldChar2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fldChar3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    if placeholder_text:
        t = parse_xml(f'<w:t {nsdecls("w")}>{placeholder_text}</w:t>')
        run._r.append(t)
    run._r.append(fldChar3)


def set_section_page_number(section, fmt: str = "decimal", start: int | None = None) -> None:
    sectPr = section._sectPr
    for old in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(old)
    pgNumType = OxmlElement("w:pgNumType")
    pgNumType.set(qn("w:fmt"), fmt)
    if start is not None:
        pgNumType.set(qn("w:start"), str(start))
    sectPr.append(pgNumType)


def configure_page_setup(section) -> None:
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)
    section.left_margin = Inches(1.25)
    section.right_margin = Inches(1.0)
    section.header_distance = Inches(0.5)
    section.footer_distance = Inches(0.5)


def set_running_header_footer(section, header_text: str | None, show_page_num: bool = True, first_page_diff: bool = True) -> None:
    section.different_first_page_header_footer = first_page_diff
    section.header.is_linked_to_previous = False
    section.footer.is_linked_to_previous = False
    section.first_page_header.is_linked_to_previous = False
    section.first_page_footer.is_linked_to_previous = False

    # Clear headers/footers
    for hf in (section.header, section.footer, section.first_page_header, section.first_page_footer):
        for p in list(hf.paragraphs):
            p.text = ""

    if header_text:
        hp = section.header.paragraphs[0]
        hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r = hp.add_run(header_text)
        r.font.name = "Times New Roman"
        r.font.size = Pt(9.5)
        r.font.italic = True
        r.font.color.rgb = MUTED
        set_para_bottom_border(hp, color="94A3B8", sz="4")

    if show_page_num:
        for target_footer in (section.footer, section.first_page_footer):
            fp = target_footer.paragraphs[0]
            fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            r1 = fp.add_run()
            r1.font.name = "Times New Roman"
            r1.font.size = Pt(10.5)
            add_field(fp, "PAGE")


# ---------------------------------------------------------------------------
# Clean LaTeX -> Unicode typography conversion (zero raw '$' or '\text' leakage)
# ---------------------------------------------------------------------------
def clean_math_expr(expr: str) -> str:
    s = expr.strip()
    replacements = [
        (r"\text{Precision}", "Precision"),
        (r"\text{Recall}", "Recall"),
        (r"\text{False Positive Rate}", "False Positive Rate"),
        (r"\text{Accuracy}", "Accuracy"),
        (r"\text{Decision}", "Decision"),
        (r"\text{PolicyDeny}", "PolicyDeny"),
        (r"\text{HasPolicy}", "HasPolicy"),
        (r"\text{PolicyReqApproval}", "PolicyReqApproval"),
        (r"\text{APPROVED (Auto-JIT)}", "APPROVED (Auto-JIT)"),
        (r"\text{APPROVAL\_REQUIRED}", "APPROVAL_REQUIRED"),
        (r"\text{DENIED}", "DENIED"),
        (r"\text{LOW}", "LOW"),
        (r"\text{MEDIUM}", "MEDIUM"),
        (r"\text{HIGH}", "HIGH"),
        (r"\text{CRITICAL}", "CRITICAL"),
        (r"\text{TOTP}", "TOTP"),
        (r"\text{DynamicTruncate}", "DynamicTruncate"),
        (r"\text{HMAC-SHA1}", "HMAC-SHA1"),
        (r"\text{SHA-256}", "SHA-256"),
        (r"\text{FPR}", "FPR"),
        (r"\text{risk}", "risk"),
        (r"\text{med}", "med"),
        (r"\text{high}", "high"),
        (r"\text{crit}", "crit"),
        (r"\text{req}", "req"),
        (r"\text{max}", "max"),
        (r"\text{eff}", "eff"),
        (r"\text{s}", "s"),
        (r"\left\lfloor", "⌊"),
        (r"\right\rfloor", "⌋"),
        (r"\lfloor", "⌊"),
        (r"\rfloor", "⌋"),
        (r"\left(", "("),
        (r"\right)", ")"),
        (r"\bigl(", "("),
        (r"\bigr)", ")"),
        (r"\!", ""),
        (r"\;", " "),
        (r"\,", " "),
        (r"\qquad", "    "),
        (r"\quad", "  "),
        (r"\sum_{i=1}^{10}", "Σ(i=1..10)"),
        (r"\cdot", "·"),
        (r"\times", "×"),
        (r"\rightarrow", "→"),
        (r"\ge", "≥"),
        (r"\le", "≤"),
        (r"\approx", "≈"),
        (r"\in", "∈"),
        (r"\lor", "∨"),
        (r"\land", "∧"),
        (r"\neg", "¬"),
        (r"\dots", "…"),
        (r"\bmod", "mod"),
        (r"\tau", "τ"),
        (r"\mu", "µ"),
        (r"\{", "{"),
        (r"\}", "}"),
        (r"\_", "_"),
    ]
    for old, new in replacements:
        s = s.replace(old, new)

    # Convert \frac{a}{b} -> (a) / (b)
    while r"\frac{" in s:
        m = re.search(r"\\frac\{([^{}]+)\}\{([^{}]+)\}", s)
        if not m:
            break
        s = s[:m.start()] + f"({m.group(1)}) / ({m.group(2)})" + s[m.end():]

    # Convert \begin{cases} ... \end{cases}
    if r"\begin{cases}" in s:
        body = re.search(r"\\begin\{cases\}(.*?)\\end\{cases\}", s, flags=re.S)
        if body:
            rows = [r.strip().replace("&", "   if  ") for r in body.group(1).split(r"\\") if r.strip()]
            prefix = s[:body.start()].strip()
            s = prefix + "\n    " + "\n    ".join(rows)

    # Clean simple sub/superscripts
    s = re.sub(r"10\^\{?6\}?", "10⁶", s)
    s = re.sub(r"F_1", "F₁", s)
    s = re.sub(r"T_0", "T₀", s)
    s = re.sub(r"w_i", "wᵢ", s)
    s = re.sub(r"I_i", "Iᵢ", s)
    s = re.sub(r"S_\{?risk\}?", "S_risk", s)
    s = re.sub(r"τ_\{?(\w+)\}?", r"τ_\1", s)
    s = re.sub(r"T_\{?(\w+)\}?", r"T_\1", s)
    s = re.sub(r"\\text\{([^}]+)\}", r"\1", s)
    s = s.replace("{", "").replace("}", "") if "{" not in expr or "{" in s and "LOW" not in s and "HIGH" not in s else s
    return s.strip()


def add_formatted_runs(paragraph, text: str, base_size: float = 12.0, base_color=BLACK) -> None:
    """Parse inline **bold**, *italic*, `code`, and $math$ cleanly into Word runs."""
    # First replace inline math $...$ with clean Unicode
    def _math_sub(m: re.Match) -> str:
        return clean_math_expr(m.group(1))

    text = re.sub(r"\$([^$]+)\$", _math_sub, text)
    # Tokenize **bold**, *italic*, `code`
    token_re = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")
    pos = 0
    for m in token_re.finditer(text):
        if m.start() > pos:
            r = paragraph.add_run(text[pos:m.start()])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.color.rgb = base_color
        tok = m.group(0)
        if tok.startswith("**") and tok.endswith("**"):
            r = paragraph.add_run(tok[2:-2])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.bold = True
            r.font.color.rgb = base_color
        elif tok.startswith("*") and tok.endswith("*"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = "Times New Roman"
            r.font.size = Pt(base_size)
            r.font.italic = True
            r.font.color.rgb = base_color
        elif tok.startswith("`") and tok.endswith("`"):
            r = paragraph.add_run(tok[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(max(base_size - 1.5, 9.0))
            r.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
        pos = m.end()
    if pos < len(text):
        r = paragraph.add_run(text[pos:])
        r.font.name = "Times New Roman"
        r.font.size = Pt(base_size)
        r.font.color.rgb = base_color


# ---------------------------------------------------------------------------
# High-level academic building blocks
# ---------------------------------------------------------------------------
def add_equation_block(doc: Document, raw_math: str) -> None:
    tag_match = re.search(r"\\tag\{([^}]+)\}", raw_math)
    eq_num = f"({tag_match.group(1)})" if tag_match else ""
    cleaned = clean_math_expr(re.sub(r"\\tag\{[^}]+\}", "", raw_math))

    tbl = doc.add_table(rows=1, cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_borderless_table(tbl)
    c0, c1 = tbl.rows[0].cells
    c0.width = Inches(5.15)
    c1.width = Inches(0.85)
    set_cell_margins(c0, top=60, bottom=60, left=60, right=60)
    set_cell_margins(c1, top=60, bottom=60, left=20, right=20)
    c0.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    c1.vertical_alignment = WD_ALIGN_VERTICAL.CENTER

    p0 = c0.paragraphs[0]
    p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p0.paragraph_format.space_before = Pt(2)
    p0.paragraph_format.space_after = Pt(2)
    p0.paragraph_format.line_spacing = 1.15
    r0 = p0.add_run(cleaned)
    r0.font.name = "Cambria Math"
    r0.font.size = Pt(11.0)
    r0.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)

    p1 = c1.paragraphs[0]
    p1.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r1 = p1.add_run(eq_num)
    r1.font.name = "Times New Roman"
    r1.font.size = Pt(11.0)
    r1.font.bold = True

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(4)


def add_code_or_algorithm_block(doc: Document, lines: list[str]) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.line_spacing = 1.08
    p.paragraph_format.left_indent = Inches(0.15)
    p.paragraph_format.right_indent = Inches(0.10)
    p.paragraph_format.keep_together = True
    set_para_box(p, fill="F8FAFC", left_color="1B365D")
    r = p.add_run("\n".join(lines))
    r.font.name = "Consolas"
    r.font.size = Pt(8.8)
    r.font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)


def add_caption(doc: Document, seq_name: str, label_text: str, keep_with_next: bool = False) -> None:
    """Create a styled caption paragraph (FigureCaption / TableCaption) so LOF and LOT auto-populate with exact chapter numbers."""
    style_name = "FigureCaption" if seq_name == "Figure" else "TableCaption"
    p = doc.add_paragraph(style=style_name)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6 if keep_with_next else 4)
    p.paragraph_format.space_after = Pt(4 if keep_with_next else 10)
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.keep_with_next = keep_with_next

    m = re.match(r"^((?:Figure|Table)\s+[A-Z0-9.]+\s*[:—-])\s*(.+)$", label_text.strip())
    if m:
        prefix, rest = m.group(1), m.group(2)
        r_pre = p.add_run(prefix + " ")
        r_pre.font.name = "Times New Roman"
        r_pre.font.size = Pt(10.5)
        r_pre.font.bold = True
        r_pre.font.color.rgb = NAVY
        add_formatted_runs(p, rest, base_size=10.5, base_color=SLATE)
    else:
        add_formatted_runs(p, label_text.strip(), base_size=10.5, base_color=SLATE)


def add_figure(doc: Document, caption: str, img_path_str: str) -> None:
    img_path = Path(img_path_str)
    if not img_path.exists():
        p = doc.add_paragraph(f"[Missing Figure Image: {img_path}]")
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        return

    with Image.open(img_path) as im:
        w_px, h_px = im.size

    max_w_in = 5.90
    max_h_in = 6.80
    aspect = h_px / max(w_px, 1)
    width_in = max_w_in
    height_in = width_in * aspect
    if height_in > max_h_in:
        height_in = max_h_in
        width_in = height_in / aspect

    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(8)
    p_img.paragraph_format.space_after = Pt(2)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(str(img_path), width=Inches(width_in))

    add_caption(doc, "Figure", caption, keep_with_next=False)


def add_markdown_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    num_cols = max(len(r) for r in rows)
    tbl = doc.add_table(rows=len(rows), cols=num_cols)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = True
    set_table_borders(tbl)

    font_size = 8.2 if num_cols >= 7 else (9.0 if num_cols >= 5 else 9.8)

    for r_idx, row_vals in enumerate(rows):
        row = tbl.rows[r_idx]
        trPr = row._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
        if r_idx == 0:
            trPr.append(OxmlElement("w:tblHeader"))

        for c_idx in range(num_cols):
            val = row_vals[c_idx].strip() if c_idx < len(row_vals) else ""
            cell = row.cells[c_idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_margins(cell, top=55, bottom=55, left=75, right=75)
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(1)
            p.paragraph_format.line_spacing = 1.10
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT

            if r_idx == 0:
                set_cell_shading(cell, "1B365D")
                clean_hdr = re.sub(r"\*\*(.+?)\*\*", r"\1", val)
                r = p.add_run(clean_hdr)
                r.font.name = "Times New Roman"
                r.font.size = Pt(font_size)
                r.font.bold = True
                r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
            else:
                if r_idx % 2 == 0:
                    set_cell_shading(cell, "F8FAFC")
                add_formatted_runs(p, val, base_size=font_size, base_color=BLACK)

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)


def render_markdown_body(doc: Document, md_text: str, skip_top_h1: bool = True, hanging_bib: bool = False) -> None:
    lines = md_text.splitlines()
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped or stripped == "---":
            i += 1
            continue

        # Top-level H1 (Chapter Title handled separately when skip_top_h1=True)
        if stripped.startswith("# ") and not stripped.startswith("## "):
            if skip_top_h1:
                i += 1
                continue
            p = doc.add_paragraph(style="Heading 1")
            p.paragraph_format.space_before = Pt(12)
            p.paragraph_format.space_after = Pt(8)
            r = p.add_run(stripped[2:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(16)
            r.font.bold = True
            r.font.color.rgb = NAVY
            set_para_bottom_border(p, color="1B365D", sz="8")
            i += 1
            continue

        # Section H2
        if stripped.startswith("## "):
            p = doc.add_paragraph(style="Heading 2")
            p.paragraph_format.space_before = Pt(14)
            p.paragraph_format.space_after = Pt(6)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(stripped[3:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(13.5)
            r.font.bold = True
            r.font.color.rgb = NAVY
            i += 1
            continue

        # Subsection H3
        if stripped.startswith("### "):
            p = doc.add_paragraph(style="Heading 3")
            p.paragraph_format.space_before = Pt(10)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.keep_with_next = True
            r = p.add_run(stripped[4:].strip())
            r.font.name = "Times New Roman"
            r.font.size = Pt(12.0)
            r.font.bold = True
            r.font.color.rgb = SLATE
            i += 1
            continue

        # Display equation block $$ ... $$
        if stripped.startswith("$$"):
            eq_lines = [stripped[2:]]
            if stripped.endswith("$$") and len(stripped) > 4:
                add_equation_block(doc, stripped[2:-2])
                i += 1
                continue
            i += 1
            while i < n and not lines[i].strip().endswith("$$"):
                eq_lines.append(lines[i])
                i += 1
            if i < n:
                eq_lines.append(lines[i].strip()[:-2])
                i += 1
            add_equation_block(doc, "\n".join(eq_lines))
            continue

        # Fenced code / algorithm block
        if stripped.startswith("```"):
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            add_code_or_algorithm_block(doc, code_lines)
            continue

        # Figure markdown ![Caption](Path)
        fig_m = re.match(r"^!\[([^\]]+)\]\(([^)]+)\)$", stripped)
        if fig_m:
            add_figure(doc, fig_m.group(1), fig_m.group(2))
            i += 1
            continue

        # Table caption line (**Table X.Y: ...**) immediately above a table
        tbl_cap_m = re.match(r"^\*\*(Table\s+[A-Z0-9.]+\s*[:—-]\s*.+?)\*\*$", stripped)
        if tbl_cap_m:
            add_caption(doc, "Table", tbl_cap_m.group(1), keep_with_next=True)
            i += 1
            continue

        # Markdown Table
        if stripped.startswith("|") and "|" in stripped[1:]:
            table_rows = []
            while i < n and lines[i].strip().startswith("|"):
                row_str = lines[i].strip()
                cells = [c.strip() for c in row_str.strip("|").split("|")]
                # Skip separator row like :--- | :---:
                if not all(re.match(r"^:?-{2,}:?$", c) for c in cells if c):
                    table_rows.append(cells)
                i += 1
            add_markdown_table(doc, table_rows)
            continue

        # Bulleted list
        if stripped.startswith("- ") or stripped.startswith("* "):
            p = doc.add_paragraph(style="List Bullet")
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(4)
            p.paragraph_format.line_spacing = 1.4
            add_formatted_runs(p, stripped[2:].strip(), base_size=11.5)
            i += 1
            continue

        # Numbered list (or Bibliography entries)
        num_m = re.match(r"^(\d+)\.\s+(.+)$", stripped)
        if num_m:
            if hanging_bib:
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
                p.paragraph_format.left_indent = Inches(0.40)
                p.paragraph_format.first_line_indent = Inches(-0.40)
                p.paragraph_format.space_before = Pt(2)
                p.paragraph_format.space_after = Pt(5)
                p.paragraph_format.line_spacing = 1.25
                add_formatted_runs(p, f"[{num_m.group(1)}]  {num_m.group(2)}", base_size=11.0)
            else:
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
                p.paragraph_format.left_indent = Inches(0.35)
                p.paragraph_format.first_line_indent = Inches(-0.25)
                p.paragraph_format.space_before = Pt(2)
                p.paragraph_format.space_after = Pt(4)
                p.paragraph_format.line_spacing = 1.4
                add_formatted_runs(p, f"**{num_m.group(1)}.** {num_m.group(2)}", base_size=11.5)
            i += 1
            continue

        # Normal paragraph (join consecutive prose lines)
        para_lines = [stripped]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith("#")
                or nxt.startswith("|")
                or nxt.startswith("```")
                or nxt.startswith("$$")
                or nxt.startswith("![")
                or nxt.startswith("- ")
                or nxt.startswith("* ")
                or nxt == "---"
                or re.match(r"^\d+\.\s+", nxt)
                or re.match(r"^\*\*Table\s+", nxt)
            ):
                break
            para_lines.append(nxt)
            i += 1

        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.widow_control = True
        add_formatted_runs(p, " ".join(para_lines), base_size=12.0)


# ---------------------------------------------------------------------------
# NFSU Preliminary Pages Builder
# ---------------------------------------------------------------------------
def build_cover_page(doc: Document) -> None:
    sec = doc.sections[0]
    configure_page_setup(sec)
    set_running_header_footer(sec, header_text=None, show_page_num=False, first_page_diff=False)

    def center_line(text: str, size: float, bold=False, italic=False, color=BLACK, before=0, after=4):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(before)
        p.paragraph_format.space_after = Pt(after)
        p.paragraph_format.line_spacing = 1.2
        r = p.add_run(text)
        r.font.name = "Times New Roman"
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.italic = italic
        r.font.color.rgb = color
        return p

    center_line("NATIONAL FORENSIC SCIENCES UNIVERSITY", 17, bold=True, color=NAVY, before=6, after=2)
    center_line("Knowledge  |  Wisdom  |  Fulfilment", 11, italic=True, color=SLATE, before=0, after=2)
    p_inst = center_line(
        "An Institution of National Importance (Ministry of Home Affairs, Government of India)",
        10.5, bold=False, color=MUTED, before=0, after=14,
    )
    set_para_bottom_border(p_inst, color="1B365D", sz="12")

    center_line("A DISSERTATION ON", 11.5, bold=True, color=SLATE, before=28, after=10)
    center_line(
        "SecurePAM: Design and Implementation of a Cost-Effective Zero-Trust and "
        "Risk-Adaptive Privileged Access Management Framework for Small and Medium-Sized Organizations",
        17.5, bold=True, color=NAVY, before=4, after=24,
    )

    center_line("Submitted to", 11.5, italic=True, color=SLATE, before=12, after=4)
    center_line("[INSERT DEPARTMENT NAME]", 12.5, bold=True, color=BLACK, before=0, after=2)
    center_line("[INSERT SCHOOL NAME — e.g., School of Cyber Security and Digital Forensics]", 12, bold=True, color=BLACK, before=0, after=18)

    center_line("For Partial Fulfillment for the Award of the Degree of", 11.5, italic=True, color=SLATE, before=6, after=8)
    center_line("MASTER OF TECHNOLOGY IN CYBER SECURITY", 14.5, bold=True, color=RED_DEGREE, before=2, after=28)

    center_line("Submitted by", 11.5, italic=True, color=SLATE, before=8, after=4)
    center_line("[INSERT STUDENT FULL NAME — e.g., Tisha Patel]", 13.5, bold=True, color=BLACK, before=0, after=2)
    center_line("Registration / Enrollment No.: [INSERT ENROLLMENT NUMBER]", 11.5, bold=False, color=SLATE, before=0, after=24)

    center_line("Under the Supervision of", 11.5, italic=True, color=SLATE, before=4, after=4)
    center_line("[INSERT INTERNAL SUPERVISOR NAME]", 13.0, bold=True, color=BLACK, before=0, after=2)
    center_line("[INSERT DESIGNATION, DEPARTMENT / SCHOOL NAME]", 11.0, bold=False, color=SLATE, before=0, after=36)

    p_foot = center_line("National Forensic Sciences University", 12.5, bold=True, color=NAVY, before=24, after=2)
    center_line("Gandhinagar Campus, Gujarat, India", 11.5, bold=False, color=SLATE, before=0, after=4)
    center_line("[INSERT SUBMISSION MONTH, YEAR]", 11.5, bold=True, color=BLACK, before=2, after=0)
    _ = p_foot


def add_prelim_heading(doc: Document, title: str, add_to_toc: bool = False) -> None:
    p = doc.add_paragraph(style="Heading 1" if add_to_toc else "Normal")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER if not add_to_toc else WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(12)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(title)
    r.font.name = "Times New Roman"
    r.font.size = Pt(16)
    r.font.bold = True
    r.font.color.rgb = NAVY
    set_para_bottom_border(p, color="1B365D", sz="8")


def build_preliminary_pages(doc: Document) -> None:
    prelim_md = (DRAFTS_DIR / "00_Preliminary_Pages.md").read_text(encoding="utf-8")
    sections_map = {}
    parts = re.split(r"^##\s+(.+)$", prelim_md, flags=re.M)
    for idx in range(1, len(parts), 2):
        sections_map[parts[idx].strip()] = parts[idx + 1].strip()

    # Roman-numbered section starting after Cover Page
    sec_rom = doc.add_section(WD_SECTION.NEW_PAGE)
    configure_page_setup(sec_rom)
    set_section_page_number(sec_rom, fmt="lowerRoman", start=1)
    set_running_header_footer(sec_rom, header_text=None, show_page_num=True, first_page_diff=False)

    # 1. Declaration, Certificate, Certificate of Original Work
    for sec_title in ("Declaration of Authorship", "Certificate", "Certificate of Original Work"):
        add_prelim_heading(doc, sec_title, add_to_toc=False)
        render_markdown_body(doc, sections_map[sec_title], skip_top_h1=True)
        doc.add_page_break()

    # 2. Abstract
    add_prelim_heading(doc, "Abstract", add_to_toc=True)
    render_markdown_body(doc, sections_map["Abstract"], skip_top_h1=True)
    doc.add_page_break()

    # 3. Table of Contents (Dynamic Word Field)
    add_prelim_heading(doc, "Contents", add_to_toc=False)
    p_toc = doc.add_paragraph()
    add_field(p_toc, 'TOC \\o "1-3" \\h \\z \\u', "[Right-click -> Update Field or auto-updated by Microsoft Word]")
    doc.add_page_break()

    # 4. List of Figures (Dynamic Word Field mapped to FigureCaption)
    add_prelim_heading(doc, "List of Figures", add_to_toc=False)
    p_lof = doc.add_paragraph()
    add_field(p_lof, 'TOC \\h \\z \\t "FigureCaption,1"', "[Auto-updated by Microsoft Word]")
    doc.add_page_break()

    # 5. List of Tables (Dynamic Word Field mapped to TableCaption)
    add_prelim_heading(doc, "List of Tables", add_to_toc=False)
    p_lot = doc.add_paragraph()
    add_field(p_lot, 'TOC \\h \\z \\t "TableCaption,1"', "[Auto-updated by Microsoft Word]")
    doc.add_page_break()

    # 6. List of Abbreviations & List of Notations
    add_prelim_heading(doc, "List of Abbreviations", add_to_toc=True)
    render_markdown_body(doc, sections_map["List of Abbreviations"], skip_top_h1=True)
    doc.add_page_break()

    add_prelim_heading(doc, "List of Notations", add_to_toc=True)
    render_markdown_body(doc, sections_map["List of Notations"], skip_top_h1=True)


def add_chapter_section(doc: Document, ch_num: int, ch_title: str, md_file: Path, is_first_chapter: bool) -> None:
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    configure_page_setup(sec)
    if is_first_chapter:
        set_section_page_number(sec, fmt="decimal", start=1)
    else:
        set_section_page_number(sec, fmt="decimal", start=None)

    header_label = f"CHAPTER {ch_num}. {ch_title.upper()}"
    set_running_header_footer(sec, header_text=header_label, show_page_num=True, first_page_diff=True)

    # NFSU Chapter Opening Header
    p_lbl = doc.add_paragraph()
    p_lbl.paragraph_format.space_before = Pt(18)
    p_lbl.paragraph_format.space_after = Pt(2)
    p_lbl.paragraph_format.keep_with_next = True
    r_lbl = p_lbl.add_run(f"Chapter {ch_num}")
    r_lbl.font.name = "Times New Roman"
    r_lbl.font.size = Pt(16)
    r_lbl.font.bold = True
    r_lbl.font.color.rgb = MUTED

    p_h1 = doc.add_paragraph(style="Heading 1")
    p_h1.paragraph_format.space_before = Pt(0)
    p_h1.paragraph_format.space_after = Pt(14)
    p_h1.paragraph_format.keep_with_next = True
    r_h1 = p_h1.add_run(f"Chapter {ch_num}: {ch_title}")
    r_h1.font.name = "Times New Roman"
    r_h1.font.size = Pt(19)
    r_h1.font.bold = True
    r_h1.font.color.rgb = NAVY
    set_para_bottom_border(p_h1, color="1B365D", sz="12")

    md_text = md_file.read_text(encoding="utf-8")
    render_markdown_body(doc, md_text, skip_top_h1=True)


def build_back_matter(doc: Document) -> None:
    bm_md = (DRAFTS_DIR / "10_Back_Matter_Acknowledgement_Appendices_Biodata.md").read_text(encoding="utf-8")
    parts = re.split(r"^##\s+(.+)$", bm_md, flags=re.M)
    blocks = [(parts[i].strip(), parts[i + 1].strip()) for i in range(1, len(parts), 2)]

    for title, body in blocks:
        sec = doc.add_section(WD_SECTION.NEW_PAGE)
        configure_page_setup(sec)
        set_section_page_number(sec, fmt="decimal", start=None)
        set_running_header_footer(sec, header_text=title.upper(), show_page_num=True, first_page_diff=True)

        add_prelim_heading(doc, title, add_to_toc=True)
        is_bib = title.lower().startswith("bibliography")
        render_markdown_body(doc, body, skip_top_h1=True, hanging_bib=is_bib)


def configure_base_styles(doc: Document) -> None:
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(12)
    normal.font.color.rgb = BLACK

    for h_name, sz, clr in (("Heading 1", 16, NAVY), ("Heading 2", 13.5, NAVY), ("Heading 3", 12, SLATE)):
        st = doc.styles[h_name]
        st.font.name = "Times New Roman"
        st.font.size = Pt(sz)
        st.font.bold = True
        st.font.color.rgb = clr

    from docx.enum.style import WD_STYLE_TYPE
    for cap_style in ("FigureCaption", "TableCaption"):
        if cap_style not in doc.styles:
            cs = doc.styles.add_style(cap_style, WD_STYLE_TYPE.PARAGRAPH)
            cs.base_style = doc.styles["Normal"]
            cs.font.name = "Times New Roman"
            cs.font.size = Pt(10.5)


def main() -> None:
    doc = Document()
    configure_base_styles(doc)

    # Set updateFields on open so Word always refreshes TOC/LOF/LOT
    settings = doc.settings.element
    update_fields = parse_xml(f'<w:updateFields {nsdecls("w")} w:val="true"/>')
    settings.append(update_fields)

    build_cover_page(doc)
    build_preliminary_pages(doc)

    chapters = [
        (1, "Introduction", DRAFTS_DIR / "Ch01_Introduction.md"),
        (2, "Literature Review and Existing Systems", DRAFTS_DIR / "Ch02_Literature_Review.md"),
        (3, "Research Methodology and Requirements Analysis", DRAFTS_DIR / "Ch03_Research_Methodology_and_Requirements.md"),
        (4, "Proposed System Design and Architecture", DRAFTS_DIR / "Ch04_System_Design_and_Architecture.md"),
        (5, "Technologies and System Implementation", DRAFTS_DIR / "Ch05_Technologies_and_Implementation.md"),
        (6, "System Workflow and Functional Modules", DRAFTS_DIR / "Ch06_System_Workflow_and_Functional_Modules.md"),
        (7, "Testing, Experimental Evaluation and Results", DRAFTS_DIR / "Ch07_Testing_Experimental_Evaluation_and_Results.md"),
        (8, "Comparative Analysis, Security Evaluation and Cost Feasibility", DRAFTS_DIR / "Ch08_Comparative_Analysis_Security_and_Cost.md"),
        (9, "Conclusion and Future Scope", DRAFTS_DIR / "Ch09_Conclusion_and_Future_Scope.md"),
    ]

    for idx, (num, title, path) in enumerate(chapters):
        add_chapter_section(doc, num, title, path, is_first_chapter=(idx == 0))

    build_back_matter(doc)

    doc.save(str(OUT_DOCX))
    print(f"PASS Built DOCX: {OUT_DOCX} ({OUT_DOCX.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
