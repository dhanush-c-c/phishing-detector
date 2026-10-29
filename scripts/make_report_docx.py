"""
make_report_docx.py - render docs/EVALUATION.txt as a Word document.

A faithful conversion: section headers become headings, everything else becomes
monospace body text so the ASCII tables stay aligned. This is a DRAFT rendering of
whatever is currently in docs/EVALUATION.txt; regenerate it after the later-day
holdout is added.

Usage:
    python -m scripts.make_report_docx
    python -m scripts.make_report_docx --src docs/EVALUATION.txt --out docs/EVALUATION.docx
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor, Twips

TITLE_RE = re.compile(r"^PHISHING WEBSITE DETECTOR")
SECTION_RE = re.compile(r"^(\d{1,2})\.\s+[A-Z]")
APPENDIX_RE = re.compile(r"^APPENDIX\s+[A-Z]\.")
SUBSECTION_RE = re.compile(r"^[A-Z]\.\d+\s+[A-Z]")
RULE_RE = re.compile(r"^[-=]{3,}\s*$")
BODY_FONT = "Consolas"
BODY_SIZE = Pt(8)


def _rule(line: str) -> bool:
    return bool(RULE_RE.match(line))


def _git_short_head() -> str:
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        return subprocess.check_output(
            ["git", "-C", repo, "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _set_cs_size(rPr, half_points: int) -> None:
    szCs = rPr.find(qn("w:szCs"))
    if szCs is None:
        szCs = OxmlElement("w:szCs")
        sz = rPr.find(qn("w:sz"))
        if sz is not None:
            sz.addnext(szCs)
        else:
            rPr.append(szCs)
    szCs.set(qn("w:val"), str(half_points))


def _add_body(doc: Document, line: str) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.0
    run = p.add_run(line)
    run.font.name = BODY_FONT
    run.font.size = BODY_SIZE
    _set_cs_size(run._element.get_or_add_rPr(), 16)


def _add_heading(doc: Document, line: str, level: int) -> None:
    h = doc.add_heading(line, level=level)
    for run in h.runs:
        run.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)


def build(src: str, out: str) -> None:
    with open(src, "r", encoding="utf-8") as fh:
        lines = fh.read().split("\n")

    doc = Document()
    section = doc.sections[0]
    section.left_margin = Twips(1000)
    section.right_margin = Twips(1000)
    style = doc.styles["Normal"]
    style.font.name = BODY_FONT
    style.font.size = BODY_SIZE
    _set_cs_size(style.element.get_or_add_rPr(), 16)

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.rstrip()

        if not stripped:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(0)
            i += 1
            continue

        if _rule(stripped):
            i += 1
            continue

        if TITLE_RE.match(stripped):
            t = doc.add_heading("", level=0)
            run = t.add_run(stripped)
            run.font.name = "Calibri"
            run.font.size = Pt(20)
            i += 1
            continue

        if APPENDIX_RE.match(stripped) or SECTION_RE.match(stripped):
            _add_heading(doc, stripped, 1)
            i += 1
            continue

        if SUBSECTION_RE.match(stripped):
            _add_heading(doc, stripped, 2)
            i += 1
            continue

        _add_body(doc, line)
        i += 1

    doc.add_page_break()
    note = doc.add_paragraph()
    run = note.add_run(
        f"Generated from docs/EVALUATION.txt at commit {_git_short_head()} by "
        "scripts/make_report_docx.py.")
    run.font.name = BODY_FONT
    run.font.size = BODY_SIZE
    _set_cs_size(run._element.get_or_add_rPr(), 16)
    run.font.color.rgb = RGBColor(0x80, 0x80, 0x80)

    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    doc.save(out)
    print(f"wrote {out} ({len(lines)} source lines)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", default=os.path.join("docs", "EVALUATION.txt"))
    ap.add_argument("--out", default=os.path.join("docs", "EVALUATION.docx"))
    args = ap.parse_args()
    if not os.path.exists(args.src):
        sys.exit(f"source not found: {args.src}")
    build(args.src, args.out)


if __name__ == "__main__":
    main()
