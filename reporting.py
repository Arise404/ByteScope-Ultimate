#!/usr/bin/env python3
"""ByteScope Ultimate v5 report exporters."""

from __future__ import annotations
import json
from pathlib import Path
from typing import Any

def export_json(path: Path, result: dict[str, Any]) -> None:
    path.write_text(json.dumps(result, indent=4, ensure_ascii=False), encoding="utf-8")

def export_text(path: Path, result: dict[str, Any]) -> None:
    lines = [
        "="*90,
        "BYTESCOPE ULTIMATE v5 - ADVANCED STATIC MALWARE TRIAGE REPORT",
        "="*90,
        f'Author: {result["author"]}',
        f'Timestamp: {result["timestamp"]}',
        "",
        "FILE",
        "-"*90,
    ]
    for k,v in result["file"].items(): lines.append(f"{k}: {v}")
    lines += ["","HASHES","-"*90]
    for k,v in result["hashes"].items(): lines.append(f"{k.upper()}: {v}")
    lines += ["","RISK ASSESSMENT","-"*90]
    for k,v in result["risk"].items(): lines.append(f"{k}: {v}")
    for title,key in (
        ("IOC EXTRACTION","iocs"),("SUSPICIOUS FINDINGS","suspicious_findings"),
        ("YARA","yara"),("VIRUSTOTAL","virustotal"),("MITRE ATT&CK","mitre_attack"),
        ("PE ANALYSIS","pe_analysis"),("DIGITAL SIGNATURE","digital_signature"),
        ("ARCHIVE ANALYSIS","archive_analysis"),
    ):
        lines += ["",title,"-"*90,json.dumps(result.get(key),indent=2,ensure_ascii=False)]
    path.write_text("\n".join(lines),encoding="utf-8")

def export_pdf(path: Path, result: dict[str, Any]) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    except ImportError as error:
        raise RuntimeError("Install PDF support: sudo apt install python3-reportlab") from error

    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Section",parent=styles["Heading2"],textColor=colors.HexColor("#166534"),spaceBefore=10))
    doc=SimpleDocTemplate(str(path),pagesize=A4,leftMargin=15*mm,rightMargin=15*mm,topMargin=14*mm,bottomMargin=14*mm,
                          title="ByteScope Ultimate Report",author="Faiz Ali")
    story=[Paragraph("ByteScope Ultimate v5",styles["Title"]),
           Paragraph("Advanced Static Malware Intelligence Report",styles["Heading3"]),
           Paragraph(f'Author: Faiz Ali | {result["timestamp"]}',styles["Normal"]),Spacer(1,8)]
    def section(title, rows):
        story.append(Paragraph(title,styles["Section"]))
        data=[[Paragraph(str(a),styles["BodyText"]),Paragraph(str(b),styles["BodyText"])] for a,b in rows]
        table=Table(data,colWidths=[50*mm,125*mm])
        table.setStyle(TableStyle([("GRID",(0,0),(-1,-1),.35,colors.HexColor("#cbd5e1")),
                                   ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#f1f5f9")),
                                   ("VALIGN",(0,0),(-1,-1),"TOP"),("FONTNAME",(0,0),(0,-1),"Helvetica-Bold"),
                                   ("FONTSIZE",(0,0),(-1,-1),8)]))
        story.append(table);story.append(Spacer(1,6))
    section("File Information",list(result["file"].items()))
    section("Cryptographic Hashes",list(result["hashes"].items()))
    section("Risk Assessment",[(k,v) for k,v in result["risk"].items()])
    section("VirusTotal Reputation",list(result["virustotal"].items()))
    story.append(PageBreak())
    for title,key in (("YARA Matches","yara"),("IOC Extraction","iocs"),("MITRE ATT&CK Mapping","mitre_attack"),
                      ("PE Analysis","pe_analysis"),("Digital Signature","digital_signature"),("Archive Analysis","archive_analysis")):
        section(title,[(key,json.dumps(result.get(key),indent=2,ensure_ascii=False))])
    doc.build(story)
