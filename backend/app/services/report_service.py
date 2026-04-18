import os
import time
from datetime import datetime
from typing import List, Dict
from fastapi.responses import FileResponse
from app.db import models

try:
    from fpdf import FPDF
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

def generate_pdf_report(report_type: str, target: str, findings: List[Dict], user: models.User):
    """Generate professional PDF pentest/audit report"""
    if not PDF_AVAILABLE:
        return {"error": "fpdf2 not installed", "install": "pip3 install fpdf2"}
    
    filename = f"/tmp/cyberai_report_{report_type}_{int(time.time())}.pdf"
    
    try:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_auto_page_break(auto=True, margin=15)
        
        # Header
        pdf.set_fill_color(7, 14, 28)
        pdf.rect(0, 0, 210, 45, 'F')
        pdf.set_text_color(0, 245, 212)
        pdf.set_font("Helvetica", "B", 22)
        pdf.set_xy(10, 10)
        pdf.cell(190, 10, "CYBER AI AGENT", align="C")
        pdf.set_font("Helvetica", "", 12)
        pdf.set_xy(10, 22)
        pdf.cell(190, 8, f"Rapport {report_type.upper()} — {datetime.now().strftime('%d/%m/%Y %H:%M')}", align="C")
        pdf.set_text_color(180, 205, 224)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_xy(10, 32)
        pdf.cell(190, 8, f"Cible: {target} | Analyste: {user.username} | CONFIDENTIEL", align="C")
        
        pdf.set_text_color(0, 0, 0)
        pdf.set_xy(10, 55)
        
        # Executive Summary
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(255, 51, 102)
        pdf.cell(0, 10, "1. RÉSUMÉ EXÉCUTIF", ln=True)
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "", 11)
        
        summary_text = f"Ce rapport présente les résultats de l'évaluation de sécurité conduite par CyberAI Agent sur la cible {target}.\nL'évaluation a été réalisée avec les outils Kali Linux intégrés (Nmap, Metasploit, Nikto, SQLmap).\nGénération automatique par AI — {datetime.now().strftime('%d/%m/%Y')}."
        pdf.multi_cell(0, 7, summary_text)
        pdf.ln(5)
        
        # Score
        critical_count = sum(1 for f in findings if f.get("severity") == "critical")
        high_count = sum( high_count := 1 for f in findings if f.get("severity") == "high")
        score = max(0, 100 - (critical_count * 25) - (len([f for f in findings if f.get("severity") == "high"]) * 10))
        
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(255, 51, 102)
        pdf.cell(0, 10, "2. SCORE DE SÉCURITÉ", ln=True)
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "B", 32)
        color = (220, 38, 38) if score < 40 else (251, 146, 60) if score < 70 else (34, 197, 94)
        pdf.set_text_color(*color)
        pdf.cell(0, 15, f"{score}/100", ln=True)
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "", 11)
        pdf.cell(0, 8, f"Vulnérabilités critiques: {critical_count} | Hautes: {len([f for f in findings if f.get('severity') == 'high'])}", ln=True)
        pdf.ln(5)
        
        # Findings
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(255, 51, 102)
        pdf.cell(0, 10, "3. VULNÉRABILITÉS DÉCOUVERTES", ln=True)
        pdf.set_text_color(0, 0, 0)
        if findings:
            for i, finding in enumerate(findings[:20], 1):
                sev = finding.get("severity", "medium").upper()
                sev_colors = {"CRITICAL": (220,38,38), "HIGH": (251,146,60), "MEDIUM": (250,204,21), "LOW": (34,197,94)}
                pdf.set_font("Helvetica", "B", 11)
                r, g, b = sev_colors.get(sev, (100,100,100))
                pdf.set_text_color(r, g, b)
                pdf.cell(0, 8, f"[{sev}] {finding.get('cve', 'FINDING-'+str(i))}", ln=True)
                pdf.set_text_color(0, 0, 0)
                pdf.set_font("Helvetica", "", 10)
                pdf.multi_cell(0, 6, finding.get("description", "Vulnérabilité détectée"))
                pdf.ln(2)
        else:
            pdf.set_font("Helvetica", "", 11)
            pdf.cell(0, 8, "Aucune vulnérabilité critique détectée.", ln=True)
        
        pdf.output(filename)
        return filename
    except Exception as e:
        raise e
