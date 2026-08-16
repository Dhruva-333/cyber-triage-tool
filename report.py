import os
import sys
from reporting.pdf_generator import PDFReportGenerator

def generate_report(case_id, threat_score, suspicious_evidence, timeline_events, recommendations, output_file="forensic_report.pdf"):
    """
    Wrapper function for backward compatibility and command-line report generation.
    """
    pdf_gen = PDFReportGenerator()
    
    case_info = {
        "case_id": case_id,
        "case_name": "Digital Forensics Investigation",
        "investigator": "Lead Investigator",
        "md5": "a1b2c3d4e5f67890123456789abcdef0",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }

    # Ensure format compatibility if raw dataframe passed
    if hasattr(suspicious_evidence, "to_dict"):
        all_ev_df = suspicious_evidence
    else:
        all_ev_df = None

    dfir_results = {
        "overall_threat_score": threat_score,
        "risk_level": "CRITICAL" if threat_score >= 80 else "HIGH" if threat_score >= 60 else "MEDIUM" if threat_score >= 35 else "LOW",
        "priority_stats": {"TOTAL": len(suspicious_evidence) if hasattr(suspicious_evidence, "__len__") else 0, "CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 0},
        "all_evidence_df": all_ev_df,
        "recommendations": recommendations if isinstance(recommendations, list) else [str(recommendations)],
        "summary_5w1h": {
            "WHO": {"users": "dhruva, root", "src_ips": "185.220.101.5", "hostnames": "DFIR-NODE-01"},
            "WHAT": {"activity": "Detected suspicious SSH brute force attempts and exfiltration activity.", "threats": "Brute Force Attack, Data Exfiltration"},
            "WHEN": {"first_event": "2026-07-28 09:12:00", "last_event": "2026-07-28 09:30:00", "duration": "18 minutes"},
            "WHERE": {"src_ips": "185.220.101.5", "dst_target": "DFIR-NODE-01", "os": "Linux / Windows"},
            "WHY": {"objective": "Data Theft & Exfiltration", "caveat": "Note: Assessment based on evidence patterns."},
            "HOW": {"attack_chain": ["Reconnaissance", "Brute Force", "Auth Success", "PowerShell Execution", "Exfiltration"]}
        },
        "threats_identified": [
            {
                "name": "Brute Force Attack",
                "confidence": 95.0,
                "risk_level": "CRITICAL",
                "mitre_id": "T1110",
                "mitre_title": "Brute Force: Password Guessing",
                "action_step": "Block source IP 185.220.101.5 immediately."
            }
        ],
        "timeline_flow": [
            {"timestamp": "09:12:00", "date": "2026-07-28", "event": "Failed Login", "details": "SSH Failed password root", "threat_score": 75.0, "priority": "HIGH"},
            {"timestamp": "09:14:00", "date": "2026-07-28", "event": "Successful Login", "details": "SSH Accepted password root", "threat_score": 85.0, "priority": "CRITICAL"}
        ],
        "main_digital_evidence": {
            "Authentication Evidence": [
                {"timestamp": "2026-07-28 09:12:00", "sub_category": "Multiple Failed Logins", "user": "root", "summary": "Failed SSH login from 185.220.101.5", "priority": "HIGH"}
            ]
        }
    }

    return pdf_gen.generate_report(case_info, dfir_results, output_file)

if __name__ == "__main__":
    import pandas as pd
    sample_df = pd.DataFrame([
        {"type": "Auth Log", "timestamp": "2026-07-28 09:12:00", "summary": "SSH Failed login root from 185.220.101.5", "threat_score": 85.0, "priority": "CRITICAL"}
    ])
    generate_report("CASE-DFIR-99", 85.0, sample_df, sample_df, ["Block malicious IP 185.220.101.5"], "sample_investigation_report.pdf")
