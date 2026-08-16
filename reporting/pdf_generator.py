import os
import tempfile
import pandas as pd
from datetime import datetime
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

class PDFReportGenerator:
    """Generates an Investigation-Focused Digital Forensics PDF Report with dedicated sections including Attack Timeline Analysis graph."""

    def _generate_timeline_image(self, df_timeline):
        """Generates a high-resolution PNG image of the smooth connected attack timeline graph matching the dashboard theme."""
        if df_timeline is None or df_timeline.empty:
            return None

        df = df_timeline.copy()
        if "timestamp" in df.columns:
            df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
            df = df.dropna(subset=["dt"]).sort_values("dt").reset_index(drop=True)
            df["time_str"] = df["dt"].dt.strftime("%H:%M:%S")
        else:
            return None

        if df.empty:
            return None

        # Plot settings
        fig, ax = plt.subplots(figsize=(10, 4.2), dpi=300)
        fig.patch.set_facecolor('#121620')
        ax.set_facecolor('#1E222D')

        x_indices = list(range(len(df)))
        y_scores = df["threat_score"].astype(float).tolist()

        # Draw smooth connected cyan line
        ax.plot(x_indices, y_scores, color='#00F2FE', linewidth=2.5, zorder=1)

        # Color-coded circular markers based on severity
        colors_map = []
        sizes_map = []
        for score in y_scores:
            if score >= 90.0:
                colors_map.append("#FF3B30") # Red Critical
                sizes_map.append(130)        # Larger marker for Critical
            elif score >= 70.0:
                colors_map.append("#FF9500") # Orange High
                sizes_map.append(85)
            elif score >= 40.0:
                colors_map.append("#FFCC00") # Yellow Medium
                sizes_map.append(60)
            else:
                colors_map.append("#34C759") # Green Low
                sizes_map.append(40)

        ax.scatter(x_indices, y_scores, c=colors_map, s=sizes_map, zorder=2, edgecolors='#0E1117', linewidths=1.2)

        # Styling Axes
        ax.set_title("Reconstructed Forensic Attack Timeline (Threat Score vs Time)", color='white', fontsize=12, fontweight='bold', pad=12)
        ax.set_ylabel("Threat Score (0–100)", color='white', fontsize=9, labelpad=8)
        ax.set_xlabel("Event Timestamp (HH:MM:SS)", color='white', fontsize=9, labelpad=8)
        ax.set_ylim(0, 105)

        # X-axis ticks (sample if many points)
        step = max(1, len(df) // 15)
        tick_locs = x_indices[::step]
        tick_labels = df["time_str"].iloc[::step].tolist()
        ax.set_xticks(tick_locs)
        ax.set_xticklabels(tick_labels, rotation=35, ha='right', color='white', fontsize=8)
        ax.tick_params(colors='white', labelsize=8)

        ax.grid(True, color='#2D3748', linestyle='--', linewidth=0.5, alpha=0.7)

        # Custom Legend
        from matplotlib.lines import Line2D
        legend_elements = [
            Line2D([0], [0], marker='o', color='w', label='Low (0–39)', markerfacecolor='#34C759', markersize=6),
            Line2D([0], [0], marker='o', color='w', label='Medium (40–69)', markerfacecolor='#FFCC00', markersize=7),
            Line2D([0], [0], marker='o', color='w', label='High (70–89)', markerfacecolor='#FF9500', markersize=8),
            Line2D([0], [0], marker='o', color='w', label='Critical (90–100)', markerfacecolor='#FF3B30', markersize=10)
        ]
        ax.legend(handles=legend_elements, loc='upper right', facecolor='#171B26', edgecolor='#2D3748', labelcolor='white', fontsize=8)

        plt.tight_layout()

        # Save to temp PNG file
        tmp_img = tempfile.NamedTemporaryFile(delete=False, suffix=".png")
        img_path = tmp_img.name
        tmp_img.close()
        plt.savefig(img_path, format='png', facecolor=fig.get_facecolor(), edgecolor='none', dpi=300)
        plt.close(fig)
        return img_path

    def generate_report(self, case_info, dfir_results, output_file=None):
        """Builds PDF document and returns file path."""
        if not output_file:
            tmp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
            pdf_path = tmp_file.name
            tmp_file.close()
        else:
            pdf_path = output_file

        doc = SimpleDocTemplate(
            pdf_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()

        cover_title_style = ParagraphStyle(
            'CoverTitle', parent=styles['Heading1'], fontSize=24, leading=28,
            textColor=colors.HexColor('#0F172A'), alignment=1, spaceAfter=15
        )

        h2_style = ParagraphStyle(
            'SectionH2', parent=styles['Heading2'], fontSize=13, leading=16,
            textColor=colors.HexColor('#0F172A'), spaceBefore=12, spaceAfter=6
        )

        body_style = ParagraphStyle(
            'BodyDark', parent=styles['Normal'], fontSize=9, leading=13,
            textColor=colors.HexColor('#334155')
        )

        caption_style = ParagraphStyle(
            'CaptionText', parent=styles['Normal'], fontSize=8, leading=11,
            textColor=colors.HexColor('#475569'), alignment=1, spaceAfter=10
        )

        alert_style = ParagraphStyle(
            'AlertText', parent=styles['Normal'], fontSize=9, leading=13,
            textColor=colors.HexColor('#991B1B')
        )

        story = []

        summary_5w1h = dfir_results.get("summary_5w1h", {})
        prioritized_df = dfir_results.get("all_evidence_df")
        threats = dfir_results.get("threats_identified", [])
        timeline = dfir_results.get("timeline_flow", [])
        stats = dfir_results.get("priority_stats", {})
        recs = dfir_results.get("recommendations", [])
        categories = dfir_results.get("main_digital_evidence", {})

        # Prepare timeline dataframe
        df_timeline = prioritized_df.copy() if prioritized_df is not None and not prioritized_df.empty else pd.DataFrame(timeline)

        # ==========================================
        # SECTION 1: COVER PAGE & CASE METADATA
        # ==========================================
        story.append(Spacer(1, 20))
        story.append(Paragraph("<b>DIGITAL FORENSIC TRIAGE REPORT</b>", cover_title_style))
        story.append(Paragraph("<font size=11 color='#0284C7'>AI-POWERED INVESTIGATION & THREAT INTELLIGENCE SYSTEM</font>", ParagraphStyle('Sub', alignment=1, spaceAfter=20)))
        story.append(HRFlowable(width="100%", thickness=3, color=colors.HexColor('#00F2FE'), spaceAfter=20))

        meta_data = [
            [Paragraph("<b>Case ID:</b>", body_style), Paragraph(str(case_info.get("case_id", "N/A")), body_style),
             Paragraph("<b>Date/Time:</b>", body_style), Paragraph(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), body_style)],
            [Paragraph("<b>Case Name:</b>", body_style), Paragraph(str(case_info.get("case_name", "Workstation Compromise")), body_style),
             Paragraph("<b>Investigator:</b>", body_style), Paragraph(str(case_info.get("investigator", "Lead Analyst")), body_style)],
            [Paragraph("<b>MD5 Checksum:</b>", body_style), Paragraph(f"<font size=7>{case_info.get('md5', 'N/A')}</font>", body_style),
             Paragraph("<b>SHA-256 Checksum:</b>", body_style), Paragraph(f"<font size=7>{str(case_info.get('sha256', 'N/A'))[:26]}...</font>", body_style)]
        ]
        t_meta = Table(meta_data, colWidths=[110, 160, 110, 160])
        t_meta.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#F8FAFC')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
            ('PADDING', (0,0), (-1,-1), 5)
        ]))
        story.append(t_meta)
        story.append(Spacer(1, 15))

        # ==========================================
        # SECTION 2: EXECUTIVE SUMMARY & THREAT SCORE
        # ==========================================
        story.append(Paragraph("1. Executive Summary & Threat Assessment", h2_style))
        t_score = dfir_results.get("overall_threat_score", 0.0)
        r_level = dfir_results.get("risk_level", "LOW")

        exec_data = [
            ["Overall Threat Score", "Case Risk Level", "Total Artifacts", "Critical Findings", "High Findings"],
            [f"{t_score} / 100", r_level, str(stats.get("TOTAL", 0)), str(stats.get("CRITICAL", 0)), str(stats.get("HIGH", 0))]
        ]
        t_exec = Table(exec_data, colWidths=[110, 110, 100, 110, 110])
        t_exec.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#94A3B8')),
            ('BACKGROUND', (0,1), (-1,1), colors.HexColor('#F1F5F9')),
            ('PADDING', (0,0), (-1,-1), 5)
        ]))
        story.append(t_exec)
        story.append(Spacer(1, 12))

        # ==========================================
        # SECTION 3: 5W1H INVESTIGATION SUMMARY
        # ==========================================
        story.append(Paragraph("2. 5W1H Forensic Investigation Summary", h2_style))
        w5_who = summary_5w1h.get("WHO", {})
        w5_what = summary_5w1h.get("WHAT", {})
        w5_when = summary_5w1h.get("WHEN", {})
        w5_where = summary_5w1h.get("WHERE", {})
        w5_why = summary_5w1h.get("WHY", {})
        w5_how = summary_5w1h.get("HOW", {})

        w5_data = [
            [Paragraph("<b>WHO</b>", body_style), Paragraph(f"<b>Users:</b> {w5_who.get('users')}<br/><b>Source IPs:</b> {w5_who.get('src_ips')}<br/><b>Target Device:</b> {w5_who.get('hostnames')}", body_style)],
            [Paragraph("<b>WHAT</b>", body_style), Paragraph(f"{w5_what.get('activity')}<br/><b>Identified Threats:</b> {w5_what.get('threats')}", body_style)],
            [Paragraph("<b>WHEN</b>", body_style), Paragraph(f"<b>First Event:</b> {w5_when.get('first_event')}<br/><b>Last Event:</b> {w5_when.get('last_event')}<br/><b>Incident Duration:</b> {w5_when.get('duration')}", body_style)],
            [Paragraph("<b>WHERE</b>", body_style), Paragraph(f"<b>Source IP:</b> {w5_where.get('src_ips')}<br/><b>Target System:</b> {w5_where.get('dst_target')}<br/><b>Environment:</b> {w5_where.get('os')}", body_style)],
            [Paragraph("<b>WHY</b>", body_style), Paragraph(f"<b>Attacker Objective:</b> {w5_why.get('objective')}<br/><i>{w5_why.get('caveat')}</i>", body_style)],
            [Paragraph("<b>HOW</b>", body_style), Paragraph(" → ".join(w5_how.get("attack_chain", [])), body_style)]
        ]
        t_w5 = Table(w5_data, colWidths=[70, 470])
        t_w5.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0,0), (0,-1), colors.white),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
            ('PADDING', (0,0), (-1,-1), 5)
        ]))
        story.append(t_w5)
        story.append(Spacer(1, 15))

        # ==========================================
        # SECTION 4: ATTACK TIMELINE ANALYSIS (WITH GRAPH & METRICS)
        # ==========================================
        story.append(Paragraph("3. Attack Timeline Analysis", h2_style))
        img_path = self._generate_timeline_image(df_timeline)

        if img_path and os.path.exists(img_path):
            # Embed image scaled cleanly to page width
            story.append(Image(img_path, width=540, height=225))
            story.append(Paragraph("<b>Figure 1:</b> Attack Timeline showing Threat Score progression throughout the forensic investigation.", caption_style))
            story.append(Spacer(1, 8))

            # Compute Timeline Analysis Metrics
            if not df_timeline.empty and "timestamp" in df_timeline.columns:
                df_tl_sorted = df_timeline.copy()
                df_tl_sorted["dt"] = pd.to_datetime(df_tl_sorted["timestamp"], errors="coerce")
                df_tl_sorted = df_tl_sorted.dropna(subset=["dt"]).sort_values("dt")

                first_ts = df_tl_sorted["timestamp"].iloc[0] if not df_tl_sorted.empty else "N/A"
                last_ts = df_tl_sorted["timestamp"].iloc[-1] if not df_tl_sorted.empty else "N/A"
                total_ev = len(df_tl_sorted)
                max_score = round(df_tl_sorted["threat_score"].astype(float).max(), 1)
                avg_score = round(df_tl_sorted["threat_score"].astype(float).mean(), 1)
                crit_count = len(df_tl_sorted[df_tl_sorted["priority"] == "CRITICAL"])

                try:
                    t1 = df_tl_sorted["dt"].iloc[0]
                    t2 = df_tl_sorted["dt"].iloc[-1]
                    diff = t2 - t1
                    hours, rem = divmod(diff.total_seconds(), 3600)
                    mins, _ = divmod(rem, 60)
                    duration_str = f"{int(hours)}h {int(mins)}m"
                except Exception:
                    duration_str = "N/A"
            else:
                first_ts, last_ts, total_ev, max_score, avg_score, crit_count, duration_str = "N/A", "N/A", 0, 0.0, 0.0, 0, "N/A"

            analysis_data = [
                [Paragraph("<b>Timeline Metric</b>", body_style), Paragraph("<b>Investigative Finding</b>", body_style)],
                [Paragraph("Total Timeline Events:", body_style), Paragraph(str(total_ev), body_style)],
                [Paragraph("First Event Timestamp:", body_style), Paragraph(str(first_ts), body_style)],
                [Paragraph("Last Event Timestamp:", body_style), Paragraph(str(last_ts), body_style)],
                [Paragraph("Highest Threat Score:", body_style), Paragraph(f"<font color='#DC2626'><b>{max_score} / 100</b></font>", body_style)],
                [Paragraph("Average Threat Score:", body_style), Paragraph(f"{avg_score} / 100", body_style)],
                [Paragraph("Critical Events Count:", body_style), Paragraph(f"<font color='#DC2626'><b>{crit_count} Critical</b></font>", body_style)],
                [Paragraph("Overall Attack Duration:", body_style), Paragraph(duration_str, body_style)]
            ]
            t_analysis = Table(analysis_data, colWidths=[180, 360])
            t_analysis.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
                ('BACKGROUND', (0,1), (-1,-1), colors.HexColor('#F8FAFC')),
                ('PADDING', (0,0), (-1,-1), 4)
            ]))
            story.append(t_analysis)
        else:
            story.append(Paragraph("<font color='#DC2626'><b>No Attack Timeline Available for this Investigation.</b></font>", body_style))

        story.append(Spacer(1, 15))

        # ==========================================
        # SECTION 5: MAIN DIGITAL EVIDENCE (CATEGORIZED)
        # ==========================================
        story.append(Paragraph("4. Main Digital Evidence Categorization", h2_style))
        for cat_name, items in categories.items():
            if not items:
                continue
            story.append(Paragraph(f"<b>• {cat_name} ({len(items)} items extracted)</b>", body_style))
            cat_rows = [["Timestamp", "Sub-Category", "User / Entity", "Evidence Summary", "Risk"]]
            for item in items[:4]:
                cat_rows.append([
                    Paragraph(f"<font size=7>{item.get('timestamp')}</font>", body_style),
                    Paragraph(f"<font size=7>{item.get('sub_category')}</font>", body_style),
                    Paragraph(f"<font size=7>{item.get('user')}</font>", body_style),
                    Paragraph(f"<font size=7>{str(item.get('summary'))[:45]}...</font>", body_style),
                    Paragraph(f"<font size=7 color='#DC2626'><b>{item.get('priority')}</b></font>", body_style)
                ])
            t_cat = Table(cat_rows, colWidths=[90, 110, 80, 200, 60])
            t_cat.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1E293B')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
                ('PADDING', (0,0), (-1,-1), 4)
            ]))
            story.append(t_cat)
            story.append(Spacer(1, 8))

        # ==========================================
        # SECTION 6: THREAT IDENTIFICATION & MITRE ATT&CK
        # ==========================================
        story.append(Spacer(1, 10))
        story.append(Paragraph("5. Threat Identification & MITRE ATT&CK Mapping", h2_style))
        if threats:
            t_rows = [["Threat Name", "Confidence", "MITRE ATT&CK", "Risk", "Recommended Investigation Action"]]
            for t in threats:
                t_rows.append([
                    Paragraph(f"<b>{t['name']}</b>", body_style),
                    Paragraph(f"{t['confidence']}%", body_style),
                    Paragraph(f"<b>{t['mitre_id']}</b><br/>{t['mitre_title']}", body_style),
                    Paragraph(f"<font color='#DC2626'><b>{t['risk_level']}</b></font>", body_style),
                    Paragraph(f"<font size=7>{t['action_step']}</font>", body_style)
                ])
            t_mitre = Table(t_rows, colWidths=[110, 65, 130, 55, 180])
            t_mitre.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
                ('PADDING', (0,0), (-1,-1), 5),
                ('VALIGN', (0,0), (-1,-1), 'TOP')
            ]))
            story.append(t_mitre)

        # ==========================================
        # SECTION 7: ACTIONABLE RECOMMENDATIONS
        # ==========================================
        story.append(Spacer(1, 12))
        story.append(Paragraph("6. Investigator Recommendations", h2_style))
        for r in recs:
            clean_r = str(r).replace("**", "")
            if "CRITICAL" in r or "Block" in r:
                story.append(Paragraph(f"• {clean_r}", alert_style))
            else:
                story.append(Paragraph(f"• {clean_r}", body_style))
            story.append(Spacer(1, 3))

        # ==========================================
        # SECTION 8: APPENDIX - RAW LOGS ANNEX
        # ==========================================
        story.append(Spacer(1, 15))
        story.append(Paragraph("7. Appendix – Complete Raw Evidence Logs Annex", h2_style))
        if prioritized_df is not None and not prioritized_df.empty:
            raw_rows = [["Domain", "Timestamp", "User / Entity", "Raw Message / URL Details"]]
            for _, row in prioritized_df.head(15).iterrows():
                raw_rows.append([
                    Paragraph(f"<font size=7>{str(row.get('domain_category', row.get('type')))}</font>", body_style),
                    Paragraph(f"<font size=7>{str(row.get('timestamp'))}</font>", body_style),
                    Paragraph(f"<font size=7>{str(row.get('user'))}</font>", body_style),
                    Paragraph(f"<font size=7>{str(row.get('details', row.get('summary')))[:60]}</font>", body_style)
                ])
            t_raw = Table(raw_rows, colWidths=[100, 90, 80, 270])
            t_raw.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0F172A')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#CBD5E1')),
                ('PADDING', (0,0), (-1,-1), 4)
            ]))
            story.append(t_raw)

        doc.build(story)

        # Cleanup temporary image file if created
        if img_path and os.path.exists(img_path):
            try:
                os.remove(img_path)
            except Exception:
                pass

        return pdf_path
