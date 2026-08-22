import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import UI_COLORS

def plot_priority_donut(priority_stats):
    """Generates a Plotly donut chart showing evidence priority distribution."""
    labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    values = [
        priority_stats.get("CRITICAL", 0),
        priority_stats.get("HIGH", 0),
        priority_stats.get("MEDIUM", 0),
        priority_stats.get("LOW", 0)
    ]
    colors = [UI_COLORS["CRITICAL"], UI_COLORS["HIGH"], UI_COLORS["MEDIUM"], UI_COLORS["LOW"]]

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.5,
        marker=dict(colors=colors, line=dict(color='#0E1117', width=2)),
        textinfo='label+value',
        hoverinfo='label+value+percent'
    )])

    fig.update_layout(
        title=dict(text="<b>Evidence Triage Priority Breakdown</b>", font=dict(color="white", size=16)),
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color="white"),
        showlegend=True,
        legend=dict(font=dict(color="white")),
        margin=dict(l=20, r=20, t=50, b=20)
    )
    return fig

def plot_mitre_attack_matrix(threats):
    """Generates a horizontal bar chart displaying identified threats and MITRE ATT&CK confidence scores."""
    if not threats:
        return go.Figure()

    df_threats = pd.DataFrame(threats)

    fig = px.bar(
        df_threats,
        x="confidence",
        y="name",
        orientation="h",
        color="risk_level",
        color_discrete_map={
            "CRITICAL": "#EF4444",
            "HIGH": "#3B82F6",
            "MEDIUM": "#FACC15",
            "LOW": "#22C55E"
        },
        hover_data=["mitre_id", "mitre_title", "action_step"],
        title="<b>Identified Cyber Threats & MITRE ATT&CK Confidence Scores</b>"
    )

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(18,22,32,0.8)',
        font=dict(color="white"),
        xaxis=dict(title="Confidence Score (%)", gridcolor="#2D3748", range=[0, 105]),
        yaxis=dict(title="Identified Threat Type", gridcolor="#2D3748"),
        margin=dict(l=20, r=20, t=50, b=20)
    )
    return fig

def plot_unified_timeline(timeline_events):
    """
    Generates a smooth connected line chart for the attack timeline.
    Plots all attack events in chronological order connected by a spline line with color-coded circular markers.
    """
    if timeline_events is None:
        return go.Figure()

    if isinstance(timeline_events, list):
        df = pd.DataFrame(timeline_events)
    elif isinstance(timeline_events, pd.DataFrame):
        df = timeline_events.copy()
    else:
        return go.Figure()

    if df.empty:
        return go.Figure()

    # Sort chronologically
    if "timestamp" in df.columns:
        df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.dropna(subset=["dt"]).sort_values("dt").reset_index(drop=True)
        df["time_formatted"] = df["dt"].dt.strftime("%H:%M:%S")
    else:
        df["time_formatted"] = [f"Step {i+1}" for i in range(len(df))]

    # Ensure required metadata columns exist
    if "event_name" not in df.columns:
        df["event_name"] = df.get("sub_category", df.get("event_type", df.get("event", "Event")))
    if "attack_stage" not in df.columns:
        df["attack_stage"] = "Execution"
    if "source_ip" not in df.columns:
        df["source_ip"] = "192.168.1.100"
    if "dest_ip" not in df.columns:
        df["dest_ip"] = "10.0.0.12"
    if "user" not in df.columns:
        df["user"] = df.get("user", "SYSTEM")
    if "details" not in df.columns:
        df["details"] = df.get("summary", "No description")

    # Map scores to severity levels & colors & marker sizes
    colors = []
    sizes = []
    severities = []
    for idx, row in df.iterrows():
        score = float(row.get("threat_score", 0.0))
        p_val = str(row.get("priority", row.get("severity", ""))).upper()
        
        if score >= 90.0 or p_val == "CRITICAL":
            severities.append("Critical (90–100)")
            colors.append("#EF4444") # Red
            sizes.append(16)         # Highlight Critical with larger marker
        elif score >= 70.0 or p_val == "HIGH":
            severities.append("High (70–89)")
            colors.append("#3B82F6") # Blue
            sizes.append(12)
        elif score >= 40.0 or p_val == "MEDIUM":
            severities.append("Medium (40–69)")
            colors.append("#FACC15") # Amber Yellow
            sizes.append(10)
        else:
            severities.append("Low (0–39)")
            colors.append("#22C55E") # Green
            sizes.append(8)

    df["severity_label"] = severities
    df["marker_color"] = colors
    df["marker_size"] = sizes

    fig = go.Figure()

    # 1. Smooth spline connected line connecting all events in chronological order
    fig.add_trace(go.Scatter(
        x=df["time_formatted"],
        y=df["threat_score"],
        mode="lines",
        line=dict(shape="spline", smoothing=0.8, color="#00F2FE", width=3),
        name="Attack Progression Line",
        hoverinfo="skip",
        showlegend=False
    ))

    # 2. Add traces for each severity level to create clean legend entries
    severity_configs = [
        ("Low (0–39)", "#22C55E"),
        ("Medium (40–69)", "#FACC15"),
        ("High (70–89)", "#3B82F6"),
        ("Critical (90–100)", "#EF4444")
    ]

    for sev_name, color_hex in severity_configs:
        sub_df = df[df["severity_label"] == sev_name]
        if not sub_df.empty:
            customdata = sub_df[[
                "event_name", "timestamp", "threat_score", "priority",
                "attack_stage", "source_ip", "dest_ip", "user", "details"
            ]].values

            fig.add_trace(go.Scatter(
                x=sub_df["time_formatted"],
                y=sub_df["threat_score"],
                mode="markers",
                name=sev_name,
                marker=dict(
                    size=sub_df["marker_size"],
                    color=color_hex,
                    line=dict(width=1.5, color="#0E1117"),
                    symbol="circle"
                ),
                customdata=customdata,
                hovertemplate="<b>Event Name:</b> %{customdata[0]}<br>" +
                              "<b>Timestamp:</b> %{customdata[1]}<br>" +
                              "<b>Threat Score:</b> %{y} / 100<br>" +
                              "<b>Severity:</b> %{customdata[3]}<br>" +
                              "<b>Attack Stage:</b> %{customdata[4]}<br>" +
                              "<b>Source IP:</b> %{customdata[5]}<br>" +
                              "<b>Destination IP:</b> %{customdata[6]}<br>" +
                              "<b>Username:</b> %{customdata[7]}<br>" +
                              "<b>Description:</b> %{customdata[8]}<extra></extra>"
            ))

    fig.update_layout(
        title=dict(text="<b>Smooth Connected Forensic Attack Timeline</b>", font=dict(color="white", size=16)),
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(18,22,32,0.85)',
        font=dict(color="white"),
        xaxis=dict(
            title="Event Timestamp (HH:MM:SS)",
            gridcolor="#2D3748",
            showgrid=True,
            tickangle=-35,
            type="category"
        ),
        yaxis=dict(
            title="Threat Score (0–100)",
            gridcolor="#2D3748",
            showgrid=True,
            range=[0, 105]
        ),
        margin=dict(l=20, r=20, t=50, b=50),
        hoverlabel=dict(bgcolor="#1E222D", font_color="#F8FAFC", bordercolor="#00F2FE"),
        legend=dict(
            title=dict(text="<b>Severity Legend</b>", font=dict(color="#00F2FE", size=12)),
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            font=dict(color="white")
        )
    )
    return fig

def plot_category_timeline(df_category, category_name):
    """Generates a smooth connected line timeline chart for a specific event category."""
    if df_category.empty:
        return go.Figure()

    df = df_category.copy()
    if "timestamp" in df.columns:
        df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.dropna(subset=["dt"]).sort_values("dt").reset_index(drop=True)
        df["time_formatted"] = df["dt"].dt.strftime("%H:%M:%S")
    else:
        df["time_formatted"] = [f"Step {i+1}" for i in range(len(df))]

    if "event_name" not in df.columns:
        df["event_name"] = df.get("sub_category", df.get("event_type", df.get("event", "Event")))
    if "attack_stage" not in df.columns:
        df["attack_stage"] = "Execution"
    if "source_ip" not in df.columns:
        df["source_ip"] = "192.168.1.100"
    if "dest_ip" not in df.columns:
        df["dest_ip"] = "10.0.0.12"
    if "user" not in df.columns:
        df["user"] = "SYSTEM"
    if "details" not in df.columns:
        df["details"] = df.get("summary", "No details")

    colors = []
    sizes = []
    severities = []
    for idx, row in df.iterrows():
        score = float(row.get("threat_score", 0.0))
        p_val = str(row.get("priority", row.get("severity", ""))).upper()
        if score >= 90.0 or p_val == "CRITICAL":
            severities.append("Critical (90–100)")
            colors.append("#EF4444")
            sizes.append(16)
        elif score >= 70.0 or p_val == "HIGH":
            severities.append("High (70–89)")
            colors.append("#3B82F6")
            sizes.append(12)
        elif score >= 40.0 or p_val == "MEDIUM":
            severities.append("Medium (40–69)")
            colors.append("#FACC15")
            sizes.append(10)
        else:
            severities.append("Low (0–39)")
            colors.append("#22C55E")
            sizes.append(8)

    df["severity_label"] = severities
    df["marker_color"] = colors
    df["marker_size"] = sizes

    fig = go.Figure()

    fig.add_trace(go.Scatter(
        x=df["time_formatted"],
        y=df["threat_score"],
        mode="lines",
        line=dict(shape="spline", smoothing=0.8, color="#00F2FE", width=3),
        name="Category Progression Line",
        hoverinfo="skip",
        showlegend=False
    ))

    severity_configs = [
        ("Low (0–39)", "#22C55E"),
        ("Medium (40–69)", "#FACC15"),
        ("High (70–89)", "#3B82F6"),
        ("Critical (90–100)", "#EF4444")
    ]

    for sev_name, color_hex in severity_configs:
        sub_df = df[df["severity_label"] == sev_name]
        if not sub_df.empty:
            customdata = sub_df[[
                "event_name", "timestamp", "threat_score", "priority",
                "attack_stage", "source_ip", "dest_ip", "user", "details"
            ]].values

            fig.add_trace(go.Scatter(
                x=sub_df["time_formatted"],
                y=sub_df["threat_score"],
                mode="markers",
                name=sev_name,
                marker=dict(
                    size=sub_df["marker_size"],
                    color=color_hex,
                    line=dict(width=1.5, color="#0E1117"),
                    symbol="circle"
                ),
                customdata=customdata,
                hovertemplate="<b>Event Name:</b> %{customdata[0]}<br>" +
                              "<b>Timestamp:</b> %{customdata[1]}<br>" +
                              "<b>Threat Score:</b> %{y} / 100<br>" +
                              "<b>Severity:</b> %{customdata[3]}<br>" +
                              "<b>Attack Stage:</b> %{customdata[4]}<br>" +
                              "<b>Source IP:</b> %{customdata[5]}<br>" +
                              "<b>Destination IP:</b> %{customdata[6]}<br>" +
                              "<b>Username:</b> %{customdata[7]}<br>" +
                              "<b>Description:</b> %{customdata[8]}<extra></extra>"
            ))

    fig.update_layout(
        title=dict(text=f"<b>{category_name} Timeline</b>", font=dict(color="white", size=14)),
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(18,22,32,0.85)',
        font=dict(color="white"),
        xaxis=dict(
            title="Timestamp",
            gridcolor="#2D3748",
            showgrid=True,
            tickangle=-35,
            type="category"
        ),
        yaxis=dict(
            title="Threat Score (0–100)",
            gridcolor="#2D3748",
            showgrid=True,
            range=[0, 105]
        ),
        margin=dict(l=15, r=15, t=40, b=40),
        hoverlabel=dict(bgcolor="#1E222D", font_color="#F8FAFC", bordercolor="#00F2FE"),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            font=dict(color="white")
        )
    )
    return fig

def map_to_12_categories(row):
    """Maps an evidence record to one of the 12 standardized forensic event categories."""
    sub = str(row.get("sub_category", "")).lower()
    dom = str(row.get("domain_category", "")).lower()
    sum_text = str(row.get("summary", "")).lower()
    det_text = str(row.get("details", "")).lower()
    full_text = f"{sub} {dom} {sum_text} {det_text}"

    if any(k in full_text for k in ["failed password", "failed login", "brute", "lockout"]):
        return "Failed Login Attempts"
    elif any(k in full_text for k in ["malware", "payload", "virus", "trojan"]):
        return "Malware Detection"
    elif any(k in full_text for k in ["port scan", "scanning", "nmap", "syn_sent"]):
        return "Port Scanning"
    elif any(k in full_text for k in ["privilege", "sudo", "root", "administrator account created"]):
        return "Privilege Escalation"
    elif any(k in full_text for k in ["file modification", "cat /etc/shadow", "chmod"]):
        return "File Modification"
    elif any(k in full_text for k in ["usb", "removable", "storage"]):
        return "USB Device Activity"
    elif any(k in full_text for k in ["darkweb", "tor", "phishing", "browser", "web visit"]):
        return "Browser History"
    elif any(k in full_text for k in ["network connection", "c2", "reverse shell", "exfiltration"]):
        return "Network Connections"
    elif any(k in full_text for k in ["registry", "run key"]):
        return "Registry Changes"
    elif any(k in full_text for k in ["powershell", "service installation", "scheduled task", "process"]):
        return "Process Execution"
    elif any(k in full_text for k in ["dns", "tunneling"]):
        return "DNS Requests"
    elif any(k in full_text for k in ["download", "pastebin", "anonfiles"]):
        return "Suspicious Downloads"
    else:
        if "auth" in dom:
            return "Failed Login Attempts"
        elif "browser" in dom:
            return "Browser History"
        elif "windows" in dom:
            return "Process Execution"
        elif "network" in dom:
            return "Network Connections"
        elif "memory" in dom:
            return "Malware Detection"
        return "Process Execution"

def get_investigator_insights(category_name):
    """Returns standardized investigator insights for a specific event category."""
    insights = {
        "Failed Login Attempts": {
            "what": "Multiple invalid password attempts or authentication failures detected.",
            "why": "High frequency of failed logins indicates automated brute-force attacks or password spraying.",
            "technique": "MITRE ATT&CK T1110 - Brute Force",
            "action": "Block source IP address on perimeter firewalls and enforce Multi-Factor Authentication (MFA)."
        },
        "Malware Detection": {
            "what": "Malicious binary, payload, or known exploit toolkit execution detected.",
            "why": "Malware execution facilitates unauthorized remote code execution, lateral movement, or host takeover.",
            "technique": "MITRE ATT&CK T1204 - User Execution: Malicious File",
            "action": "Quarantine host endpoint immediately, run full EDR scan, and extract file hash for threat intelligence."
        },
        "Port Scanning": {
            "what": "Sequential network port probing or SYN scan activity originating from source host.",
            "why": "Reconnaissance activity precedes targeted network exploitation to identify open listening services.",
            "technique": "MITRE ATT&CK T1046 - Network Service Discovery",
            "action": "Block scanning source IP, close unnecessary listening ports, and update ingress firewall rules."
        },
        "Privilege Escalation": {
            "what": "Unauthorized elevation to root / Administrator or administrative command execution.",
            "why": "Attackers leverage privilege escalation to bypass security restrictions and manipulate system kernel objects.",
            "technique": "MITRE ATT&CK T1068 - Exploitation for Privilege Escalation",
            "action": "Invalidate elevated session tokens, audit administrative group memberships, and isolate host."
        },
        "File Modification": {
            "what": "Critical system file, shadow password file, or security policy modified.",
            "why": "Unauthorized tampering with system files allows persistent backdoor installation or credential exposure.",
            "technique": "MITRE ATT&CK T1070 - Indicator Removal / File Tampering",
            "action": "Restore clean system file backup, verify file integrity checksums, and audit ACL file access permissions."
        },
        "USB Device Activity": {
            "what": "Removable USB mass storage device connected or external file transfers initiated.",
            "why": "Physical USB devices can introduce BadUSB payloads or facilitate unauthorized insider data exfiltration.",
            "technique": "MITRE ATT&CK T1091 - Replication Through Removable Media",
            "action": "Inspect USB device VID/PID logs, audit transferred file manifests, and restrict USB device policies."
        },
        "Browser History": {
            "what": "Web visits to darkweb portals (.onion), pastebins, phishing domains, or unverified sites.",
            "why": "Interacting with darknet or pastebin web services indicates phishing lure clicks or external data drops.",
            "technique": "MITRE ATT&CK T1566 - Spearphishing Link / Web Browsing",
            "action": "Sinkhole malicious domains, clear browser cache/cookies, and inspect browser download directories."
        },
        "Network Connections": {
            "what": "Outbound connection to external IP, C2 server beaconing, or large data transfer.",
            "why": "Persistent external socket connections indicate active Command & Control (C2) channels or data exfiltration.",
            "technique": "MITRE ATT&CK T1071 - Application Layer Protocol C2 / Exfiltration",
            "action": "Terminate network socket connections, block remote IP/port, and inspect proxy traffic logs."
        },
        "Registry Changes": {
            "what": "Windows Registry Run Key added or system startup autostart configuration modified.",
            "why": "Modifying autostart registry keys ensures malicious executable payloads survive system reboots.",
            "technique": "MITRE ATT&CK T1547 - Boot or Logon Autostart Execution: Registry Run Keys",
            "action": "Remove rogue registry run key entries, disable persistent services, and review Autoruns logs."
        },
        "Process Execution": {
            "what": "Execution of obfuscated scripts (PowerShell -Enc), rogue services, or scheduled tasks.",
            "why": "Living-off-the-land binaries (LOLBins) like obfuscated PowerShell execute commands directly in memory.",
            "technique": "MITRE ATT&CK T1059.001 - Command & Scripting Interpreter: PowerShell",
            "action": "Enable ScriptBlock logging (Event ID 4104), kill process trees, and inspect parent-child execution logs."
        },
        "DNS Requests": {
            "what": "Anomalous DNS queries, high-entropy domain lookups, or DNS tunneling patterns.",
            "why": "Attackers leverage DNS tunneling to bypass firewall restrictions and covertly exfiltrate data.",
            "technique": "MITRE ATT&CK T1071.004 - Application Layer Protocol: DNS",
            "action": "Block high-entropy DNS request domains and enable DNS sinkholing on internal resolvers."
        },
        "Suspicious Downloads": {
            "what": "Download of compressed archives, executable payloads, or pastebin credential drops.",
            "why": "Ingesting unverified binaries or script files provides an initial access vector for malware deployment.",
            "technique": "MITRE ATT&CK T1105 - Ingress Tool Transfer",
            "action": "Quarantine downloaded payload files, compute SHA-256 hashes, and submit for sandbox analysis."
        }
    }

    return insights.get(category_name, {
        "what": f"Suspicious activity observed under {category_name}.",
        "why": "Potential forensic security indicator requiring investigation.",
        "technique": "MITRE ATT&CK T1078 - Valid Accounts",
        "action": "Inspect logs, verify user activity, and isolate affected endpoint if suspicious."
    })

def plot_attack_type_distribution(all_evidence_df):
    """Generates a pie chart of sub-category evidence distribution."""
    if all_evidence_df.empty:
        return go.Figure()

    counts = all_evidence_df["sub_category"].value_counts().reset_index()
    counts.columns = ["sub_category", "count"]

    fig = px.pie(
        counts,
        names="sub_category",
        values="count",
        color_discrete_sequence=px.colors.sequential.RdBu,
        title="<b>Attack Evidence Category Distribution</b>"
    )

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font=dict(color="white"),
        margin=dict(l=20, r=20, t=50, b=20)
    )
    return fig
