import pandas as pd

class EvidencePrioritizer:
    """Consolidates and ranks forensic evidence artifacts to highlight critical threats and findings."""

    def prioritize(self, auth_df, browser_df):
        """Combines and ranks all evidence artifacts into a unified prioritized queue."""
        combined_list = []

        if not auth_df.empty:
            for _, row in auth_df.iterrows():
                combined_list.append({
                    "type": "Authentication Log",
                    "timestamp": row.get("timestamp"),
                    "summary": f"User: {row.get('user')} | Status: {row.get('status')} | Service: {row.get('service')} | IP: {row.get('source_ip')}",
                    "details": row.get("raw_message"),
                    "anomaly_score": row.get("anomaly_score", 0.0),
                    "threat_score": row.get("threat_score", 0.0),
                    "priority": row.get("priority", "LOW")
                })

        if not browser_df.empty:
            for _, row in browser_df.iterrows():
                combined_list.append({
                    "type": "Browser History",
                    "timestamp": row.get("timestamp"),
                    "summary": f"Title: {row.get('title')} | Category: {row.get('category')} | Domain: {row.get('domain')}",
                    "details": row.get("url"),
                    "anomaly_score": row.get("anomaly_score", 0.0),
                    "threat_score": row.get("threat_score", 0.0),
                    "priority": row.get("priority", "LOW")
                })

        df_combined = pd.DataFrame(combined_list)
        if not df_combined.empty:
            df_combined = df_combined.sort_values(by="threat_score", ascending=False).reset_index(drop=True)

        return df_combined

    def get_summary_metrics(self, df_prioritized):
        if df_prioritized.empty:
            return {
                "total": 0,
                "avg_threat": 0.0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            }

        return {
            "total": len(df_prioritized),
            "avg_threat": round(df_prioritized["threat_score"].mean(), 1),
            "critical": len(df_prioritized[df_prioritized["priority"] == "CRITICAL"]),
            "high": len(df_prioritized[df_prioritized["priority"] == "HIGH"]),
            "medium": len(df_prioritized[df_prioritized["priority"] == "MEDIUM"]),
            "low": len(df_prioritized[df_prioritized["priority"] == "LOW"])
        }

    def generate_recommendations(self, df_prioritized):
        """Generates automated forensic investigator recommendations based on top triage findings."""
        if df_prioritized.empty:
            return ["No evidence artifacts uploaded yet."]

        recs = []
        critical_items = df_prioritized[df_prioritized["priority"] == "CRITICAL"]
        high_items = df_prioritized[df_prioritized["priority"] == "HIGH"]

        if not critical_items.empty:
            auth_crits = critical_items[critical_items["type"] == "Authentication Log"]
            browser_crits = critical_items[critical_items["type"] == "Browser History"]

            if not auth_crits.empty:
                recs.append(f"🚨 **CRITICAL ALERT**: {len(auth_crits)} severe authentication anomalies detected. Immediate IP blocking and user credential reset recommended.")
            if not browser_crits.empty:
                recs.append(f"⚠️ **DARKWEB / EXFILTRATION RISK**: {len(browser_crits)} critical browser events linked to darknet or pastebin sites found. Initiate host network isolation.")

        if not high_items.empty:
            recs.append(f"🔍 **HIGH PRIORITY**: {len(high_items)} high-risk artifacts require manual forensic deep-dive inspection.")

        if not recs:
            recs.append("✅ **LOW RISK PROFILE**: No critical security anomalies flagged. Routine audit recommended.")

        return recs
