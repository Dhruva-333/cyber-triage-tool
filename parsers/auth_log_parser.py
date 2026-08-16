import re
import pandas as pd
from datetime import datetime

class AuthLogParser:
    """Parses Linux syslog auth.log files and Windows Event Log CSV exports into a unified structure."""

    # Regex patterns for Linux auth.log
    LINUX_FAILED_LOG = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<service>\S+?)(?:\[\d+\])?: Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)'
    )
    LINUX_ACCEPTED_LOG = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<service>\S+?)(?:\[\d+\])?: Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)'
    )
    LINUX_SUDO_LOG = re.compile(
        r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+sudo:\s+(?P<user>\S+)\s+:.*COMMAND=(?P<command>.*)$'
    )

    def parse_content(self, file_content_str):
        """Routes string content parsing based on format detection."""
        lines = file_content_str.strip().splitlines()
        
        # Check if CSV format (Windows / Generic export)
        if len(lines) > 0 and ("," in lines[0] or "EventID" in lines[0] or "timestamp" in lines[0].lower()):
            return self._parse_csv_logs(file_content_str)
        else:
            return self._parse_linux_syslog(lines)

    def _parse_linux_syslog(self, lines):
        records = []
        current_year = datetime.now().year

        for line in lines:
            line = line.strip()
            if not line:
                continue

            match_failed = self.LINUX_FAILED_LOG.search(line)
            match_accepted = self.LINUX_ACCEPTED_LOG.search(line)
            match_sudo = self.LINUX_SUDO_LOG.search(line)

            if match_failed:
                data = match_failed.groupdict()
                ts = self._format_timestamp(data["timestamp"], current_year)
                records.append({
                    "timestamp": ts,
                    "log_type": "Linux Auth",
                    "user": data["user"],
                    "source_ip": data["ip"],
                    "service": data["service"].replace(":", ""),
                    "event_type": "Failed Login",
                    "status": "FAILURE",
                    "raw_message": line
                })
            elif match_accepted:
                data = match_accepted.groupdict()
                ts = self._format_timestamp(data["timestamp"], current_year)
                records.append({
                    "timestamp": ts,
                    "log_type": "Linux Auth",
                    "user": data["user"],
                    "source_ip": data["ip"],
                    "service": data["service"].replace(":", ""),
                    "event_type": "Successful Login",
                    "status": "SUCCESS",
                    "raw_message": line
                })
            elif match_sudo:
                data = match_sudo.groupdict()
                ts = self._format_timestamp(data["timestamp"], current_year)
                records.append({
                    "timestamp": ts,
                    "log_type": "Linux Sudo",
                    "user": data["user"],
                    "source_ip": "127.0.0.1",
                    "service": "sudo",
                    "event_type": f"Privilege Command: {data['command'].strip()}",
                    "status": "SUCCESS",
                    "raw_message": line
                })
            else:
                # Generic fallback parsing for unmatched lines
                parts = line.split()
                if len(parts) >= 5:
                    raw_ts = " ".join(parts[:3])
                    ts = self._format_timestamp(raw_ts, current_year)
                    records.append({
                        "timestamp": ts,
                        "log_type": "Linux Generic Log",
                        "user": "unknown",
                        "source_ip": "unknown",
                        "service": parts[4].rstrip(":"),
                        "event_type": "System Log Event",
                        "status": "INFO",
                        "raw_message": line
                    })

        return pd.DataFrame(records)

    def _parse_csv_logs(self, file_content_str):
        import io
        df_raw = pd.read_csv(io.StringIO(file_content_str))
        records = []
        
        # Standardize column mappings if present
        cols = {c.lower(): c for c in df_raw.columns}
        
        for _, row in df_raw.iterrows():
            ts = str(row.get(cols.get("timestamp", "Timestamp"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            user = str(row.get(cols.get("user", "User"), row.get(cols.get("username", "Username"), "unknown")))
            ip = str(row.get(cols.get("source_ip", "Source_IP"), row.get(cols.get("ip", "IP"), "127.0.0.1")))
            service = str(row.get(cols.get("service", "Service"), "Windows EventLog"))
            event = str(row.get(cols.get("event_type", "Event_Type"), row.get(cols.get("eventid", "EventID"), "Logon Attempt")))
            status = str(row.get(cols.get("status", "Status"), "INFO")).upper()
            raw = str(row.to_dict())

            records.append({
                "timestamp": ts,
                "log_type": "Windows CSV",
                "user": user,
                "source_ip": ip,
                "service": service,
                "event_type": event,
                "status": status,
                "raw_message": raw
            })

        return pd.DataFrame(records)

    def _format_timestamp(self, ts_str, year):
        try:
            dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
