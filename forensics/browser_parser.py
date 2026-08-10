import sqlite3
import datetime
import os
import shutil
import tempfile
import json
import ipaddress
from urllib.parse import urlparse
from dataclasses import dataclass
from typing import List, Dict, Any, Optional

@dataclass
class BrowserArtifact:
    timestamp_utc: str
    url: str
    title: str
    visit_count: int
    typed_count: int
    artifact_type: str
    domain: str
    is_suspicious: bool
    suspicious_reason: Optional[str] = None
    download_path: Optional[str] = None
    file_size_bytes: Optional[int] = None

class BrowserForensicsParser:
    SUSPICIOUS_KEYWORDS = [
        "pastebin", "anonfiles", "temp-mail", "mega.nz", "dropbox",
        "catbox", "gofile", "filetransfer", "ngrok", "duckdns",
        "torproject", "darkweb", "c2-server", "exfil", "payload",
        "cmd.exe", "powershell", "raw.githubusercontent"
    ]

    def __init__(self, db_filepath: str):
        self.db_filepath = db_filepath

    def parse(self) -> List[BrowserArtifact]:
        if not os.path.exists(self.db_filepath):
            raise FileNotFoundError(f"Browser database not found: {self.db_filepath}")

        if self.db_filepath.endswith(".json"):
            return self._parse_json_export()

        artifacts: List[BrowserArtifact] = []

        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as tmp_file:
            tmp_db_path = tmp_file.name

        try:
            shutil.copy2(self.db_filepath, tmp_db_path)
            conn = sqlite3.connect(tmp_db_path)
            cursor = conn.cursor()

            try:
                cursor.execute("SELECT url, title, visit_count, typed_count, last_visit_time FROM urls")
                rows = cursor.fetchall()
                for row in rows:
                    url, title, v_count, t_count, webkit_time = row
                    dt_str = self._convert_webkit_time(webkit_time)
                    domain = self._extract_domain(url)
                    is_susp, reason = self._check_suspicious_domain(domain, url)

                    artifacts.append(BrowserArtifact(
                        timestamp_utc=dt_str,
                        url=url or "",
                        title=title or "",
                        visit_count=v_count or 0,
                        typed_count=t_count or 0,
                        artifact_type="VISIT",
                        domain=domain,
                        is_suspicious=is_susp,
                        suspicious_reason=reason
                    ))
            except sqlite3.OperationalError:
                pass

            try:
                cursor.execute("""
                    SELECT target_path, start_time, received_bytes, referrer, site_url 
                    FROM downloads
                """)
                rows = cursor.fetchall()
                for row in rows:
                    target_path, start_time, bytes_rec, referrer, site_url = row
                    dt_str = self._convert_webkit_time(start_time)
                    url = site_url or referrer or ""
                    domain = self._extract_domain(url)
                    is_susp, reason = self._check_suspicious_domain(domain, url)
                    if not is_susp and target_path and any(target_path.lower().endswith(ext) for ext in [".exe", ".bat", ".ps1", ".vbs", ".zip"]):
                        is_susp = True
                        reason = f"Executable/Script download artifact: {os.path.basename(target_path)}"

                    artifacts.append(BrowserArtifact(
                        timestamp_utc=dt_str,
                        url=url,
                        title=f"Download: {os.path.basename(target_path or '')}",
                        visit_count=1,
                        typed_count=0,
                        artifact_type="DOWNLOAD",
                        domain=domain,
                        is_suspicious=is_susp,
                        suspicious_reason=reason,
                        download_path=target_path,
                        file_size_bytes=bytes_rec
                    ))
            except sqlite3.OperationalError:
                pass

            try:
                cursor.execute("SELECT url, title, visit_count, typed, last_visit_date FROM moz_places")
                rows = cursor.fetchall()
                for row in rows:
                    url, title, v_count, typed, pr_time = row
                    dt_str = self._convert_firefox_time(pr_time)
                    domain = self._extract_domain(url)
                    is_susp, reason = self._check_suspicious_domain(domain, url)

                    artifacts.append(BrowserArtifact(
                        timestamp_utc=dt_str,
                        url=url or "",
                        title=title or "",
                        visit_count=v_count or 0,
                        typed_count=typed or 0,
                        artifact_type="VISIT",
                        domain=domain,
                        is_suspicious=is_susp,
                        suspicious_reason=reason
                    ))
            except sqlite3.OperationalError:
                pass

            conn.close()
        finally:
            if os.path.exists(tmp_db_path):
                os.remove(tmp_db_path)

        return artifacts

    def _parse_json_export(self) -> List[BrowserArtifact]:
        artifacts: List[BrowserArtifact] = []
        with open(self.db_filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            for item in data:
                url = item.get("url", "")
                domain = self._extract_domain(url)
                is_susp, reason = self._check_suspicious_domain(domain, url)
                if item.get("is_suspicious"):
                    is_susp = True
                    reason = item.get("suspicious_reason", reason)

                artifacts.append(BrowserArtifact(
                    timestamp_utc=item.get("timestamp_utc", "1970-01-01 00:00:00"),
                    url=url,
                    title=item.get("title", ""),
                    visit_count=item.get("visit_count", 1),
                    typed_count=item.get("typed_count", 0),
                    artifact_type=item.get("artifact_type", "VISIT"),
                    domain=domain,
                    is_suspicious=is_susp,
                    suspicious_reason=reason,
                    download_path=item.get("download_path"),
                    file_size_bytes=item.get("file_size_bytes")
                ))
        return artifacts

    @staticmethod
    def _convert_webkit_time(webkit_timestamp: Optional[int]) -> str:
        if not webkit_timestamp:
            return "N/A"
        try:
            epoch_start = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
            delta = datetime.timedelta(microseconds=webkit_timestamp)
            return (epoch_start + delta).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return "Invalid Date"

    @staticmethod
    def _convert_firefox_time(prtime: Optional[int]) -> str:
        if not prtime:
            return "N/A"
        try:
            dt = datetime.datetime.fromtimestamp(prtime / 1e6, tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return "Invalid Date"

    @staticmethod
    def _extract_domain(url: str) -> str:
        if not url:
            return ""
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc or parsed.path.split('/')[0]
            return netloc.split(':')[0]
        except Exception:
            return url.split('/')[0]

    def _check_suspicious_domain(self, domain: str, url: str) -> tuple[bool, Optional[str]]:
        url_lower = (url or "").lower()
        domain_lower = (domain or "").lower()

        try:
            ipaddress.ip_address(domain_lower)
            return True, f"Direct IP web connection detected: {domain}"
        except ValueError:
            pass

        for kw in self.SUSPICIOUS_KEYWORDS:
            if kw in domain_lower or kw in url_lower:
                return True, f"Suspicious exfiltration / host domain keyword matched: '{kw}'"

        return False, None
