"""VirusTotal API integration for hash-based file checking."""

import time
from dataclasses import dataclass

import requests

from pyscan_av.scanner import ScanResult, ThreatLevel

VT_API_URL = "https://www.virustotal.com/api/v3/files"

# Free API: 4 requests/minute
RATE_LIMIT_DELAY = 15.0


@dataclass
class VTConfig:
    """VirusTotal API configuration."""

    api_key: str
    rate_limit_delay: float = RATE_LIMIT_DELAY


class VirusTotalClient:
    """Client for querying VirusTotal API by file hash."""

    def __init__(self, config: VTConfig) -> None:
        self._config = config
        self._session = requests.Session()
        self._session.headers.update({
            "x-apikey": config.api_key,
            "Accept": "application/json",
        })
        self._last_request_time: float = 0.0

    def _rate_limit(self) -> None:
        """Enforce rate limiting between API calls."""
        elapsed = time.time() - self._last_request_time
        if elapsed < self._config.rate_limit_delay:
            time.sleep(self._config.rate_limit_delay - elapsed)

    def check_hash(self, sha256: str) -> dict | None:
        """Query VT for a file hash. Returns analysis stats or None if not found."""
        self._rate_limit()
        self._last_request_time = time.time()

        url = f"{VT_API_URL}/{sha256}"
        try:
            response = self._session.get(url, timeout=30)
        except requests.RequestException:
            return None

        if response.status_code == 404:
            return None
        if response.status_code == 429:
            time.sleep(60)
            return self.check_hash(sha256)
        if response.status_code != 200:
            return None

        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return stats

    def enrich_result(self, result: ScanResult) -> ScanResult:
        """Enrich a ScanResult with VirusTotal data."""
        stats = self.check_hash(result.sha256)
        if stats is None:
            return result

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)

        total = malicious + suspicious + undetected + harmless
        positives = malicious + suspicious

        result.vt_positives = positives
        result.vt_total = total

        if positives == 0:
            result.threat_level = ThreatLevel.CLEAN
        elif malicious >= 5:
            result.threat_level = ThreatLevel.MALICIOUS
            result.detections.append(f"VirusTotal: {positives}/{total} engines detected")
        else:
            result.threat_level = ThreatLevel.SUSPICIOUS
            result.detections.append(f"VirusTotal: {positives}/{total} engines detected")

        return result

    def close(self) -> None:
        self._session.close()
