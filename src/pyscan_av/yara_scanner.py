"""YARA rules-based local scanning."""

from pathlib import Path

try:
    import yara
except ImportError:
    yara = None  # type: ignore[assignment]

from pyscan_av.scanner import ScanResult, ThreatLevel

DEFAULT_RULES_DIR = Path(__file__).parent / "rules"


class YaraScanner:
    """Scanner using compiled YARA rules for local detection."""

    def __init__(self, rules_path: Path | None = None) -> None:
        if yara is None:
            raise RuntimeError(
                "yara-python is not installed. Install with: pip install yara-python"
            )

        self._rules_path = rules_path or DEFAULT_RULES_DIR
        self._rules: yara.Rules | None = None
        self._load_rules()

    def _load_rules(self) -> None:
        """Load YARA rules from the rules directory."""
        rule_files: dict[str, str] = {}

        if self._rules_path.is_file():
            rule_files["main"] = str(self._rules_path)
        elif self._rules_path.is_dir():
            for rule_file in self._rules_path.glob("*.yar"):
                rule_files[rule_file.stem] = str(rule_file)
            for rule_file in self._rules_path.glob("*.yara"):
                rule_files[rule_file.stem] = str(rule_file)

        if rule_files:
            self._rules = yara.compile(filepaths=rule_files)

    def scan_file(self, file_path: Path) -> list[str]:
        """Scan a file with YARA rules. Returns list of matching rule names."""
        if self._rules is None:
            return []

        try:
            matches = self._rules.match(str(file_path))
            return [match.rule for match in matches]
        except yara.Error:
            return []

    def enrich_result(self, result: ScanResult) -> ScanResult:
        """Enrich a ScanResult with YARA matches."""
        matches = self.scan_file(result.file_path)
        if matches:
            result.yara_matches = matches
            result.detections.extend(f"YARA: {rule}" for rule in matches)
            if result.threat_level == ThreatLevel.UNKNOWN:
                result.threat_level = ThreatLevel.SUSPICIOUS
            if len(matches) >= 3:
                result.threat_level = ThreatLevel.MALICIOUS

        elif result.threat_level == ThreatLevel.UNKNOWN:
            result.threat_level = ThreatLevel.CLEAN

        return result

    @property
    def has_rules(self) -> bool:
        return self._rules is not None
