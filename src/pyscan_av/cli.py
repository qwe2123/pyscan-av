"""Command-line interface for PyScan-AV."""

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from pyscan_av.quarantine import Quarantine
from pyscan_av.scanner import ScanResult, ThreatLevel, collect_files, scan_file
from pyscan_av.virustotal import VirusTotalClient, VTConfig
from pyscan_av.yara_scanner import YaraScanner

console = Console()


@click.group()
@click.version_option(package_name="pyscan-av")
def main() -> None:
    """PyScan-AV: Antivirus scanner with VirusTotal and YARA support."""


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option("--vt-key", envvar="VIRUSTOTAL_API_KEY", help="VirusTotal API key")
@click.option("--yara-rules", type=click.Path(exists=True), help="Path to YARA rules")
@click.option("--recursive/--no-recursive", default=True, help="Scan directories recursively")
@click.option("--max-size", default=100.0, help="Max file size in MB to scan")
@click.option(
    "--action",
    type=click.Choice(["report", "quarantine", "delete"]),
    default="report",
    help="Action on detected threats",
)
def scan(
    target: str,
    vt_key: str | None,
    yara_rules: str | None,
    recursive: bool,
    max_size: float,
    action: str,
) -> None:
    """Scan files or directories for threats."""
    target_path = Path(target)

    console.print(f"[bold blue]Scanning:[/] {target_path}")
    console.print()

    files = collect_files(target_path, recursive=recursive, max_size_mb=max_size)
    if not files:
        console.print("[yellow]No files found to scan.[/]")
        return

    console.print(f"[dim]Found {len(files)} file(s) to scan[/]")

    # Initialize scanners
    vt_client: VirusTotalClient | None = None
    yara_scanner: YaraScanner | None = None

    if vt_key:
        vt_client = VirusTotalClient(VTConfig(api_key=vt_key))
        console.print("[green]VirusTotal:[/] enabled")
    else:
        console.print("[yellow]VirusTotal:[/] disabled (no API key)")

    try:
        rules_path = Path(yara_rules) if yara_rules else None
        yara_scanner = YaraScanner(rules_path)
        if yara_scanner.has_rules:
            console.print("[green]YARA:[/] enabled")
        else:
            console.print("[yellow]YARA:[/] no rules loaded")
            yara_scanner = None
    except RuntimeError as e:
        console.print(f"[yellow]YARA:[/] {e}")
        yara_scanner = None

    console.print()

    results: list[ScanResult] = []
    threats: list[ScanResult] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(files))

        for file_path in files:
            progress.update(task, description=f"Scanning: {file_path.name}")

            try:
                result = scan_file(file_path)
            except (PermissionError, OSError):
                progress.advance(task)
                continue

            if yara_scanner:
                result = yara_scanner.enrich_result(result)

            if vt_client:
                result = vt_client.enrich_result(result)

            if result.threat_level == ThreatLevel.UNKNOWN:
                result.threat_level = ThreatLevel.CLEAN

            results.append(result)
            if result.is_threat:
                threats.append(result)

            progress.advance(task)

    if vt_client:
        vt_client.close()

    _print_results(results, threats)

    if threats and action != "report":
        _handle_threats(threats, action)


def _print_results(results: list[ScanResult], threats: list[ScanResult]) -> None:
    """Print scan results as a table."""
    console.print()

    clean_count = sum(1 for r in results if r.threat_level == ThreatLevel.CLEAN)
    suspicious_count = sum(1 for r in results if r.threat_level == ThreatLevel.SUSPICIOUS)
    malicious_count = sum(1 for r in results if r.threat_level == ThreatLevel.MALICIOUS)

    table = Table(title="Scan Summary")
    table.add_column("Status", style="bold")
    table.add_column("Count", justify="right")

    table.add_row("[green]Clean[/]", str(clean_count))
    table.add_row("[yellow]Suspicious[/]", str(suspicious_count))
    table.add_row("[red]Malicious[/]", str(malicious_count))
    table.add_row("[bold]Total[/]", str(len(results)))

    console.print(table)

    if threats:
        console.print()
        threat_table = Table(title="Detected Threats")
        threat_table.add_column("File", style="bold")
        threat_table.add_column("Level")
        threat_table.add_column("Detections")

        for result in threats:
            level_style = "red" if result.threat_level == ThreatLevel.MALICIOUS else "yellow"
            threat_table.add_row(
                str(result.file_path),
                f"[{level_style}]{result.threat_level.value}[/]",
                "\n".join(result.detections) if result.detections else "—",
            )

        console.print(threat_table)


def _handle_threats(threats: list[ScanResult], action: str) -> None:
    """Handle detected threats with specified action."""
    console.print()

    if action == "quarantine":
        quarantine = Quarantine()
        for result in threats:
            try:
                dest = quarantine.quarantine_file(
                    result.file_path,
                    reason="; ".join(result.detections),
                )
                console.print(
                    f"[yellow]Quarantined:[/] {result.file_path} -> {dest}"
                )
            except (PermissionError, OSError) as e:
                console.print(f"[red]Failed to quarantine:[/] {result.file_path}: {e}")

    elif action == "delete":
        if not click.confirm("Are you sure you want to DELETE detected threats?"):
            console.print("[dim]Deletion cancelled.[/]")
            return

        quarantine = Quarantine()
        for result in threats:
            if quarantine.delete_file(result.file_path):
                console.print(f"[red]Deleted:[/] {result.file_path}")
            else:
                console.print(f"[red]Failed to delete:[/] {result.file_path}")


@main.command()
def quarantine_list() -> None:
    """List quarantined files."""
    quarantine = Quarantine()
    items = quarantine.list_quarantined()

    if not items:
        console.print("[dim]No quarantined files.[/]")
        return

    table = Table(title="Quarantined Files")
    table.add_column("Name", style="bold")
    table.add_column("Original Path")
    table.add_column("Reason")

    for item in items:
        table.add_row(
            item["quarantine_name"],
            item["original_path"],
            item.get("reason", "—"),
        )

    console.print(table)


@main.command()
@click.argument("name")
def quarantine_restore(name: str) -> None:
    """Restore a file from quarantine."""
    quarantine = Quarantine()
    restored = quarantine.restore_file(name)

    if restored:
        console.print(f"[green]Restored:[/] {restored}")
    else:
        console.print(f"[red]Failed to restore:[/] {name}")
        sys.exit(1)


@main.command()
def quarantine_clear() -> None:
    """Delete all quarantined files permanently."""
    if not click.confirm("Delete ALL quarantined files permanently?"):
        console.print("[dim]Cancelled.[/]")
        return

    quarantine = Quarantine()
    count = quarantine.clear()
    console.print(f"[red]Deleted {count} quarantined file(s).[/]")


if __name__ == "__main__":
    main()
