from __future__ import annotations
from pathlib import Path
import json
import typer
from rich.console import Console
from rich.table import Table
from phishintent.core.schemas import ScanRequest
from phishintent.core.engine import scan

app = typer.Typer(help="PhishIntent Graph CLI")
console = Console()


@app.command()
def url(target: str, sandbox: bool = False, network: bool = True):
    """Scan a single suspicious URL."""
    result = scan(ScanRequest(input_type="url", content=target, enable_sandbox=sandbox, enable_network_enrichment=network))
    _print_result(result)


@app.command()
def email(path: Path, sandbox: bool = False, network: bool = True):
    """Scan an .eml file."""
    raw = path.read_text(encoding="utf-8", errors="ignore")
    result = scan(ScanRequest(input_type="email", content=raw, enable_sandbox=sandbox, enable_network_enrichment=network))
    _print_result(result)


@app.command()
def text(path: Path, sandbox: bool = False, network: bool = True):
    """Scan a text file containing email text or URLs."""
    raw = path.read_text(encoding="utf-8", errors="ignore")
    result = scan(ScanRequest(input_type="text", content=raw, enable_sandbox=sandbox, enable_network_enrichment=network))
    _print_result(result)


def _print_result(result):
    console.print(f"[bold]Scan ID:[/bold] {result.scan_id}")
    console.print(f"[bold]Verdict:[/bold] {result.verdict}")
    console.print(f"[bold]Risk Score:[/bold] {result.risk_score}/100")
    if result.detected_intentions:
        console.print(f"[bold]Intentions:[/bold] {', '.join(result.detected_intentions)}")
    table = Table(title="Top Findings")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Finding")
    table.add_column("Score")
    for f in sorted(result.findings, key=lambda x: x.score, reverse=True)[:10]:
        table.add_row(f.severity, f.category, f.title, str(f.score))
    console.print(table)
    console.print("[bold]Reports:[/bold]")
    for k, v in result.report_paths.items():
        console.print(f"- {k}: {v}")


if __name__ == "__main__":
    app()
