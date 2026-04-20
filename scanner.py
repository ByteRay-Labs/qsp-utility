#!/usr/bin/env python3
import csv
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from getpass import getpass

from falconpy import QuickScanPro
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

MAX_FILE_SIZE_BYTES = 256 * 1024 * 1024  # 256 MB
POLL_INTERVAL_SECONDS = 3
POLL_TIMEOUT_SECONDS = 120

console = Console()


def prompt_inputs() -> dict:
    console.print("\n[bold cyan]CrowdStrike Quick Scan Pro — Folder Scanner[/bold cyan]\n")
    client_id = input("CrowdStrike Client ID: ").strip()
    client_secret = getpass("CrowdStrike Client Secret: ").strip()
    folder = input("Folder path to scan: ").strip().rstrip("/")
    recursive_input = input("Scan subdirectories recursively? [y/N]: ").strip().lower()
    recursive = recursive_input == "y"
    workers_input = input("Max parallel workers [5]: ").strip()
    workers = int(workers_input) if workers_input.isdigit() and int(workers_input) > 0 else 5
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "folder": folder,
        "recursive": recursive,
        "workers": workers,
    }


def collect_files(folder: str, recursive: bool) -> list[str]:
    files = []
    if recursive:
        for root, _, filenames in os.walk(folder):
            for name in filenames:
                path = os.path.join(root, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    files.append(path)
    else:
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if os.path.isfile(path) and not os.path.islink(path):
                files.append(path)
    return sorted(files)


def scan_file(falcon: QuickScanPro, file_path: str) -> dict:
    result = {
        "file_path": file_path,
        "sha256": "",
        "verdict": "ERROR",
        "verdict_reason": "",
        "scan_id": "",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    size = os.path.getsize(file_path)
    if size == 0:
        result["verdict"] = "SKIPPED"
        result["verdict_reason"] = "Empty file"
        return result
    if size > MAX_FILE_SIZE_BYTES:
        result["verdict"] = "SKIPPED"
        result["verdict_reason"] = "File exceeds 256 MB limit"
        return result

    try:
        with open(file_path, "rb") as fh:
            file_bytes = fh.read()

        upload_resp = falcon.upload_file(file=file_bytes, file_name=os.path.basename(file_path))
        if upload_resp["status_code"] not in (200, 201):
            errors = upload_resp.get("body", {}).get("errors", [])
            result["verdict_reason"] = str(errors[0]) if errors else f"HTTP {upload_resp['status_code']}"
            return result

        sha256 = upload_resp["body"]["resources"][0]["sha256"]
        result["sha256"] = sha256

        scan_resp = falcon.launch_scan(sha256=sha256)
        if scan_resp["status_code"] not in (200, 201):
            errors = scan_resp.get("body", {}).get("errors", [])
            result["verdict_reason"] = str(errors[0]) if errors else f"HTTP {scan_resp['status_code']}"
            return result

        scan_id = scan_resp["body"]["resources"][0]["id"]
        result["scan_id"] = scan_id

        deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            res_resp = falcon.get_scan_result(ids=scan_id)
            if res_resp["status_code"] == 200:
                resource = res_resp["body"]["resources"][0]
                if resource.get("scan", {}).get("status") == "done":
                    scan_result = resource.get("result", {})
                    result["verdict"] = scan_result.get("verdict", "UNKNOWN")
                    result["verdict_reason"] = scan_result.get("verdict_reason", "")
                    return result
            time.sleep(POLL_INTERVAL_SECONDS)

        result["verdict"] = "TIMEOUT"
        result["verdict_reason"] = "Scan did not complete within timeout"

    except Exception as exc:
        result["verdict_reason"] = str(exc)

    return result


def verdict_style(verdict: str) -> str:
    v = verdict.upper()
    if v in ("MALICIOUS",):
        return "bold red"
    if v in ("SUSPICIOUS",):
        return "yellow"
    if v in ("CLEAN", "NO THREATS FOUND"):
        return "green"
    return "dim"


def print_results_table(results: list[dict]) -> None:
    table = Table(title="Scan Results", show_lines=True)
    table.add_column("File", overflow="fold", max_width=60)
    table.add_column("SHA256", width=16)
    table.add_column("Verdict", width=14)
    table.add_column("Reason", overflow="fold")

    for r in results:
        sha_short = r["sha256"][:12] + "…" if r["sha256"] else "—"
        style = verdict_style(r["verdict"])
        table.add_row(r["file_path"], sha_short, r["verdict"], r["verdict_reason"], style=style)

    console.print()
    console.print(table)


def print_summary(results: list[dict]) -> None:
    totals: dict[str, int] = {}
    for r in results:
        key = r["verdict"].upper()
        totals[key] = totals.get(key, 0) + 1

    clean = totals.get("CLEAN", 0) + totals.get("NO THREATS FOUND", 0)
    malicious = totals.get("MALICIOUS", 0)
    suspicious = totals.get("SUSPICIOUS", 0)
    errors = totals.get("ERROR", 0) + totals.get("TIMEOUT", 0)
    skipped = totals.get("SKIPPED", 0)

    console.print(
        f"\n[bold]Summary:[/bold] Scanned: {len(results)} | "
        f"[green]Clean: {clean}[/green] | "
        f"[bold red]Malicious: {malicious}[/bold red] | "
        f"[yellow]Suspicious: {suspicious}[/yellow] | "
        f"[dim]Skipped: {skipped} | Errors: {errors}[/dim]"
    )


def write_csv(results: list[dict]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"scan_results_{timestamp}.csv"
    fieldnames = ["file_path", "sha256", "verdict", "verdict_reason", "scan_id", "timestamp"]
    with open(filename, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def main() -> None:
    cfg = prompt_inputs()

    if not os.path.isdir(cfg["folder"]):
        console.print(f"[red]Error:[/red] '{cfg['folder']}' is not a valid directory.")
        return

    console.print(f"\nDiscovering files in [bold]{cfg['folder']}[/bold]…")
    files = collect_files(cfg["folder"], cfg["recursive"])

    if not files:
        console.print("[yellow]No files found.[/yellow]")
        return

    console.print(f"Found [bold]{len(files)}[/bold] file(s).")
    confirm = input("Proceed with scan? [y/N]: ").strip().lower()
    if confirm != "y":
        console.print("Scan cancelled.")
        return

    falcon = QuickScanPro(client_id=cfg["client_id"], client_secret=cfg["client_secret"])

    results: list[dict] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning files…", total=len(files))

        with ThreadPoolExecutor(max_workers=cfg["workers"]) as executor:
            futures = {executor.submit(scan_file, falcon, f): f for f in files}
            for future in as_completed(futures):
                results.append(future.result())
                progress.advance(task)

    results.sort(key=lambda r: r["file_path"])

    print_results_table(results)
    print_summary(results)

    csv_path = write_csv(results)
    console.print(f"\nResults saved to [bold]{csv_path}[/bold]\n")


if __name__ == "__main__":
    main()
