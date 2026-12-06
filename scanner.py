#!/usr/bin/env python3
import csv
import os
import shlex
import sys
import threading
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from getpass import getpass

from falconpy import QuickScanPro
from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

MAX_FILE_SIZE_BYTES = 256 * 1024 * 1024  # 256 MB
# Each upload holds the file plus the multipart request body in memory (~2x file size).
MAX_UPLOAD_BYTES_IN_FLIGHT = 512 * 1024 * 1024
POLL_INTERVAL_SECONDS = 3
RATE_LIMIT_BACKOFF_SECONDS = 10
POLL_TIMEOUT_SECONDS = 120
# QSP does not document its failure statuses; these are the plausible terminal ones.
# Statuses this tool sets itself; any other verdict value comes from Quick Scan Pro.
TOOL_STATUSES = {"ERROR", "TIMEOUT", "SKIPPED", "CANCELLED", "NO VERDICT"}
FAILED_SCAN_STATUSES = {"failed", "failure", "error", "canceled", "cancelled", "aborted", "timeout", "timed_out"}

console = Console()


def normalize_folder(raw: str) -> str:
    """Accept paths pasted or drag-and-dropped into a terminal (quoted, backslash-escaped, ~)."""
    path = raw.strip()
    if os.name == "nt":
        path = path.strip('"')
    else:
        try:
            parts = shlex.split(path)
        except ValueError:
            parts = []
        if len(parts) == 1:
            path = parts[0]
    path = os.path.expandvars(os.path.expanduser(path))
    return os.path.normpath(path) if path else path


def prompt_inputs() -> dict:
    console.print("\n[bold cyan]ByteRay QuickScan Pro Utility[/bold cyan]")
    console.print("[dim]Folder scanner for CrowdStrike Falcon QuickScan Pro, made by ByteRay GmbH.\n"
                  "Not an official CrowdStrike product.[/dim]\n")
    client_id = input("CrowdStrike Client ID: ").strip()
    client_secret = getpass("CrowdStrike Client Secret: ").strip()
    while True:
        folder = normalize_folder(input("Folder path to scan: "))
        if folder and os.path.isdir(folder):
            break
        console.print(f"[red]Error:[/red] '{escape(folder)}' is not a valid directory.")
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


def connect(client_id: str, client_secret: str) -> QuickScanPro | None:
    console.print("\nAuthenticating with CrowdStrike…")
    try:
        falcon = QuickScanPro(client_id=client_id, client_secret=client_secret)
    except Exception as exc:
        console.print(f"[red]Authentication failed:[/red] {escape(str(exc))}")
        return None
    if not falcon.authenticated():
        reason = falcon.token_fail_reason or f"HTTP {falcon.token_status}"
        console.print(f"[red]Authentication failed:[/red] {escape(str(reason))}")
        return None
    return falcon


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


class UploadBudget:
    """Caps the bytes of concurrently uploading files; a file larger than the cap still uploads, alone."""

    def __init__(self, limit: int):
        self.limit = limit
        self.in_use = 0
        self.cond = threading.Condition()

    def acquire(self, size: int, stop_event: threading.Event) -> bool:
        with self.cond:
            while self.in_use and self.in_use + size > self.limit:
                if stop_event.is_set():
                    return False
                self.cond.wait(0.5)
            self.in_use += size
            return True

    def release(self, size: int) -> None:
        with self.cond:
            self.in_use -= size
            self.cond.notify_all()


def new_result(file_path: str, verdict: str = "ERROR", reason: str = "") -> dict:
    return {
        "file_path": file_path,
        "sha256": "",
        "verdict": verdict,
        "verdict_reason": reason,
        "scan_id": "",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def error_message(resp: dict) -> str:
    errors = (resp.get("body") or {}).get("errors") or []
    if not errors:
        return ""
    err = errors[0]
    return str(err["message"]) if isinstance(err, dict) and err.get("message") else str(err)


def api_error(resp: dict) -> str:
    message = error_message(resp)
    return f"HTTP {resp['status_code']}: {message}" if message else f"HTTP {resp['status_code']}"


def scan_file(falcon: QuickScanPro, file_path: str, stop_event: threading.Event, budget: UploadBudget) -> dict:
    result = new_result(file_path)

    try:
        size = os.path.getsize(file_path)
        if size == 0:
            result["verdict"] = "SKIPPED"
            result["verdict_reason"] = "Empty file"
            return result
        if size > MAX_FILE_SIZE_BYTES:
            result["verdict"] = "SKIPPED"
            result["verdict_reason"] = "File exceeds 256 MB limit"
            return result
        if stop_event.is_set() or not budget.acquire(size, stop_event):
            result["verdict"] = "CANCELLED"
            return result

        try:
            with open(file_path, "rb") as fh:
                file_bytes = fh.read()
            upload_resp = falcon.upload_file(file=file_bytes, file_name=os.path.basename(file_path))
        finally:
            # Free the file contents now rather than holding them while polling for the result.
            file_bytes = None
            budget.release(size)
        if upload_resp["status_code"] not in (200, 201):
            result["verdict_reason"] = f"Upload failed: {api_error(upload_resp)}"
            return result

        sha256 = upload_resp["body"]["resources"][0]["sha256"]
        result["sha256"] = sha256

        scan_resp = falcon.launch_scan(sha256=sha256)
        if scan_resp["status_code"] not in (200, 201):
            result["verdict_reason"] = f"Scan launch failed: {api_error(scan_resp)}"
            return result

        scan_id = scan_resp["body"]["resources"][0]["id"]
        result["scan_id"] = scan_id

        elapsed = 0
        last_status = "unknown"
        while elapsed < POLL_TIMEOUT_SECONDS:
            res_resp = falcon.get_scan_result(ids=scan_id)
            status_code = res_resp["status_code"]
            delay = POLL_INTERVAL_SECONDS

            if status_code == 200:
                resources = (res_resp.get("body") or {}).get("resources") or []
                if resources:
                    resource = resources[0]
                    scan_info = resource.get("scan") or {}
                    last_status = str(scan_info.get("status") or resource.get("status") or "unknown").lower()
                    if last_status == "done":
                        scan_result = resource.get("result") or {}
                        result["verdict"] = str(scan_result.get("verdict") or "NO VERDICT")
                        result["verdict_reason"] = scan_result.get("verdict_reason", "")
                        return result
                    if last_status in FAILED_SCAN_STATUSES:
                        detail = error_message(res_resp)
                        result["verdict_reason"] = f"Scan {last_status}" + (f": {detail}" if detail else "")
                        return result
            elif status_code == 429:
                delay = RATE_LIMIT_BACKOFF_SECONDS
            elif status_code != 404 and status_code < 500:
                # 404 can mean the result isn't available yet; 5xx is transient. Anything else won't recover.
                result["verdict_reason"] = f"Fetching scan result failed: {api_error(res_resp)}"
                return result

            if stop_event.wait(delay):
                result["verdict"] = "CANCELLED"
                result["verdict_reason"] = "Interrupted while waiting for scan result"
                return result
            elapsed += delay

        result["verdict"] = "TIMEOUT"
        result["verdict_reason"] = f"Scan still '{last_status}' after {POLL_TIMEOUT_SECONDS}s"

    except Exception as exc:
        result["verdict_reason"] = str(exc)

    return result


def verdict_style(verdict: str) -> str:
    # Colours are a best-effort hint; the verdict text itself is always shown exactly as QSP returned it.
    if verdict in TOOL_STATUSES:
        return "dim"
    v = verdict.lower()
    if "malicious" in v:
        return "bold red"
    if "suspicious" in v:
        return "yellow"
    if v in ("clean", "no threats found"):
        return "green"
    return ""


def print_results_table(results: list[dict]) -> None:
    table = Table(title="Scan Results", show_lines=True)
    table.add_column("File", overflow="fold", max_width=60)
    table.add_column("SHA256", width=16)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Reason", overflow="fold")

    for r in results:
        sha_short = r["sha256"][:12] + "…" if r["sha256"] else "—"
        style = verdict_style(r["verdict"])
        table.add_row(
            escape(r["file_path"]), sha_short, escape(r["verdict"]), escape(str(r["verdict_reason"])), style=style
        )

    console.print()
    console.print(table)


def print_summary(results: list[dict]) -> None:
    verdicts = Counter(r["verdict"] for r in results if r["verdict"] not in TOOL_STATUSES)
    statuses = Counter(r["verdict"] for r in results if r["verdict"] in TOOL_STATUSES)

    def fmt(counts: Counter) -> str:
        parts = []
        for name, count in counts.most_common():
            style = verdict_style(name)
            label = f"{escape(name)}: {count}"
            parts.append(f"[{style}]{label}[/{style}]" if style else label)
        return " | ".join(parts)

    console.print(f"\n[bold]Summary:[/bold] {len(results)} file(s)")
    if verdicts:
        console.print(f"  Quick Scan Pro verdicts: {fmt(verdicts)}")
    if statuses:
        console.print(f"  Not scanned:             {fmt(statuses)}")


def write_csv(results: list[dict]) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = os.path.abspath(f"scan_results_{timestamp}.csv")
    fieldnames = ["file_path", "sha256", "verdict", "verdict_reason", "scan_id", "timestamp"]
    with open(filename, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def run_scans(falcon: QuickScanPro, files: list[str], workers: int) -> tuple[list[dict], bool]:
    results: list[dict] = []
    stop_event = threading.Event()
    budget = UploadBudget(MAX_UPLOAD_BYTES_IN_FLIGHT)
    interrupted = False

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning files…", total=len(files))
        executor = ThreadPoolExecutor(max_workers=workers)
        futures = {executor.submit(scan_file, falcon, f, stop_event, budget): f for f in files}
        pending = set(futures)
        try:
            # Timed waits keep Ctrl+C responsive (an untimed wait can't be interrupted on Windows).
            while pending:
                done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                for future in done:
                    try:
                        results.append(future.result())
                    except Exception as exc:
                        results.append(new_result(futures[future], reason=str(exc)))
                    progress.advance(task)
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
            progress.update(task, description="Stopping…")
        finally:
            executor.shutdown(wait=not interrupted, cancel_futures=True)

    if interrupted:
        finished = {r["file_path"] for r in results}
        results.extend(new_result(f, "CANCELLED", "Scan interrupted") for f in files if f not in finished)

    return results, interrupted


def main() -> None:
    cfg = prompt_inputs()

    falcon = connect(cfg["client_id"], cfg["client_secret"])
    if falcon is None:
        return

    console.print(f"\nDiscovering files in [bold]{escape(cfg['folder'])}[/bold]…")
    files = collect_files(cfg["folder"], cfg["recursive"])

    if not files:
        console.print("[yellow]No files found.[/yellow]")
        return

    console.print(f"Found [bold]{len(files)}[/bold] file(s).")
    confirm = input("Proceed with scan? [y/N]: ").strip().lower()
    if confirm != "y":
        console.print("Scan cancelled.")
        return

    results, interrupted = run_scans(falcon, files, cfg["workers"])
    if interrupted:
        console.print("\n[yellow]Scan interrupted — saving results collected so far.[/yellow]")

    results.sort(key=lambda r: r["file_path"])

    print_results_table(results)
    print_summary(results)

    csv_path = write_csv(results)
    console.print(f"\nResults saved to [bold]{escape(csv_path)}[/bold]\n")


def launched_without_shell() -> bool:
    """True when the Windows exe was double-clicked, so its console window would close on exit."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        count = ctypes.windll.kernel32.GetConsoleProcessList((ctypes.c_uint * 8)(), 8)
    except Exception:
        return False
    # A double-clicked program owns its console alone; the PyInstaller one-file bootloader adds one more process.
    return 0 < count <= (2 if getattr(sys, "frozen", False) else 1)


if __name__ == "__main__":
    exit_code = 0
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        console.print("\nCancelled.")
        exit_code = 130
    except Exception:
        console.print_exception()
        exit_code = 1
    finally:
        if launched_without_shell():
            try:
                input("\nPress Enter to exit…")
            except (EOFError, KeyboardInterrupt):
                pass
    sys.exit(exit_code)
