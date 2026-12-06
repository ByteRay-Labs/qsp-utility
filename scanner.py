#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 ByteRay GmbH
import argparse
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
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.table import Table
from rich.text import Text

MAX_FILE_SIZE_BYTES = 256 * 1024 * 1024  # 256 MB
# Each upload holds the file plus the multipart request body in memory (~2x file size).
MAX_UPLOAD_BYTES_IN_FLIGHT = 512 * 1024 * 1024
POLL_INTERVAL_SECONDS = 3
RATE_LIMIT_BACKOFF_SECONDS = 10
# Quick Scan Pro scan modes and how long to wait for each before giving up on a result.
SCAN_MODES = {"fast": 120, "standard": 120, "deep": 300}
DEFAULT_SCAN_MODE = "standard"
# Rows of in-progress and queued files kept on screen below the finished ones.
MAX_LIVE_ROWS = 15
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="qsp-utility",
        description="ByteRay QuickScan Pro Utility: scan every file in a folder with CrowdStrike Falcon QuickScan Pro.",
        epilog="Anything not given as an option is asked for interactively.",
    )
    parser.add_argument("folder", nargs="?", help="folder to scan")
    parser.add_argument("-k", "--client-id", default=os.environ.get("FALCON_CLIENT_ID"),
                        help="CrowdStrike API client ID (or set FALCON_CLIENT_ID)")
    parser.add_argument("-s", "--client-secret", default=os.environ.get("FALCON_CLIENT_SECRET"),
                        help="CrowdStrike API client secret (or set FALCON_CLIENT_SECRET, which keeps it "
                             "out of your shell history)")
    parser.add_argument("-r", "--recursive", action="store_true", default=None, help="scan subfolders too")
    parser.add_argument("-w", "--workers", type=int, help="files processed in parallel (default: 5)")
    parser.add_argument("-m", "--scan-mode", choices=list(SCAN_MODES),
                        help="fast: ML and signatures, under 5 s per file. standard: adds heuristics, up to 30 s "
                             "(default). deep: adds static analysis and initial dynamic execution, up to 90 s.")
    parser.add_argument("-y", "--yes", action="store_true", help="start without asking for confirmation")
    args = parser.parse_args(argv)
    if args.workers is not None and args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.folder is not None:
        args.folder = normalize_folder(args.folder)
        if not os.path.isdir(args.folder):
            parser.error(f"'{args.folder}' is not a valid directory")
    return args


def prompt_inputs(args: argparse.Namespace) -> dict:
    """Ask for whatever was not given on the command line."""
    console.print("\n[bold cyan]ByteRay QuickScan Pro Utility[/bold cyan]")
    console.print("[dim]Folder scanner for CrowdStrike Falcon QuickScan Pro, made by ByteRay GmbH.[/dim]\n")
    client_id = args.client_id or input("CrowdStrike Client ID: ").strip()
    client_secret = args.client_secret or getpass("CrowdStrike Client Secret: ").strip()
    folder = args.folder
    while not folder:
        candidate = normalize_folder(input("Folder path to scan: "))
        if candidate and os.path.isdir(candidate):
            folder = candidate
        else:
            console.print(f"[red]Error:[/red] '{escape(candidate)}' is not a valid directory.")
    # With the folder given as an argument the run is scripted: use defaults instead of asking.
    scripted = args.folder is not None
    recursive = args.recursive
    if recursive is None:
        recursive = False if scripted else input("Scan subdirectories recursively? [y/N]: ").strip().lower() == "y"
    workers = args.workers
    if workers is None:
        workers_input = "" if scripted else input("Max parallel workers [5]: ").strip()
        workers = int(workers_input) if workers_input.isdigit() and int(workers_input) > 0 else 5
    scan_mode = args.scan_mode
    while scan_mode is None:
        if scripted:
            scan_mode = DEFAULT_SCAN_MODE
            break
        answer = input(f"Scan mode (fast/standard/deep) [{DEFAULT_SCAN_MODE}]: ").strip().lower()
        if not answer:
            scan_mode = DEFAULT_SCAN_MODE
        elif answer in SCAN_MODES:
            scan_mode = answer
        else:
            matches = [m for m in SCAN_MODES if m.startswith(answer)]
            if len(matches) == 1:
                scan_mode = matches[0]
            else:
                console.print("[red]Error:[/red] choose fast, standard or deep.")
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "folder": folder,
        "recursive": recursive,
        "workers": workers,
        "scan_mode": scan_mode,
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
        "scan_mode": "",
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


def scan_file(
    falcon: QuickScanPro,
    file_path: str,
    stop_event: threading.Event,
    budget: UploadBudget,
    scan_mode: str = DEFAULT_SCAN_MODE,
    on_status=lambda path, status: None,
) -> dict:
    """Upload one file, scan it and wait for the verdict. on_status reports "uploading" and "scanning"."""
    result = new_result(file_path)
    result["scan_mode"] = scan_mode
    timeout = SCAN_MODES[scan_mode]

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

        on_status(file_path, "uploading")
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

        on_status(file_path, "scanning")
        scan_resp = falcon.launch_scan(body={"resources": [{"sha256": sha256, "scan_mode": scan_mode}]})
        if scan_resp["status_code"] not in (200, 201):
            result["verdict_reason"] = f"Scan launch failed: {api_error(scan_resp)}"
            return result

        scan_id = scan_resp["body"]["resources"][0]["id"]
        result["scan_id"] = scan_id

        elapsed = 0
        last_status = "unknown"
        while elapsed < timeout:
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
        result["verdict_reason"] = f"Scan still '{last_status}' after {timeout}s"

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


def is_finding(verdict: str) -> bool:
    v = verdict.lower()
    return verdict not in TOOL_STATUSES and ("malicious" in v or "suspicious" in v)


def shorten_path(path: str, width: int) -> str:
    """Cut a long path from the left, so the file name at the end stays readable."""
    return path if len(path) <= width else "…" + path[-(width - 1):]


class ScanBoard:
    """Live view of a scan: finished files scroll up as fixed rows, running and queued files stay below."""

    STATUS_STYLES = {"queued": "dim", "uploading": "cyan", "scanning": "magenta"}

    def __init__(self, files: list[str], folder: str, scan_mode: str):
        self.files = files
        self.folder = folder
        self.scan_mode = scan_mode
        self.status = dict.fromkeys(files, "queued")
        self.done = 0
        self.lock = threading.Lock()
        width = max(console.width, 60)
        self.status_width = 15
        self.sha_width = 13
        # One column stays free: a line that fills the terminal exactly wraps on some consoles.
        rest = width - self.status_width - self.sha_width - 6 - 1
        self.file_width = max(24, int(rest * 0.55))
        self.reason_width = max(0, rest - self.file_width)

    def set_status(self, file_path: str, status: str) -> None:
        with self.lock:
            self.status[file_path] = status

    def _grid(self) -> Table:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(width=self.file_width, no_wrap=True)
        grid.add_column(width=self.sha_width, no_wrap=True)
        grid.add_column(width=self.status_width, no_wrap=True)
        if self.reason_width >= 10:
            grid.add_column(width=self.reason_width, no_wrap=True, overflow="ellipsis")
        return grid

    def _add(self, grid: Table, file_path: str, sha: str, status: str, reason: str, style: str) -> None:
        shown = shorten_path(os.path.relpath(file_path, self.folder), self.file_width)
        cells = [Text(shown), Text(sha), Text(status), Text(" ".join(str(reason).split()))]
        grid.add_row(*cells[: len(grid.columns)], style=style or None)

    def header(self) -> Table:
        grid = self._grid()
        cells = ["File", "SHA256", "Status", "Reason"]
        grid.add_row(*cells[: len(grid.columns)], style="bold")
        return grid

    def finished_row(self, result: dict) -> Table:
        """A permanent row for a file that has its verdict or failed."""
        with self.lock:
            self.status.pop(result["file_path"], None)
            self.done += 1
        grid = self._grid()
        sha = result["sha256"][:12] + "…" if result["sha256"] else "—"
        self._add(grid, result["file_path"], sha, result["verdict"], result["verdict_reason"],
                  verdict_style(result["verdict"]))
        return grid

    def __rich__(self) -> Group:
        """Files still in progress, running ones first, plus a progress line."""
        with self.lock:
            open_files = list(self.status.items())
            done = self.done
        active = [(f, st) for f, st in open_files if st != "queued"]
        queued = [(f, st) for f, st in open_files if st == "queued"]
        rows = max(3, min(MAX_LIVE_ROWS, console.height - 6))
        grid = self._grid()
        shown = (active + queued)[:rows]
        for file_path, status in shown:
            self._add(grid, file_path, "", status, "", self.STATUS_STYLES.get(status, ""))
        hidden = len(open_files) - len(shown)
        parts = [f"{done}/{len(self.files)} done", f"{len(active)} in progress", f"{len(queued)} queued",
                 f"mode: {self.scan_mode}", "Ctrl+C to stop"]
        footer = Text(" · ".join(parts), style="bold")
        more = [Text(f"… {hidden} more queued", style="dim")] if hidden > 0 else []
        return Group(grid, *more, Text(""), footer)


def print_findings_table(results: list[dict]) -> None:
    findings = [r for r in results if is_finding(r["verdict"])]
    console.print()
    if not findings:
        console.print("[green]No suspicious or malicious files found.[/green]")
        return
    # Malicious before suspicious, then by path.
    findings.sort(key=lambda r: ("malicious" not in r["verdict"].lower(), r["file_path"]))
    table = Table(title=f"Suspicious and malicious files ({len(findings)})", show_lines=True, title_justify="left")
    table.add_column("File", overflow="fold", max_width=60)
    table.add_column("SHA256", overflow="fold", min_width=16, max_width=64)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Reason", overflow="fold")
    for r in findings:
        table.add_row(
            escape(r["file_path"]), r["sha256"] or "—", escape(r["verdict"]), escape(str(r["verdict_reason"])),
            style=verdict_style(r["verdict"]),
        )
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
    fieldnames = ["file_path", "sha256", "verdict", "verdict_reason", "scan_id", "scan_mode", "timestamp"]
    with open(filename, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return filename


def run_scans(
    falcon: QuickScanPro, files: list[str], workers: int, scan_mode: str, folder: str
) -> tuple[list[dict], bool]:
    results: list[dict] = []
    stop_event = threading.Event()
    budget = UploadBudget(MAX_UPLOAD_BYTES_IN_FLIGHT)
    interrupted = False
    board = ScanBoard(files, folder, scan_mode)

    console.print()
    console.print(board.header())
    with Live(board, console=console, refresh_per_second=4, transient=True) as live:
        executor = ThreadPoolExecutor(max_workers=workers)
        futures = {
            executor.submit(scan_file, falcon, f, stop_event, budget, scan_mode, board.set_status): f for f in files
        }
        pending = set(futures)
        try:
            # Timed waits keep Ctrl+C responsive (an untimed wait can't be interrupted on Windows).
            while pending:
                done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                for future in done:
                    try:
                        result = future.result()
                    except Exception as exc:
                        result = new_result(futures[future], reason=str(exc))
                    results.append(result)
                    # Printed above the live area, so finished files stay in the scrollback.
                    live.console.print(board.finished_row(result))
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
        finally:
            executor.shutdown(wait=not interrupted, cancel_futures=True)

    if interrupted:
        finished = {r["file_path"] for r in results}
        results.extend(new_result(f, "CANCELLED", "Scan interrupted") for f in files if f not in finished)

    return results, interrupted


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    cfg = prompt_inputs(args)

    falcon = connect(cfg["client_id"], cfg["client_secret"])
    if falcon is None:
        return

    console.print(f"\nDiscovering files in [bold]{escape(cfg['folder'])}[/bold]…")
    files = collect_files(cfg["folder"], cfg["recursive"])

    if not files:
        console.print("[yellow]No files found.[/yellow]")
        return

    console.print(f"Found [bold]{len(files)}[/bold] file(s). Scan mode: [bold]{cfg['scan_mode']}[/bold].")
    console.print("[dim]Each scanned file counts against your monthly QuickScan Pro quota.[/dim]")
    if not args.yes:
        confirm = input("Proceed with scan? [y/N]: ").strip().lower()
        if confirm != "y":
            console.print("Scan cancelled.")
            return

    results, interrupted = run_scans(falcon, files, cfg["workers"], cfg["scan_mode"], cfg["folder"])
    if interrupted:
        console.print("\n[yellow]Scan interrupted — saving results collected so far.[/yellow]")

    results.sort(key=lambda r: r["file_path"])

    print_findings_table(results)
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
