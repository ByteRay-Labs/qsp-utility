# ByteRay QuickScan Pro Utility

A command-line tool by [ByteRay GmbH](https://www.byteray.com) that submits all files in a folder to [CrowdStrike Falcon QuickScan Pro](https://www.falconpy.io/Service-Collections/Quick-Scan-Pro.html) for malware analysis. Supports recursive scanning, parallel uploads, and outputs results to both the terminal and a CSV file.

> **Note:** This tool is developed and maintained by ByteRay GmbH. It is not a CrowdStrike product and is not supported by CrowdStrike. It uses the public CrowdStrike Falcon API and requires your own QuickScan Pro license.

![QSP Utility demo — 10× speed](assets/demo.gif)

## Features

- Interactive prompts, or command-line options for scripted runs
- Three scan modes: fast, standard and deep
- Recursive or flat folder scanning
- Parallel file uploads (configurable worker count)
- Live status per file: queued, uploading, scanning, then the verdict
- A table of the suspicious and malicious files at the end
- Skips empty files and files over 256 MB
- CSV export with per-file verdicts

## Requirements

- A CrowdStrike API key with the `quick-scan-pro:read` and `quick-scan-pro:write` scopes
- A CrowdStrike QuickScan Pro license. Each scanned file counts against your monthly QuickScan Pro quota.

## Usage

### Pre-built binary (no Python required)

Download the binary for your platform from the [Releases](../../releases) page:

| Platform | File | Runs on |
|----------|------|---------|
| macOS | `qsp-utility-macos` | Apple Silicon (M1 and later) |
| Linux | `qsp-utility-linux` | x86_64, glibc 2.28+ (RHEL/Rocky/Alma 8+, Debian 10+, Ubuntu 20.04+) |
| Windows | `qsp-utility-windows.exe` | x64 |

Releases up to v1.1.0 ship the same binaries under the old name `falcon-scanner-*`.

**macOS / Linux:**
```bash
chmod +x qsp-utility-macos
./qsp-utility-macos
```

**Windows:**
```
qsp-utility-windows.exe
```

#### Verifying the download

Each release includes a `SHA256SUMS.txt`. Compare it with the hash of the file you downloaded:

```bash
# macOS
shasum -a 256 qsp-utility-macos
# Linux
sha256sum qsp-utility-linux
```
```powershell
# Windows (PowerShell)
Get-FileHash qsp-utility-windows.exe -Algorithm SHA256
```

If the endpoint is protected by CrowdStrike Falcon and the binary is blocked, this hash is what to allowlist (IOC Management → add the SHA256 with action *Allow*).

#### First-run warnings

The binaries are not code-signed, so the operating system warns before the first run. Verify the hash first (see above), then:

- **macOS** — *"Apple could not verify 'qsp-utility-macos' is free of malware"*: remove the quarantine flag and run it again:
  ```bash
  xattr -d com.apple.quarantine qsp-utility-macos
  ```
  Alternatively, click **Done**, then open **System Settings → Privacy & Security** and click **Open Anyway**.
- **Windows** — *"Windows protected your PC"* (SmartScreen): click **More info → Run anyway**.

### Run from source

```bash
pip install -r requirements.txt
python scanner.py
```

### Prompts and options

Started without options, the tool asks for:
1. CrowdStrike Client ID
2. CrowdStrike Client Secret
3. Folder path to scan
4. Recursive scan? (`y`/`n`)
5. Max parallel workers (default: 5)
6. Scan mode (default: standard)

Everything can also be given on the command line. Anything left out is asked for, except when the folder is given: then the remaining settings use their defaults.

```bash
export FALCON_CLIENT_ID=...
export FALCON_CLIENT_SECRET=...
./qsp-utility-macos /path/to/folder --recursive --scan-mode fast --workers 10 --yes
```

| Option | Meaning |
|--------|---------|
| `folder` | Folder to scan |
| `-k`, `--client-id` | API client ID (or environment variable `FALCON_CLIENT_ID`) |
| `-s`, `--client-secret` | API client secret (or `FALCON_CLIENT_SECRET`, which keeps it out of your shell history) |
| `-r`, `--recursive` | Scan subfolders too |
| `-w`, `--workers` | Files processed in parallel (default: 5) |
| `-m`, `--scan-mode` | `fast`, `standard` or `deep` (default: `standard`) |
| `-y`, `--yes` | Start without asking for confirmation |

### Scan modes

| Mode | What QuickScan Pro does | Time per file |
|------|-------------------------|---------------|
| `fast` | Machine learning detection and signature matching | under 5 seconds |
| `standard` | Adds heuristic analysis | up to 30 seconds |
| `deep` | Adds static analysis and initial dynamic execution | up to 90 seconds |

Use `fast` to triage large folders, and `deep` for files that need a closer look.

### Output

While the scan runs, each file shows its status: `queued`, `uploading`, `scanning`, and then its verdict with the reason. Finished files stay in the terminal's scrollback, so you can work with the first verdicts while the rest is still running.

After the scan, the tool prints a table of all suspicious and malicious files with their full SHA256, a summary by verdict, and saves every result to `scan_results_<timestamp>.csv` in the current directory.

## Building from source

**macOS / Linux:**
```bash
bash build.sh
# Output: dist/qsp-utility
```

**Windows:**
```
build.bat
# Output: dist\qsp-utility.exe
```

Requires Python 3.10+ and the packages in `requirements.txt` + `build-requirements.txt`.

## License

Copyright (C) 2026 ByteRay GmbH

QSP Utility is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3, as published by the Free Software Foundation. It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY. See [LICENSE](LICENSE) for the full text.

In short: you may use, modify and share the tool. If you distribute it or a modified version, you must keep the copyright notice and make your source code available under the same license.

The release binaries bundle [FalconPy](https://github.com/CrowdStrike/falconpy) (Unlicense) and [Rich](https://github.com/Textualize/rich) (MIT).
