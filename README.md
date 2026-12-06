# ByteRay QuickScan Pro Utility

A command-line tool by [ByteRay GmbH](https://www.byteray.com) that submits all files in a folder to [CrowdStrike Falcon QuickScan Pro](https://www.falconpy.io/Service-Collections/Quick-Scan-Pro.html) for malware analysis. Supports recursive scanning, parallel uploads, and outputs results to both the terminal and a CSV file.

> **Note:** This tool is developed and maintained by ByteRay GmbH. It is not a CrowdStrike product and is not supported by CrowdStrike. It uses the public CrowdStrike Falcon API and requires your own QuickScan Pro license.

## Features

- Interactive prompts for credentials and scan options
- Recursive or flat folder scanning
- Parallel file uploads (configurable worker count)
- Skips empty files and files over 256 MB
- Color-coded results table (clean / suspicious / malicious)
- CSV export with per-file verdicts

## Requirements

- A CrowdStrike API key with the `quick-scan-pro:read` and `quick-scan-pro:write` scopes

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

The tool will prompt for:
1. CrowdStrike Client ID
2. CrowdStrike Client Secret
3. Folder path to scan
4. Recursive scan? (`y`/`n`)
5. Max parallel workers (default: 5)

After confirming the file count, scanning begins. Results are printed as a table and saved to `scan_results_<timestamp>.csv` in the current directory.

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