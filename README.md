# ReconLite

ReconLite is a cross-platform passive subdomain reconnaissance tool for Windows, Linux, and macOS. It gathers subdomains from public passive sources, resolves IPv4 addresses, optionally probes HTTP/HTTPS availability, and exports text or JSON reports.

## Features

- Passive subdomain discovery from multiple providers
- IPv4 DNS resolution
- HTTP/HTTPS availability checking
- TXT and JSON report output
- Support for multiple target domains
- API-key status checking
- Windows, Linux, and macOS support

## Requirements

- Python 3.8 or newer
- `requests`

## Installation

```bash
git clone https://github.com/vinayakgehlot05-gif/Reconlite.git
cd ReconLite
python -m pip install -r requirements.txt
apt install -y python3-requests
```

On Windows, you can use `py` instead of `python`:

```powershell
py -m pip install -r requirements.txt
```

## Usage

Show command help:

```bash
python reconlite.py -h
```

Scan one domain:

```bash
python reconlite.py -d example.com
```

Scan multiple domains:

```bash
python reconlite.py -d example.com example.org
```

Use specific discovery sources:

```bash
python reconlite.py -d example.com --sources crtsh,hackertarget,certspotter
```

Read domains from a file:

```bash
python reconlite.py -dL domains.txt
```

Display only resolved IPv4 addresses:

```bash
python reconlite.py -d example.com -ip
```

Skip HTTP/HTTPS probing:

```bash
python reconlite.py -d example.com --no-probe
```

Save results:

```bash
python reconlite.py -d example.com -o results.txt --json results.json
```

Set the worker count:

```bash
python reconlite.py -d example.com -t 20
```

## API Keys

Some providers require API keys. Set the environment variable for the provider before running ReconLite:

| Provider | Environment variable |
|---|---|
| GitHub | `GITHUB_TOKEN` |
| Shodan | `SHODAN_API_KEY` |
| Chaos/PDCP | `PDCP_API_KEY` |
| VirusTotal | `VT_API_KEY` |
| OTX | `OTX_API_KEY` |
| SecurityTrails | `SECURITYTRAILS_API_KEY` |
| urlscan.io | `URLSCAN_API_KEY` |

PowerShell example:

```powershell
$env:GITHUB_TOKEN = "your-token"
```

Linux/macOS example:

```bash
export GITHUB_TOKEN="your-token"
```

Check which variables are configured:

```bash
python reconlite.py --check-keys
```

## Discovery Sources

- crt.sh
- HackerTarget
- CertSpotter
- GitHub Code Search
- Shodan
- Chaos
- VirusTotal
- AlienVault OTX
- SecurityTrails
- urlscan.io

## Security and Responsible Use

Use ReconLite only on domains and systems you own or are authorized to test. Passive providers may have rate limits and usage terms. Store API keys in environment variables and never commit them to the repository.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## Windows Command Prompt (CMD)

Open **Command Prompt** in the project folder:

```bat
cd /d D:\ReconLite
py -m pip install -r requirements.txt
py reconlite.py -h
```

Scan a domain:

```bat
py reconlite.py -d example.com
```

Set a temporary API key:

```bat
set GITHUB_TOKEN=your-token
py reconlite.py --check-keys
```

## Windows PowerShell

Open **PowerShell** in the project folder:

```powershell
cd D:\ReconLite
py -m pip install -r requirements.txt
py .\reconlite.py -h
```

Scan a domain:

```powershell
py .\reconlite.py -d example.com
```

Set a temporary API key:

```powershell
$env:GITHUB_TOKEN = "your-token"
py .\reconlite.py --check-keys
```

## macOS Terminal

Open **Terminal** and run:

```bash
cd /path/to/ReconLite
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python reconlite.py -h
```

Scan a domain:

```bash
python reconlite.py -d example.com
```

Set a temporary API key:

```bash
export GITHUB_TOKEN="your-token"
python reconlite.py --check-keys
```
<img width="1133" height="593" alt="recon" src="https://github.com/user-attachments/assets/40867ba6-1ea6-4b9c-81d0-9bf63c968c4f" />
