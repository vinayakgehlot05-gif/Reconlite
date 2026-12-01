#!/usr/bin/env python3
"""ReconLite - Passive subdomain reconnaissance (Windows / Linux / macOS)."""

import argparse
import concurrent.futures
import json
import os
import re
import socket
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests

VERSION = "1.2.0"
TIMEOUT = 15

HEADERS = {
    "User-Agent": f"ReconLite/{VERSION}",
    "Accept": "application/json",
}

API_KEYS = {
    "github": "GITHUB_TOKEN",
    "shodan": "SHODAN_API_KEY",
    "chaos": "PDCP_API_KEY",
    "virustotal": "VT_API_KEY",
    "otx": "OTX_API_KEY",
    "securitytrails": "SECURITYTRAILS_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
}

ALL_SOURCES = [
    "crtsh", "hackertarget", "certspotter", "github", "shodan",
    "chaos", "virustotal", "otx", "securitytrails", "urlscan",
]


# --------------------------------------------------
# CROSS-PLATFORM CONSOLE SETUP
# --------------------------------------------------

class Color:
    RESET = BOLD = CYAN = BLUE = GREEN = YELLOW = WHITE = ""


def setup_console():
    """Prepare UTF-8 output and ANSI colors on Windows and Linux.

    Returns (color_enabled, unicode_ok).
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    color = sys.stdout.isatty() and not os.getenv("NO_COLOR")

    if os.name == "nt" and color:
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()

            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                if not kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    color = False
            else:
                color = False
        except Exception:
            color = False

    if color:
        Color.RESET = "\033[0m"
        Color.BOLD = "\033[1m"
        Color.CYAN = "\033[96m"
        Color.BLUE = "\033[94m"
        Color.GREEN = "\033[92m"
        Color.YELLOW = "\033[93m"
        Color.WHITE = "\033[97m"

    # Windows Terminal and the VS Code terminal handle Unicode well;
    # legacy conhost may not, so use plain ASCII there.
    unicode_ok = (
        os.name != "nt"
        or bool(os.getenv("WT_SESSION"))
        or os.getenv("TERM_PROGRAM") == "vscode"
    )

    return color, unicode_ok


# --------------------------------------------------
# BANNER
# --------------------------------------------------

def print_banner(unicode_ok):
    c = Color

    logo = r"""
 ____  _____ ____ ___  _   _ _     ___ _____ _____
|  _ \| ____/ ___/ _ \| \ | | |   |_ _|_   _| ____|
| |_) |  _|| |  | | | |  \| | |    | |  | | |  _|
|  _ <| |__| |__| |_| | |\  | |___ | |  | | | |___
|_| \_\_____\____\___/|_| \_|_____|___| |_| |_____|
"""

    width = min(shutil.get_terminal_size((80, 24)).columns, 80)
    line = ("═" if unicode_ok else "=") * width

    print()
    print(c.CYAN + c.BOLD + logo + c.RESET)
    print(c.BLUE + line + c.RESET)
    print(c.GREEN + c.BOLD + "             R E C O N L I T E" + c.RESET)
    print(c.CYAN + "       PASSIVE RECONNAISSANCE FRAMEWORK" + c.RESET)
    print(c.BLUE + line + c.RESET)
    print()
    print(c.WHITE + f"  Version       : {VERSION}" + c.RESET)
    print(c.GREEN + "  Intelligence  : Multi-source OSINT" + c.RESET)
    print(c.CYAN + "  Discovery     : Subdomains & DNS" + c.RESET)
    print(c.CYAN + "  API Engine    : External Intelligence" + c.RESET)
    print()
    print(c.YELLOW + "  [!] Use only on authorized targets." + c.RESET)
    print(c.GREEN + "  [+] ReconLite engine initialized." + c.RESET)
    print()


# --------------------------------------------------
# COMMON FUNCTIONS
# --------------------------------------------------

def request_json(url, params=None, headers=None):
    response = requests.get(
        url,
        params=params,
        headers=headers or HEADERS,
        timeout=TIMEOUT,
    )
    response.raise_for_status()
    return response.json()


def normalize_domain(value):
    value = value.strip().lower()

    if "://" in value:
        value = urlparse(value).hostname or ""

    value = value.split("/")[0].split(":")[0].rstrip(".")

    if value.startswith("*."):
        value = value[2:]

    return value.encode("idna").decode("ascii")


def in_scope(host, domain):
    host = host.lower().strip().rstrip(".")
    return host == domain or host.endswith("." + domain)


def clean_host(value, domain):
    if not isinstance(value, str):
        return None

    host = value.strip().lower().rstrip(".")

    if host.startswith("*."):
        host = host[2:]

    if not host or "://" in host or "/" in host:
        return None

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    return host if in_scope(host, domain) else None


def extract_hosts(text, domain):
    pattern = r"(?i)(?:[a-z0-9_*][-a-z0-9_*]*\.)+" + re.escape(domain)

    found = set()
    for match in re.findall(pattern, text or ""):
        host = clean_host(match, domain)
        if host:
            found.add(host)

    return found


# --------------------------------------------------
# PASSIVE DISCOVERY PROVIDERS
# --------------------------------------------------

def fetch_crtsh(domain):
    data = request_json(
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
    )

    hosts = set()
    for item in data:
        for name in item.get("name_value", "").splitlines():
            host = clean_host(name, domain)
            if host:
                hosts.add(host)
    return hosts


def fetch_hackertarget(domain):
    response = requests.get(
        "https://api.hackertarget.com/hostsearch/",
        params={"q": domain},
        headers=HEADERS,
        timeout=TIMEOUT,
    )
    response.raise_for_status()

    if response.text.lower().startswith(("error", "api count")):
        raise RuntimeError(response.text.strip())

    hosts = set()
    for line in response.text.splitlines():
        parts = line.split(",")
        if parts:
            host = clean_host(parts[0], domain)
            if host:
                hosts.add(host)
    return hosts


def fetch_certspotter(domain):
    data = request_json(
        "https://api.certspotter.com/v1/issuances",
        params={
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        },
    )

    hosts = set()
    for item in data:
        for name in item.get("dns_names", []):
            host = clean_host(name, domain)
            if host:
                hosts.add(host)
    return hosts


def fetch_github(domain):
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("GITHUB_TOKEN is not configured")

    data = request_json(
        "https://api.github.com/search/code",
        params={"q": f'"{domain}" in:file', "per_page": 100},
        headers={
            **HEADERS,
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.text-match+json",
        },
    )

    hosts = set()
    for item in data.get("items", []):
        for match in item.get("text_matches", []):
            hosts.update(extract_hosts(match.get("fragment", ""), domain))
        hosts.update(extract_hosts(item.get("path", ""), domain))
    return hosts


def fetch_shodan(domain):
    key = os.getenv("SHODAN_API_KEY")
    if not key:
        raise RuntimeError("SHODAN_API_KEY is not configured")

    data = request_json(
        f"https://api.shodan.io/dns/domain/{domain}",
        params={"key": key},
    )

    hosts = set()
    for subdomain in data.get("subdomains", []):
        host = clean_host(f"{subdomain}.{domain}", domain)
        if host:
            hosts.add(host)

    for record in data.get("data", []):
        value = record.get("subdomain", "")
        if value:
            host = clean_host(f"{value}.{domain}", domain)
            if host:
                hosts.add(host)
    return hosts


def fetch_chaos(domain):
    key = os.getenv("PDCP_API_KEY")
    if not key:
        raise RuntimeError("PDCP_API_KEY is not configured")

    data = request_json(
        f"https://dns.projectdiscovery.io/dns/{domain}/subdomains",
        headers={**HEADERS, "Authorization": key},
    )

    hosts = set()
    for subdomain in data.get("subdomains", []):
        host = clean_host(subdomain, domain)
        if host:
            hosts.add(host)
    return hosts


def fetch_virustotal(domain):
    key = os.getenv("VT_API_KEY")
    if not key:
        raise RuntimeError("VT_API_KEY is not configured")

    url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
    headers = {**HEADERS, "x-apikey": key}

    hosts = set()
    for _ in range(5):
        if not url:
            break

        data = request_json(url, headers=headers)

        for item in data.get("data", []):
            host = clean_host(item.get("id", ""), domain)
            if host:
                hosts.add(host)

        url = data.get("links", {}).get("next")
    return hosts


def fetch_otx(domain):
    key = os.getenv("OTX_API_KEY")
    headers = dict(HEADERS)
    if key:
        headers["X-OTX-API-KEY"] = key

    data = request_json(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        params={"limit": 500},
        headers=headers,
    )

    hosts = set()
    for item in data.get("passive_dns", []):
        host = clean_host(item.get("hostname", ""), domain)
        if host:
            hosts.add(host)
    return hosts


def fetch_securitytrails(domain):
    key = os.getenv("SECURITYTRAILS_API_KEY")
    if not key:
        raise RuntimeError("SECURITYTRAILS_API_KEY is not configured")

    data = request_json(
        f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
        headers={**HEADERS, "APIKEY": key},
    )

    hosts = set()
    for subdomain in data.get("subdomains", []):
        host = clean_host(f"{subdomain}.{domain}", domain)
        if host:
            hosts.add(host)
    return hosts


def fetch_urlscan(domain):
    key = os.getenv("URLSCAN_API_KEY")
    headers = dict(HEADERS)
    if key:
        headers["API-Key"] = key

    data = request_json(
        "https://urlscan.io/api/v1/search/",
        params={"q": f"page.domain:{domain}", "size": 100},
        headers=headers,
    )

    hosts = set()
    for item in data.get("results", []):
        page = item.get("page", {})
        task = item.get("task", {})
        for value in (page.get("domain", ""), task.get("domain", "")):
            host = clean_host(value, domain)
            if host:
                hosts.add(host)
    return hosts


PROVIDERS = {
    "crtsh": fetch_crtsh,
    "hackertarget": fetch_hackertarget,
    "certspotter": fetch_certspotter,
    "github": fetch_github,
    "shodan": fetch_shodan,
    "chaos": fetch_chaos,
    "virustotal": fetch_virustotal,
    "otx": fetch_otx,
    "securitytrails": fetch_securitytrails,
    "urlscan": fetch_urlscan,
}


# --------------------------------------------------
# DISCOVERY ENGINE
# --------------------------------------------------

def discover_subdomains(domain, selected_sources):
    discovered = {domain}
    source_map = {}

    print(f"\n[*] Enumerating subdomains for {domain}")

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=min(10, len(selected_sources))
    ) as executor:
        futures = {
            executor.submit(PROVIDERS[source], domain): source
            for source in selected_sources
        }

        for future in concurrent.futures.as_completed(futures):
            source = futures[future]
            try:
                hosts = future.result()

                for host in hosts:
                    host = clean_host(host, domain)
                    if host:
                        discovered.add(host)
                        source_map.setdefault(host, []).append(source)

                print(f"[{source}] {len(hosts)} result(s)")

            except Exception as error:
                print(f"[WARN] {source}: {error}")

    print(f"\n[+] Unique hosts discovered: {len(discovered)}")
    return sorted(discovered), source_map


# --------------------------------------------------
# DNS RESOLUTION
# --------------------------------------------------

def resolve_ipv4(host):
    try:
        records = socket.getaddrinfo(
            host, None, socket.AF_INET, socket.SOCK_STREAM
        )
        return sorted({record[4][0] for record in records})
    except (socket.gaierror, OSError, UnicodeError):
        return []


def resolve_all(hosts, workers):
    print("[*] Resolving IPv4 addresses...")

    resolved = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(resolve_ipv4, h): h for h in hosts}

        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                resolved[host] = future.result()
            except Exception:
                resolved[host] = []
    return resolved


# --------------------------------------------------
# HTTP / HTTPS PROBING
# --------------------------------------------------

def probe_host(host):
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"

        try:
            response = requests.head(
                url, headers=HEADERS, timeout=6, allow_redirects=True
            )

            if response.status_code in (405, 501):
                response.close()
                response = requests.get(
                    url,
                    headers=HEADERS,
                    timeout=6,
                    allow_redirects=True,
                    stream=True,
                )

            status = response.status_code
            response.close()

            if status < 500:
                return {"url": url, "status": status}

        except requests.RequestException:
            continue

    return None


def probe_all(hosts, workers):
    print("[*] Checking HTTP/HTTPS availability...")

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(probe_host, h): h for h in hosts}

        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                result = future.result()
                if result:
                    results[host] = result
            except Exception:
                pass
    return results


# --------------------------------------------------
# REPORTS
# --------------------------------------------------

def ensure_parent(path):
    parent = Path(path).expanduser().resolve().parent
    parent.mkdir(parents=True, exist_ok=True)


def save_text(filename, lines):
    ensure_parent(filename)
    with open(filename, "w", encoding="utf-8", newline="\n") as file:
        for line in lines:
            file.write(line + "\n")
    print(f"[+] Saved TXT report: {filename}")


def save_json(filename, records):
    report = {
        "tool": "ReconLite",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": records,
    }

    ensure_parent(filename)
    with open(filename, "w", encoding="utf-8", newline="\n") as file:
        json.dump(report, file, indent=4)
    print(f"[+] Saved JSON report: {filename}")


# --------------------------------------------------
# API KEY CHECK
# --------------------------------------------------

def check_keys():
    print("\nReconLite API key status\n")

    for provider, variable in API_KEYS.items():
        status = "CONFIGURED" if os.getenv(variable) else "MISSING"
        print(f"{provider:<15} {variable:<28} {status}")

    print("\n[INFO] Presence check only; keys are not validated.")


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="ReconLite - Passive Subdomain Reconnaissance Tool"
    )
    parser.add_argument("-d", nargs="+", help="One or more target domains")
    parser.add_argument("-dL", help="File containing target domains")
    parser.add_argument("-ip", action="store_true",
                        help="Display only IPv4 addresses")
    parser.add_argument("-o", help="Save displayed results to TXT")
    parser.add_argument("--json", help="Save detailed JSON report")
    parser.add_argument("--sources", default=",".join(ALL_SOURCES),
                        help="Comma-separated provider names")
    parser.add_argument("--check-keys", action="store_true",
                        help="Check configured API key variables")
    parser.add_argument("-t", type=int, default=20,
                        help="DNS/HTTP worker count (1-100)")
    parser.add_argument("--no-probe", action="store_true",
                        help="Skip HTTP/HTTPS checks")
    parser.add_argument("--version", action="version",
                        version=f"ReconLite {VERSION}")
    return parser


def main():
    _, unicode_ok = setup_console()
    parser = build_parser()
    args = parser.parse_args()

    print_banner(unicode_ok)

    if args.check_keys:
        check_keys()
        return

    if not args.d and not args.dL:
        parser.error("Provide -d or -dL")

    if not 1 <= args.t <= 100:
        parser.error("-t must be between 1 and 100")

    domains = []

    if args.d:
        domains.extend(args.d)

    if args.dL:
        try:
            # utf-8-sig strips the BOM that Windows editors may add
            with open(Path(args.dL).expanduser(), "r", encoding="utf-8-sig") as file:
                domains.extend(
                    line.strip()
                    for line in file
                    if line.strip() and not line.strip().startswith("#")
                )
        except OSError as error:
            parser.error(f"Cannot read domain list: {error}")

    normalized_domains = set()

    for item in domains:
        try:
            domain = normalize_domain(item)
            if domain and "." in domain:
                normalized_domains.add(domain)
            else:
                print(f"[-] Invalid domain: {item}")
        except (UnicodeError, ValueError):
            print(f"[-] Invalid domain: {item}")

    if not normalized_domains:
        parser.error("No valid domains supplied")

    selected_sources = list(dict.fromkeys(
        s.strip().lower() for s in args.sources.split(",") if s.strip()
    ))

    if not selected_sources:
        parser.error("No providers selected")

    invalid_sources = set(selected_sources) - set(PROVIDERS)
    if invalid_sources:
        parser.error("Unknown sources: " + ", ".join(sorted(invalid_sources)))

    all_records = []
    displayed_lines = []

    print("=" * 55)

    for domain in sorted(normalized_domains):
        hosts, source_map = discover_subdomains(domain, selected_sources)
        dns_results = resolve_all(hosts, args.t)

        http_results = {}
        if not args.ip and not args.no_probe:
            http_results = probe_all(hosts, args.t)

        if args.ip:
            displayed_lines.extend(
                ip for addrs in dns_results.values() for ip in addrs
            )
        else:
            displayed_lines.extend(r["url"] for r in http_results.values())

        for host in hosts:
            http_info = http_results.get(host, {})
            all_records.append({
                "domain": domain,
                "host": host,
                "ipv4": dns_results.get(host, []),
                "sources": sorted(set(source_map.get(host, []))),
                "url": http_info.get("url"),
                "http_status": http_info.get("status"),
            })

    displayed_lines = sorted(set(displayed_lines))

    print("\n" + "=" * 55)
    print("[+] IPv4 addresses only:\n" if args.ip else "[+] Live HTTP/HTTPS URLs:\n")

    for line in displayed_lines:
        print(line)

    print(f"\n[+] Total displayed results: {len(displayed_lines)}")

    if args.o:
        save_text(args.o, displayed_lines)

    if args.json:
        save_json(args.json, all_records)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(130)