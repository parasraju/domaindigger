<h1 align="center">
  <img src="assets/banner.svg" alt="domaindigger" width="720">
</h1>

<p align="center">Domain reconnaissance made simple.</p>

<p align="center">
  <img alt="Python 3.10 or newer" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Language: Python" src="https://img.shields.io/badge/language-Python-3776AB">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/github/license/parasraju/domaindigger"></a>
</p>

## Why

domaindigger collects subdomains from crt.sh, RapidDNS, URLScan, and HackerTarget, then resolves the names that return DNS records. Add DNS brute-force, HTTP probes, or a port scan when you need them.

<p align="center">
  <img src="assets/demo.svg" alt="Terminal output from domaindigger example.com --no-banner" width="620">
</p>

<p align="center">Passive scan of example.com.</p>

## Install

Python 3.10 or newer is required. `pip install .` also installs rich, pyfiglet, requests, and dnspython.

```bash
git clone https://github.com/parasraju/domaindigger.git
cd domaindigger
pip install .
```

## Usage

Run a passive scan:

```bash
domaindigger example.com
```

These flags match `domaindigger --help`.

| Flag | Description |
| --- | --- |
| `-d`, `--bruteforce` | Enable DNS brute-force |
| `-w`, `--wordlist` | Custom wordlist for brute-force |
| `-p`, `--http-probe` | Probe HTTP/HTTPS endpoints |
| `-P`, `--port-scan` | Scan open ports on discovered IPs |
| `-t`, `--threads` | Threads (default: 20) |
| `-o`, `--output` | Output file path |
| `-f`, `--format` | `json`, `csv`, or `txt` |
| `--no-banner` | Skip the banner |

Passing `-w` runs brute-force even without `-d`.

```bash
domaindigger example.com -d
domaindigger example.com -p
domaindigger example.com -P
domaindigger example.com -w wordlist.txt -t 50
domaindigger example.com -o results.json -f json
```

## Features

- Collect subdomains from crt.sh, RapidDNS, URLScan, and HackerTarget.
- Resolve discovered names and print the ones with DNS records.
- Brute-force DNS with the built-in wordlist, or with `-w`.
- Probe HTTP and HTTPS status codes with `-p`.
- Scan common TCP ports on discovered IPs with `-P`.
- Write JSON, CSV, or text with `-o` and `-f`.

## License

[MIT License](LICENSE).
