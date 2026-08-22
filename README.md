# 🔒 SanKah — Automated Network Vulnerability Scanner

A network vulnerability scanner built for penetration testing workflows. Discovers services, matches CVEs via exact CPE identifiers, validates configurations, and integrates with Metasploit.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## Features

| Module | Description |
|--------|-------------|
| **Discovery Engine** | Two-phase scanning: fast SYN port discovery → service version detection |
| **CPE-Based CVE Matching** | Queries NVD with exact CPE strings to eliminate false positives |
| **Configuration Audit** | Active validation of HTTP security headers, SSL/TLS weaknesses, SSH hardening |
| **Smart Metasploit Integration** | Ranks modules by OS relevance and exploitability; one-click launch |
| **Reporting** | Generates JSON and HTML reports with remediation advice |

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/sankah-scanner.git
cd sankah-scanner
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
System Requirements:
Python 3.8+
Nmap installed (sudo apt install nmap)
Metasploit Framework (optional, for --msf flag)
Usage
bash
# Basic scan
sudo python main.py -t 192.168.1.1 --top-ports 1000

# With active validation
sudo python main.py -t 10.129.1.1 --top-ports 100 --validate

# Full pipeline: scan + validate + metasploit
sudo python main.py -t 10.129.1.1 --top-ports 100 --validate --msf
Architecture
plain
network-vuln-scanner/
├── scanner/
│   ├── discovery.py      # Nmap integration & XML parsing
│   ├── vuln_db.py        # NVD API with CPE + keyword search
│   ├── matcher.py        # CVE matching with top-N filtering
│   ├── validator.py      # Active configuration audits
│   ├── metasploit.py     # MSF module search & ranking
│   ├── reporter.py       # JSON/HTML report generation
│   └── validators/       # HTTP headers, SSL, SSH checks
├── main.py               # CLI entry point
└── requirements.txt
Disclaimer
This tool is for authorized security testing only. Scanning systems without explicit permission is illegal.
License
MIT
