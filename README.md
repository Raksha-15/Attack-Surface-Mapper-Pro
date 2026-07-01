# Attack Surface Mapper Pro

A fast, modular, multi-threaded desktop application built in Python and PySide6 designed to map an organization's external digital footprint. The tool automates passive OSINT gathering and active infrastructure auditing within a responsive, thread-safe dashboard.

## 🚀 Features

* **DNS & WHOIS Mapping:** Automatically resolves target IPv4 addresses and extracts domain registration details.
* **Passive Subdomain Discovery:** Queries public certificate transparency logs (`crt.sh`) to find hidden endpoints safely without touching the target.
* **Multi-Threaded Port Scanning:** Utilizes a `ThreadPoolExecutor` worker cluster to audit high-risk network ports simultaneously.
* **Web & SSL Security Analysis:** Inspects HTTP response headers for defensive policy gaps and audits SSL/TLS certificate parameters.
* **Dynamic Risk Scoring Engine:** Aggregates misconfigurations and exposed services to calculate a composite threat metric.
* **Asynchronous UI:** Implements a decoupled `QThread/Worker` layout to ensure the desktop interface stays active and responsive during heavy network scans.

## 🛠️ Tech Stack

* **Language:** Python 3
* **GUI Framework:** PySide6 (Qt for Python)
* **Networking & OSINT:** `requests`, `python-whois`, `dnspython`, `urllib3`

## 📦 Installation

1. Clone the repository:
   ```bash
   git clone [https://github.com/Raksha-15/attack-surface-mapper.git](https://github.com//attack-surface-mapper.git)
   cd attack-surface-mapper