# Linux Hardening and Compliance Checker

## Project Overview
A Python-based Linux security auditing tool that checks essential system hardening configurations and generates an HTML security report.

## Features
- Checks SSH root login configuration.
- Checks UFW firewall status.
- Checks `/etc/shadow` file permissions.
- Checks SSH password authentication.
- Identifies listening network ports, processes, and network exposure.

## Technologies Used
- Python
- Linux (Ubuntu)
- HTML and CSS
- Jinja2
- UFW
- OpenSSH
- Linux `ss` utility

## Project Structure
```text
linux-hardening-checker/
├── scanner.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   └── report.html
└── reports/
    └── sample_report.html
```

## How It Works
1. The Python scanner runs security checks on the Linux system.
2. It collects system configuration and network information.
3. Each check receives a PASS, FAIL, REVIEW, or UNKNOWN status.
4. Jinja2 generates an HTML security report.
5. The report is saved inside the `reports` directory.

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
python scanner.py
```

Some checks use sudo privileges and may request your password.

## Sample Scan Results
- Total checks: 5
- Passed: 4
- Failed: 0
- Needs Review: 1
- Pass rate: 80%

The REVIEW status for open ports means listening services require manual security assessment. It does not automatically mean they are vulnerable.

## Future Improvements
- Add more Linux security checks.
- Support additional Linux distributions.
- Export reports in PDF format.
- Add automated security recommendations.
- Introduce scheduled security scans.

## Disclaimer
This project is intended for educational and authorized system auditing purposes. Review recommendations before changing system security settings.
