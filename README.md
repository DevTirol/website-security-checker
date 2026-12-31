# Website Security Checker

A lightweight Python tool for checking common website security configurations.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Cross--Platform-lightgrey)
![Status](https://img.shields.io/badge/Status-Beta-orange)

## Overview

**Website Security Checker** is a Python-based tool designed to identify common security configuration issues on websites.

It performs passive checks on a website's homepage and provides a readable report with results such as `PASS`, `WARNING`, and `INFO`.

The project is intended for educational purposes and basic security configuration reviews.

## Features

- HTTPS availability check
- HTTP Strict Transport Security (HSTS) check
- Content Security Policy (CSP) check
- Security header analysis
- Cookie security attribute checks
- Clickjacking protection check
- Server information visibility check
- Terminal-based security report
- Optional JSON report export

## Requirements

- Python 3.10 or newer
- Internet connection
- Permission to test the target website

No additional Python packages are required.

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/website-security-checker.git
```

Open the project directory:

```bash
cd website-security-checker
```

Replace `YOUR-USERNAME` with your GitHub username.

## Usage

Run a basic website check:

```bash
py main.py https://example.com
```

On macOS or Linux, use:

```bash
python3 main.py https://example.com
```

### Save a JSON Report

```bash
py main.py https://example.com --json reports/report.json
```

### Set a Custom Timeout

```bash
py main.py https://example.com --timeout 15
```

### Display Help

```bash
py main.py --help
```

## Result Status

| Status | Description |
|---|---|
| PASS | The checked security setting was detected. |
| WARNING | A security setting may be missing or require attention. |
| INFO | Additional information about the website. |

## Project Structure

```text
website-security-checker/
│
├── main.py
├── README.md
├── LICENSE
├── .gitignore
├── pyproject.toml
│
├── security_checker/
│   ├── __init__.py
│   ├── checker.py
│   └── report.py
│
└── tests/
    └── test_checker.py
```

## Running Tests

Run the included unit tests:

```bash
py -m unittest discover -s tests -v
```

## Project Status

**Beta – Under Development**

This project is actively being developed. Results are intended as basic indicators and should not be treated as a complete security assessment.

Features, output formats, and compatibility may change in future releases.

## Responsible Use

Only scan websites that you own or have explicit permission to assess.

This tool performs passive configuration checks. It does not attempt to exploit vulnerabilities, bypass authentication, or perform intrusive penetration testing.

The results do not guarantee that a website is secure.

## Contributing

Contributions, suggestions, and bug reports are welcome.

You can contribute by:

- Reporting bugs through GitHub Issues
- Suggesting new security checks
- Improving documentation
- Submitting pull requests

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

**Website Security Checker**  
Developed as an open-source Python project.
