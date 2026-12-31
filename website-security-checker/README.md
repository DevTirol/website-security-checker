# Website Security Checker

A lightweight, passive Python tool for reviewing common HTTP security settings on a website's homepage. It checks publicly visible response headers and cookie attributes, then prints a readable report or exports the results as JSON.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-Standard%20Library-success)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Project Status](https://img.shields.io/badge/Status-Beta-orange)

> **Authorized use only:** Run checks only against websites you own or have explicit permission to assess.

## Overview

Website Security Checker is designed as a small, beginner-friendly command-line project. It makes a normal request to a website's homepage, follows a limited number of redirects, and reviews selected HTTP response settings. It does not attempt to exploit weaknesses or gain access to a system.

## Features

- Reviews common security headers, including Content-Security-Policy, Strict-Transport-Security, Referrer-Policy, Permissions-Policy and X-Content-Type-Options.
- Checks for basic clickjacking protection.
- Reviews `Set-Cookie` attributes such as `Secure`, `HttpOnly` and `SameSite`.
- Reports server-identifying headers such as `Server` and `X-Powered-By`.
- Follows up to five redirects and validates each destination.
- Blocks local, private, reserved and other non-public IP destinations.
- Produces a readable terminal report and an optional JSON report.
- Uses only the Python standard library. No third-party packages are required.

## Requirements

- Python 3.10 or newer
- An internet connection
- Permission to assess the target website

## Quick Start

### 1. Get the project

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/website-security-checker.git
cd website-security-checker
```

Replace `YOUR-USERNAME` with your GitHub username. Alternatively, download the repository as a ZIP from GitHub and extract it.

### 2. Run a check

```bash
python main.py https://example.com
```

On Windows, you can use the Python launcher if `python` is not recognized:

```powershell
py main.py https://example.com
```

The tool also accepts a domain without a scheme and will default to HTTPS:

```bash
python main.py example.com
```

## Usage

### Save a JSON report

```bash
python main.py https://example.com --json reports/example-report.json
```

The output directory is created automatically when needed. The `reports/` folder is excluded from Git by `.gitignore`, so generated reports will not accidentally be committed.

### Change the request timeout

```bash
python main.py https://example.com --timeout 15
```

The timeout must be greater than zero and no more than 30 seconds. The default is 10 seconds.

### Show command help

```bash
python main.py --help
```

## Understanding the Results

| Status | Meaning |
| --- | --- |
| `PASS` | The checked indicator was detected in the homepage response. |
| `WARNING` | A setting was not detected and may need review. |
| `INFO` | Additional information; not necessarily a security problem. |

A `PASS` result does not prove that a website is secure. A `WARNING` does not automatically mean that the website is vulnerable. Review each finding in the context of the website's design and requirements.

## Project Structure

```text
website-security-checker/
├── main.py                  # Command-line entry point
├── security_checker/
│   ├── __init__.py
│   ├── checker.py            # Request handling and security checks
│   └── report.py             # Terminal and JSON reports
├── tests/
│   └── test_checker.py       # Unit tests
├── .gitignore
├── LICENSE
├── pyproject.toml
└── README.md
```

## Run the Tests

No test framework needs to be installed; the project uses Python's built-in `unittest` module.

```bash
python -m unittest discover -s tests -v
```

On Windows:

```powershell
py -m unittest discover -s tests -v
```

## Scope and Limitations

This is a **passive homepage configuration checker**, not a full security audit or penetration-testing tool. It inspects the response headers and cookies from one homepage request (plus permitted redirects). It does not:

- Crawl a website or enumerate hidden paths.
- Scan ports or probe unrelated services.
- Test passwords, login forms or user accounts.
- Submit forms, modify data or attempt exploits.
- Verify application logic or prove that a site is free of vulnerabilities.

The checks are deliberately limited. Some headers may be unnecessary for certain sites, and the correct configuration depends on the application's architecture. Use the report as a starting point for a manual review, not as a security certification.

For safety, only standard web ports (80 and 443) are accepted, and destinations that resolve to local, private, reserved or otherwise non-public IP addresses are blocked.

## Responsible Use

Use this project only on websites you own or where you have explicit permission to perform checks. Do not use it to disrupt, access or test systems without authorization. You are responsible for following applicable laws, policies and service terms.

## Contributing

Bug reports, documentation improvements and code contributions are welcome. Before submitting a pull request:

1. Keep checks passive and within the project's stated scope.
2. Add or update tests for behavior changes.
3. Run the test suite and include a clear description of your changes.

## License

This project is released under the [MIT License](LICENSE).

## Project Status

**Beta — under development.** The checker provides a focused set of basic indicators and may not identify every security configuration issue. Features and output may change between releases.
