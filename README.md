# Web Vulnerability Scanner

A Flask-based web application that scans URLs for common security vulnerabilities.

## Features

- **Security Headers Check** — CSP, X-Frame-Options, HSTS, and more
- **SSL/TLS Analysis** — Certificate validity, expiry, protocol version
- **Open Redirect Detection** — Tests common redirect parameter patterns
- **Sensitive File Exposure** — Checks for `.env`, `.git`, `phpinfo.php`, etc.
- **Cookie Security** — Checks Secure and HttpOnly flags

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000 in your browser.

## Usage

Enter a full URL (e.g. `https://example.com`) and click **Scan**.

> ⚠️ Only scan websites you own or have explicit permission to test.
