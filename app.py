from flask import Flask, render_template, request, jsonify
import requests
from bs4 import BeautifulSoup
import re
import ssl
import socket
from urllib.parse import urlparse, urljoin
import datetime

app = Flask(__name__)

def check_security_headers(url):
    results = {}
    try:
        response = requests.get(url, timeout=10, allow_redirects=True, verify=False)
        headers = response.headers

        security_headers = {
            "Content-Security-Policy": "Protects against XSS and data injection attacks",
            "X-Frame-Options": "Prevents clickjacking attacks",
            "X-Content-Type-Options": "Prevents MIME-type sniffing",
            "Strict-Transport-Security": "Enforces HTTPS connections",
            "Referrer-Policy": "Controls referrer information",
            "Permissions-Policy": "Controls browser features/APIs",
            "X-XSS-Protection": "Legacy XSS filter (deprecated but common)",
        }

        for header, description in security_headers.items():
            present = header in headers
            results[header] = {
                "present": present,
                "value": headers.get(header, "Not set"),
                "description": description,
                "status": "PASS" if present else "FAIL"
            }

        # Check cookies
        cookies = response.cookies
        cookie_issues = []
        for cookie in cookies:
            if not cookie.secure:
                cookie_issues.append(f"Cookie '{cookie.name}' missing Secure flag")
            if not cookie.has_nonstandard_attr('HttpOnly'):
                cookie_issues.append(f"Cookie '{cookie.name}' missing HttpOnly flag")
        if cookie_issues:
            results["Cookie Security"] = {
                "present": False,
                "value": "; ".join(cookie_issues),
                "description": "Cookie security flags",
                "status": "WARN"
            }
        else:
            results["Cookie Security"] = {
                "present": True,
                "value": "No cookies or cookies appear secure",
                "description": "Cookie security flags",
                "status": "PASS"
            }

    except Exception as e:
        results["Error"] = {"present": False, "value": str(e), "description": "Scan error", "status": "ERROR"}

    return results

def check_ssl(url):
    results = {}
    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or 443

    if parsed.scheme != "https":
        results["SSL/TLS"] = {"status": "FAIL", "value": "Site not using HTTPS", "description": "HTTPS encryption"}
        return results

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()

                # Check expiry
                not_after = cert.get('notAfter', '')
                if not_after:
                    expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expiry - datetime.datetime.utcnow()).days
                    expiry_status = "PASS" if days_left > 30 else ("WARN" if days_left > 0 else "FAIL")
                    results["SSL Certificate Expiry"] = {
                        "status": expiry_status,
                        "value": f"Expires {not_after} ({days_left} days left)",
                        "description": "SSL certificate validity"
                    }

                results["SSL/TLS Protocol"] = {
                    "status": "PASS" if protocol in ["TLSv1.2", "TLSv1.3"] else "WARN",
                    "value": protocol,
                    "description": "TLS protocol version"
                }

    except ssl.SSLCertVerificationError as e:
        results["SSL Certificate"] = {"status": "FAIL", "value": f"Certificate error: {str(e)}", "description": "SSL certificate validation"}
    except Exception as e:
        results["SSL"] = {"status": "ERROR", "value": str(e), "description": "SSL check error"}

    return results

def check_open_redirects(url):
    results = {}
    test_payloads = ["//evil.com", "https://evil.com", "//evil.com/%2f.."]
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    found = []
    for payload in test_payloads:
        test_url = f"{url}?next={payload}&redirect={payload}&url={payload}&return={payload}"
        try:
            response = requests.get(test_url, timeout=5, allow_redirects=False, verify=False)
            location = response.headers.get("Location", "")
            if "evil.com" in location:
                found.append(f"Redirect to {location} via {test_url}")
        except:
            pass

    results["Open Redirect"] = {
        "status": "FAIL" if found else "PASS",
        "value": "; ".join(found) if found else "No open redirects detected",
        "description": "Open redirect vulnerability check"
    }
    return results

def check_information_disclosure(url):
    results = {}
    sensitive_paths = [
        "/.git/HEAD", "/.env", "/wp-config.php", "/config.php",
        "/phpinfo.php", "/server-status", "/admin", "/.htaccess",
        "/robots.txt", "/sitemap.xml", "/backup.zip", "/.DS_Store"
    ]
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    found = []

    for path in sensitive_paths:
        try:
            r = requests.get(base + path, timeout=5, verify=False, allow_redirects=False)
            if r.status_code in [200, 403]:
                found.append(f"{path} -> HTTP {r.status_code}")
        except:
            pass

    results["Sensitive Files"] = {
        "status": "WARN" if found else "PASS",
        "value": "; ".join(found) if found else "No sensitive files found",
        "description": "Exposed sensitive files/directories"
    }
    return results

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    results = {}
    results.update(check_security_headers(url))
    results.update(check_ssl(url))
    results.update(check_open_redirects(url))
    results.update(check_information_disclosure(url))

    # Summary counts
    summary = {"PASS": 0, "FAIL": 0, "WARN": 0, "ERROR": 0}
    for v in results.values():
        s = v.get("status", "ERROR")
        summary[s] = summary.get(s, 0) + 1

    return jsonify({"results": results, "summary": summary, "url": url})

if __name__ == "__main__":
    app.run(debug=True)
