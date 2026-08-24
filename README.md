# XSSLite

A lightweight, beginner-friendly XSS scanner for authorized security testing.
Detects **reflected** and **stored** XSS through crawling, form analysis, parameter fuzzing, and payload submission.

## Features

- **Reflected XSS Detection** – Tests URL parameters and form fields with context-aware payload selection
- **Stored XSS Detection** – Submits uniquely-marked payloads and verifies persistence across discovered pages
- **Crawler** – Discovers URLs, forms, parameters, and API endpoints on the target site
- **Authentication Support** – Cookie-based and form-based login
- **Rate Limiting** – Thread-safe delay / requests-per-second throttling

### How Detection Works

XSSLite flags a finding only when a full payload is reflected or persisted **raw and unencoded**.
If the application HTML- or URL-encodes the output, the reflection is treated as safe and not reported.
Payloads without any escapable characters (e.g. bare `javascript:` strings) are treated as inconclusive,
since they render identically in vulnerable and secure applications.

> **Note:** Findings are string-match based. For full confirmation (execution proof), verify manually or with a browser-based tool.

## Installation

```bash
git clone https://github.com/GaDaK-H1/XSSLite.git
cd XSSLite
pip install -r requirements.txt
```

Requirements: Python 3.7+, `requests`, `beautifulsoup4`

## Usage

```bash
# Basic scan
python xsslite.py -u "http://target.com/page.php"

# Custom payload wordlist
python xsslite.py -u "http://target.com/page.php" -w payloads.txt

# Cookie authentication (e.g. DVWA)
python xsslite.py -u "http://target.com/page" --cookies "PHPSESSID=abc123; security=low"

# Form authentication
python xsslite.py -u "http://target.com/page" --auth-url "http://target.com/login" --auth-data "username=admin&password=password"

# Rate limiting (polite scanning)
python xsslite.py -u "http://target.com/page" --delay 1.0 --rate-limit 5

# Disable SSL verification (self-signed certs)
python xsslite.py -u "https://target.com/page" --no-verify-ssl
```

### Options

| Option | Description |
|--------|-------------|
| `-u, --url` | Target URL (required) |
| `-w, --wordlist` | Custom payload wordlist file |
| `-v, --verbose` | Verbose output |
| `--no-crawl` | Disable crawling (use only target URL) |
| `--no-fuzz` | Disable parameter fuzzing |
| `--no-forms` | Disable form testing |
| `--threads` | Number of threads (default: 5) |
| `--max-pages` | Maximum pages to crawl (default: 30) |
| `--cookies` | Cookies for authentication |
| `--auth-url` | URL for form authentication |
| `--auth-data` | Form data for authentication |
| `--no-verify-ssl` | Disable SSL certificate verification |
| `--delay` | Delay between requests in seconds (default: 0) |
| `--rate-limit` | Max requests per second (default: 0 = unlimited) |

## Testing with DVWA

```bash
python xsslite.py -u "http://localhost/DVWA/vulnerabilities/xss_s/" --cookies "PHPSESSID=xxx; security=low" --no-crawl
```

Works against low/medium/high security levels; adjust the `security` cookie accordingly.

## Payload Wordlist Format

One payload per line; lines starting with `#` are ignored.

```
# Basic XSS
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
```

The bundled `payloads.txt` covers event handlers, SVG/HTML5 vectors, WAF-bypass attempts, encoding tricks, and blind-XSS probes.
Blind-XSS payloads use the placeholder host `YOUR-CALLBACK-SERVER.example` — replace it with a callback server **you control** before use.

## Output

Console report with per-type findings and recommendations. Non-empty results are saved to a timestamped JSON file:

```
xss_scan_20260216_143024.json
```

## Limitations

- No JavaScript execution — findings are based on response content analysis, not browser-side proof
- DOM-based XSS is not detected (requires a headless browser)
- Crawler does not parse `robots.txt` and only follows links on the exact target hostname

## Legal Disclaimer

This tool is for educational and authorized security testing purposes only. Do not use it on systems you don't have permission to test. The developers assume no liability for any misuse or damage caused by this tool.

## License

MIT License
