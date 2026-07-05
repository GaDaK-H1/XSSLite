# XSSLite

Beginner XSS Scanner with Reflected, Stored, detection capabilities.

## Features

- **Reflected XSS Detection**: Tests URL parameters for reflected XSS vulnerabilities
- **Stored XSS Detection**: Submits payloads and verifies persistence across multiple pages
- **Advanced Crawling**: Deep website crawling with form and endpoint extraction
- **Context-aware Fuzzing**: Smart payload selection based on parameter context
- **Authentication Support**: Supports cookie-based and form-based authentication

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/xsslite.git
cd xsslite

# Install dependencies
pip install -r requirements.txt
```

## Requirements

- Python 3.7+
- requests
- beautifulsoup4

## Usage

### Basic Scanning

```bash
python xsslite.py -u "http://target.com/page.php"
```

### With Custom Payload Wordlist

```bash
python xsslite.py -u "http://target.com/page.php" -w payloads.txt
```

### With Authentication (Cookies)

```bash
python xsslite.py -u "http://target.com/vulnerable/page" --cookies "PHPSESSID=abc123; security=low"
```

### With Form Authentication

```bash
python xsslite.py -u "http://target.com/vulnerable/page" --auth-url "http://target.com/login" --auth-data "username=admin&password=password"
```

### With Rate Limiting

```bash
python xsslite.py -u "http://target.com/page" --delay 1.0 --rate-limit 5
```

### Disable SSL Verification

```bash
python xsslite.py -u "https://target.com/page" --no-verify-ssl
```

### Options

| Option | Description |
|--------|-------------|
| `-u, --url` | Target URL (required) |
| `-w, --wordlist` | Custom payload wordlist file |
| `-v, --verbose` | Enable verbose output |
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
# Low Security
python xsslite.py -u "http://localhost/DVWA/vulnerabilities/xss_s/" --cookies "PHPSESSID=xxx; security=low" --no-crawl

# Medium Security
python xsslite.py -u "http://localhost/DVWA/vulnerabilities/xss_s/" --cookies "PHPSESSID=xxx; security=medium" --no-crawl

# High Security
python xsslite.py -u "http://localhost/DVWA/vulnerabilities/xss_s/" --cookies "PHPSESSID=xxx; security=high" --no-crawl
```

## Payload Wordlist Format

Each payload should be on a new line. Lines starting with `#` are ignored.

```
# Basic XSS
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>
# Event handlers
<svg onload=alert('XSS')>
```

## Output

The scanner saves results to a JSON file with timestamp:
```
xss_scan_20260216_143024.json
```

## Legal Disclaimer

This tool is for educational and authorized security testing purposes only. Do not use it on systems you don't have permission to test. The developers assume no liability for any misuse or damage caused by this tool.

## License

MIT License

