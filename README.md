# webxray

**Made by [@hacktube5](https://github.com/D1rk9ghT)**

Fast, fingerprint-based web technology detector. X-ray any website's tech stack from the command line.

**Zero dependencies. Zero API keys. Pure Python stdlib.**

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License MIT](https://img.shields.io/badge/license-MIT-green)

```
$ webxray -u https://example.com

  webxray v1.0.0 -- Web Technology Detector
  207 fingerprints | zero dependencies | zero API keys

  Scanning 1 target(s) with 10 thread(s)...

  ----------------------------------------------------------------------
   TARGET  https://example.com
   STATUS  200
  ----------------------------------------------------------------------

    [ Web Server ]
      * Nginx 1.25.3  (header:server)

    [ CDN / Proxy ]
      * Cloudflare  (header:server, header:cf-ray)

    [ CMS ]
      * WordPress 6.7  (header:link, html, meta:generator)

    [ Language ]
      * PHP 8.2.0  (header:x-powered-by, implied)

    [ Analytics ]
      * Google Tag Manager  (html)

  ----------------------------------------------------------------------
    SUMMARY  1/1 scanned  |  5 unique technologies  |  0 errors
```

## What It Detects

**207 technologies** across 25+ categories:

| Category | Examples |
|---|---|
| Web Server | Nginx, Apache, IIS, Caddy, Traefik, HAProxy, Gunicorn, Uvicorn |
| CDN / Proxy | Cloudflare, CloudFront, Fastly, Akamai, Varnish, Envoy, Sucuri, Imperva |
| Language | PHP, ASP.NET, Java, Python, Ruby, Node.js, Go, Perl |
| Backend Framework | Django, Flask, FastAPI, Rails, Laravel, Symfony, Spring Boot, Express.js |
| JS Framework | React, Angular, Vue.js, Next.js, Nuxt.js, Svelte, Remix, Astro, HTMX |
| CSS Framework | Bootstrap, Tailwind CSS, Bulma, Foundation, Materialize |
| CMS | WordPress, Drupal, Joomla, Ghost, Hugo, Jekyll, Shopify, Squarespace, Wix, AEM, Sitecore |
| E-Commerce | Shopify, Magento, WooCommerce, PrestaShop, OpenCart, BigCommerce |
| Analytics | Google Analytics, GTM, GA4, Hotjar, Segment, Mixpanel, Plausible, PostHog, Clarity |
| Security / WAF | AWS WAF, Cloudflare WAF, ModSecurity, Akamai Bot Manager, PerimeterX, DataDome |
| Hosting / PaaS | Vercel, Netlify, Heroku, GitHub Pages, Firebase, Render, Fly.io, Railway |
| Payments | Stripe, PayPal, Braintree, Square, Adyen |
| Auth | Auth0, Okta, Keycloak, Firebase Auth |
| Monitoring | Sentry, Datadog RUM, New Relic, Bugsnag, LogRocket, FullStory |
| Chat / Support | Intercom, Zendesk, Drift, Crisp, LiveChat, Tawk.to |
| Privacy | Cookiebot, OneTrust, CookieYes |
| And more... | GraphQL, Swagger UI, Service Workers, PWA, AMP, Google Maps, Disqus |

Run `webxray --tech-list` to see the full list.

## Detection Methods

- **HTTP Response Headers** — `Server`, `X-Powered-By`, `X-Generator`, CDN-specific headers
- **Cookies** — Session cookies, tracking cookies, WAF tokens (collects ALL Set-Cookie across redirects)
- **HTML Body** — Script tags, meta generator, inline patterns, framework-specific markers
- **Version Extraction** — Pulls version numbers from headers, meta tags, and inline references
- **Implies Chains** — Django implies Python, WordPress implies PHP, WooCommerce implies WordPress, etc.

## Install

### pip (recommended)

```bash
pip install git+https://github.com/D1rk9ghT/webxray.git
```

### From source

```bash
git clone https://github.com/D1rk9ghT/webxray.git
cd webxray
pip install .
```

### Editable (for development)

```bash
git clone https://github.com/D1rk9ghT/webxray.git
cd webxray
pip install -e .
```

### No install (just run it)

```bash
git clone https://github.com/D1rk9ghT/webxray.git
cd webxray
python -m webxray -u https://example.com
```

Works on **Windows**, **Linux** (Kali, Ubuntu, Debian, Arch...), and **macOS**. Requires Python 3.9+. No external packages needed.

## Usage

### Single URL

```bash
webxray -u https://target.com
```

### List of URLs

```bash
webxray -l hosts.txt
```

### Pipe from stdin

```bash
cat urls.txt | webxray --stdin
echo "https://target.com" | webxray --stdin
subfinder -d target.com -silent | httpx -silent | webxray --stdin -t 20
```

### Save output

```bash
# Auto-detects format from extension
webxray -l hosts.txt -o results.json
webxray -l hosts.txt -o results.csv

# Or specify explicitly
webxray -l hosts.txt -o results.txt --json
webxray -l hosts.txt -o results.txt --csv
```

### Quiet mode (for piping)

```bash
webxray -l hosts.txt -q
# Output: URL<tab>tech1, tech2, tech3
```

### Performance tuning

```bash
# 30 threads, 15 second timeout, 2 retries
webxray -l hosts.txt -t 30 --timeout 15 --retries 2
```

### Custom User-Agent

```bash
webxray -u https://target.com --user-agent "MyScanner/1.0"
```

### List all detectable technologies

```bash
webxray --tech-list
```

### No color (for logging / CI)

```bash
webxray -u https://target.com --no-color
```

## Output Formats

### Table (default)

Colored, categorized output with version numbers and detection sources.

### JSON (`--json` or `-o file.json`)

```json
[
  {
    "url": "https://target.com",
    "status": 200,
    "technologies": {
      "Nginx": {
        "sources": ["header:server"],
        "version": "1.25.3"
      },
      "WordPress": {
        "sources": ["header:link", "html", "meta:generator"],
        "version": "6.7"
      }
    },
    "error": null
  }
]
```

### CSV (`--csv` or `-o file.csv`)

```
url,status,technology,version,category,sources,error
https://target.com,200,Nginx,1.25.3,Web Server,header:server,
https://target.com,200,WordPress,6.7,CMS,"header:link; html; meta:generator",
```

## Use as a Python library

```python
from webxray import scan_url

result = scan_url("https://target.com")

for tech, sources in result["detected"].items():
    version = result["versions"].get(tech, "")
    print(f"{tech} {version} ({', '.join(sources)})")
```

## Project Structure

```
webxray/
├── pyproject.toml           # Package config + entry point
├── LICENSE
├── README.md
└── webxray/
    ├── __init__.py          # Version + public API
    ├── __main__.py          # python -m webxray
    ├── cli.py               # CLI: args, threading, progress, output dispatch
    ├── scanner.py           # HTTP: fetch, cookies, redirects, retries
    ├── detector.py          # Engine: fingerprint matching, version extraction
    ├── fingerprints.py      # 207 technology fingerprint definitions
    ├── categories.py        # Category mapping
    └── output.py            # Formatters: table, JSON, CSV
```

## Adding Custom Fingerprints

Edit `webxray/fingerprints.py` and add an entry:

```python
"My Technology": {
    "headers": {"x-powered-by": r"MyTech"},     # match response headers
    "cookies": [r"\bmy_session\b"],              # match Set-Cookie values
    "html": [r"my-tech\.min\.js"],               # match response body
    "meta": r"MyTech",                           # match <meta generator>
    "implies": ["Node.js"],                      # auto-detect implied tech
},
```

Then add it to the right category in `webxray/categories.py`.

## Bug Bounty Integration

webxray fits into recon pipelines:

```bash
# Subdomain enum -> HTTP probe -> tech detection
subfinder -d target.com -silent | httpx -silent | webxray --stdin -q -o tech-stack.json --json

# Find all WordPress sites from a list
webxray -l alive-hosts.txt -q | grep WordPress

# Detailed scan of a single target for report writing
webxray -u https://target.com -v
```

## License

MIT
