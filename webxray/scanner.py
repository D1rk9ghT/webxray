"""HTTP fetcher with full cookie collection, redirect header capture, and retries."""
from __future__ import annotations

import re
import ssl
import urllib.request
import urllib.error
from http.cookiejar import CookieJar

from .detector import detect_technologies
from .categories import categorize

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Captures response headers from every redirect hop."""

    def __init__(self) -> None:
        super().__init__()
        self.redirect_headers: list = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_headers.append(headers)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stops on the first response -- no redirects followed."""

    def http_error_301(self, req, fp, code, msg, headers):
        return fp

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def fetch_url(url: str, timeout: int = 10, user_agent: str | None = None,
              retries: int = 1, follow_redirects: bool = False) -> dict:
    """
    Fetch a URL and return structured response data.

    Collects ALL Set-Cookie headers across every redirect hop.
    Returns dict with keys: url, status, headers, body, cookies.
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    req_headers = {
        "User-Agent": user_agent or DEFAULT_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    jar = CookieJar()
    if follow_redirects:
        redir = _RedirectHandler()
    else:
        redir = _NoRedirectHandler()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(jar),
        redir,
    )

    req = urllib.request.Request(url, headers=req_headers)
    last_err: Exception | None = None
    resp = None

    for attempt in range(1 + retries):
        try:
            resp = opener.open(req, timeout=timeout)
            break
        except urllib.error.HTTPError as exc:
            resp = exc
            break
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                continue
            raise last_err  # type: ignore[misc]

    body_bytes = resp.read(1024 * 512)  # 512 KB cap

    charset = "utf-8"
    ct = resp.headers.get("Content-Type", "")
    m = re.search(r"charset=([\w-]+)", ct)
    if m:
        charset = m.group(1)
    try:
        body = body_bytes.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        body = body_bytes.decode("utf-8", errors="replace")

    # Merge headers from every hop
    resp_headers: dict[str, str] = {}
    hop_headers = getattr(redir, "redirect_headers", [])
    all_sources = list(hop_headers) + [resp.headers]
    for hdrs in all_sources:
        for key in hdrs:
            resp_headers[key.lower()] = hdrs[key]

    # Collect ALL cookies
    cookie_parts: list[str] = []
    for hdrs in all_sources:
        for val in hdrs.get_all("Set-Cookie") or []:
            cookie_parts.append(val)
    for c in jar:
        cookie_parts.append(f"{c.name}={c.value}")
    cookies_raw = " ; ".join(cookie_parts)

    status = resp.status if hasattr(resp, "status") else resp.code

    return {
        "url": resp.geturl(),
        "status": status,
        "headers": resp_headers,
        "body": body,
        "cookies": cookies_raw,
    }


def scan_url(url: str, timeout: int = 10, user_agent: str | None = None,
             retries: int = 1, follow_redirects: bool = False) -> dict:
    """
    Scan a single URL: fetch -> detect -> categorize.

    Returns dict with: url, status, detected, versions, categorized, error.
    Never raises; errors go in result["error"].
    """
    try:
        result = fetch_url(url, timeout=timeout, user_agent=user_agent,
                          retries=retries, follow_redirects=follow_redirects)
        detected, versions = detect_technologies(result)
        cats = categorize(detected)
        return {
            "url": result["url"],
            "status": result["status"],
            "detected": detected,
            "versions": versions,
            "categorized": cats,
            "error": None,
        }
    except Exception as exc:
        return {
            "url": url,
            "status": None,
            "detected": {},
            "versions": {},
            "categorized": {},
            "error": str(exc),
        }
