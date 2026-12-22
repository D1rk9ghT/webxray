"""HTTP fetcher with full cookie collection, redirect chain capture, JS analysis, and retries."""
from __future__ import annotations

import ipaddress as _ipaddress
import re
import ssl
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed as _js_completed
from http.cookiejar import CookieJar
from urllib.parse import urljoin

from .detector import detect_technologies
from .categories import categorize

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Captures response headers and redirect hops."""

    def __init__(self) -> None:
        super().__init__()
        self.redirect_headers: list = []
        self.hops: list[tuple[str, int]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_headers.append(headers)
        self.hops.append((req.full_url, code))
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
    Returns dict with keys: url, input_url, status, headers, body, cookies,
    redirect_chain.
    """
    if not url.startswith(("http://", "https://")):
        try:
            addr = _ipaddress.ip_address(url)
            if addr.version == 6:
                url = f"https://[{url}]"
            else:
                url = f"https://{url}"
        except ValueError:
            url = "https://" + url

    input_url = url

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
    final_url = resp.geturl()

    # Build redirect chain
    chain: list[dict] = []
    if follow_redirects and hasattr(redir, "hops") and redir.hops:
        for hop_url, hop_code in redir.hops:
            chain.append({"url": hop_url, "status": hop_code})
        chain.append({"url": final_url, "status": status})
    elif not follow_redirects and status and 300 <= int(status) < 400:
        location = resp_headers.get("location", "")
        if location:
            if location.startswith("/"):
                location = urljoin(input_url, location)
            chain.append({"url": input_url, "status": status})
            chain.append({"url": location, "status": None})

    return {
        "url": final_url,
        "input_url": input_url,
        "status": status,
        "content_length": len(body_bytes),
        "headers": resp_headers,
        "body": body,
        "cookies": cookies_raw,
        "redirect_chain": chain,
    }


# ---------------------------------------------------------------------------
# JS file analysis -- fetch bundled scripts for deeper fingerprinting
# ---------------------------------------------------------------------------

_SCRIPT_SRC_RE = re.compile(
    r'<script[^>]+\bsrc\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE,
)
_LINK_MODULEPRELOAD_RE = re.compile(
    r'<link[^>]+\bhref\s*=\s*["\']([^"\']+)["\'][^>]*\brel\s*=\s*["\']modulepreload["\']'
    r'|<link[^>]*\brel\s*=\s*["\']modulepreload["\'][^>]+\bhref\s*=\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)


def _resolve_js_urls(html: str, base_url: str) -> tuple[list[str], list[str]]:
    """Return (absolute JS URLs to fetch, raw script-src values)."""
    raw_srcs: list[str] = _SCRIPT_SRC_RE.findall(html)

    module_hits = _LINK_MODULEPRELOAD_RE.findall(html)
    module_srcs = [g1 or g2 for g1, g2 in module_hits if g1 or g2]

    resolved: list[str] = []
    seen: set[str] = set()
    for src in raw_srcs + module_srcs:
        if src.startswith(("data:", "blob:", "javascript:")):
            continue
        if src.startswith("//"):
            full = "https:" + src
        elif src.startswith(("http://", "https://")):
            full = src
        else:
            full = urljoin(base_url, src)
        if full not in seen:
            seen.add(full)
            resolved.append(full)

    return resolved, raw_srcs


_VENDOR_CHUNK_RE = re.compile(
    r'["\']\./('
    r'(?:react|vue|angular|apollo|graphql|router|redux|svelte|jquery|lodash|'
    r'moment|sentry|axios|bootstrap|next|nuxt|remix|ember|preact|solid|lit)'
    r'[\w.-]*\.(?:js|mjs))["\']',
    re.IGNORECASE,
)


def _fetch_js_content(base_url: str, html: str, timeout: int = 5,
                      user_agent: str | None = None,
                      max_files: int = 5,
                      max_bytes: int = 262144) -> tuple[str, list[str]]:
    """Fetch JS files referenced in the page, plus vendor chunks.

    Returns (combined_js_content, raw_script_src_values).
    """
    js_urls, raw_srcs = _resolve_js_urls(html, base_url)
    if not js_urls:
        return "", raw_srcs

    to_fetch = js_urls[:max_files]
    fetched_set: set[str] = set(to_fetch)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    parts: list[str] = []

    def _get(url: str) -> str:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": user_agent or DEFAULT_UA,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx),
            )
            resp = opener.open(req, timeout=timeout)
            data = resp.read(max_bytes)
            return data.decode("utf-8", errors="replace")
        except Exception:
            return ""

    workers = min(len(to_fetch), 3)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(_get, u): u for u in to_fetch}
        try:
            for f in _js_completed(futs, timeout=timeout + 5):
                try:
                    c = f.result()
                    if c:
                        parts.append(c)
                except Exception:
                    pass
        except TimeoutError:
            pass

    combined = "\n".join(parts)

    # Second pass: fetch vendor library chunks referenced in the main JS
    if combined and to_fetch:
        chunk_bases = sorted(
            {u.rsplit("/", 1)[0] + "/" for u in to_fetch},
            key=len, reverse=True,
        )
        vendor_refs = _VENDOR_CHUNK_RE.findall(combined)
        seen_prefixes: set[str] = set()
        vendor_urls = []
        for ref in vendor_refs:
            prefix = re.match(r"[a-zA-Z]+", ref)
            prefix_str = prefix.group().lower() if prefix else ref
            if prefix_str in seen_prefixes:
                continue
            seen_prefixes.add(prefix_str)
            for base in chunk_bases:
                full = base + ref
                if full not in fetched_set:
                    fetched_set.add(full)
                    vendor_urls.append(full)
                    break
        vendor_urls = vendor_urls[:5]

        if vendor_urls:
            vworkers = min(len(vendor_urls), 3)
            with ThreadPoolExecutor(max_workers=vworkers) as pool:
                vfuts = {pool.submit(_get, u): u for u in vendor_urls}
                try:
                    for f in _js_completed(vfuts, timeout=timeout + 3):
                        try:
                            c = f.result()
                            if c:
                                parts.append(c)
                        except Exception:
                            pass
                except TimeoutError:
                    pass

    return "\n".join(parts), raw_srcs


# ---------------------------------------------------------------------------
# Scan orchestrator
# ---------------------------------------------------------------------------

def scan_url(url: str, timeout: int = 10, user_agent: str | None = None,
             retries: int = 1, follow_redirects: bool = False,
             fetch_js: bool = True) -> dict:
    """
    Scan a single URL: fetch -> (optionally) fetch JS -> detect -> categorize.

    Returns dict with: url, input_url, status, detected, versions, categorized,
    redirect_chain, error.
    Never raises; errors go in result["error"].
    """
    try:
        result = fetch_url(url, timeout=timeout, user_agent=user_agent,
                          retries=retries, follow_redirects=follow_redirects)

        js_content = ""
        script_srcs: list[str] = []
        if fetch_js:
            js_content, script_srcs = _fetch_js_content(
                result["url"], result["body"],
                timeout=min(timeout, 5), user_agent=user_agent,
            )

        detected, versions = detect_technologies(
            result, js_content=js_content, script_srcs=script_srcs,
        )
        cats = categorize(detected)
        return {
            "url": result["url"],
            "input_url": result["input_url"],
            "status": result["status"],
            "content_length": result["content_length"],
            "detected": detected,
            "versions": versions,
            "categorized": cats,
            "redirect_chain": result["redirect_chain"],
            "body": result["body"],
            "_headers": result["headers"],
            "error": None,
        }
    except Exception as exc:
        return {
            "url": url,
            "input_url": url,
            "status": None,
            "content_length": 0,
            "detected": {},
            "versions": {},
            "categorized": {},
            "redirect_chain": [],
            "body": "",
            "_headers": {},
            "error": str(exc),
        }
