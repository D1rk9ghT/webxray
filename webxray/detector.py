"""Detection engine -- matches fingerprints against HTTP responses and extracts versions."""
from __future__ import annotations

import re
from html.parser import HTMLParser

from .fingerprints import FINGERPRINTS


class _MetaParser(HTMLParser):
    """Extract <meta name="generator"> and <script src> from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.meta_generator: str = ""
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if tag == "meta" and (d.get("name") or "").lower() == "generator":
            self.meta_generator = d.get("content") or ""
        if tag == "script":
            src = d.get("src") or ""
            if src:
                self.scripts.append(src)


def detect_technologies(result: dict) -> tuple[dict, dict]:
    """
    Run all fingerprints against a fetched response.

    Args:
        result: dict from fetch_url() with keys: headers, body, cookies.

    Returns:
        (detected, versions)
        - detected: {tech_name: [source_strings, ...]}
        - versions: {tech_name: "x.y.z"}
    """
    headers: dict[str, str] = result["headers"]
    body: str = result["body"]
    cookies: str = result["cookies"]

    parser = _MetaParser()
    try:
        parser.feed(body)
    except Exception:
        pass

    detected: dict[str, list[str]] = {}

    for tech_name, sigs in FINGERPRINTS.items():
        sources: list[str] = []

        if "headers" in sigs:
            for hdr, pat in sigs["headers"].items():
                val = headers.get(hdr, "")
                if val and re.search(pat, val, re.IGNORECASE):
                    sources.append(f"header:{hdr}")

        if "cookies" in sigs:
            for pat in sigs["cookies"]:
                if re.search(pat, cookies, re.IGNORECASE):
                    sources.append("cookie")
                    break

        if "html" in sigs:
            for pat in sigs["html"]:
                if re.search(pat, body, re.IGNORECASE):
                    sources.append("html")
                    break

        if "meta" in sigs and parser.meta_generator:
            if re.search(sigs["meta"], parser.meta_generator, re.IGNORECASE):
                sources.append("meta:generator")

        if sources:
            detected[tech_name] = sources

    # Resolve implies chains
    added = True
    while added:
        added = False
        for tech_name in list(detected):
            for implied in FINGERPRINTS.get(tech_name, {}).get("implies", []):
                if implied not in detected:
                    detected[implied] = ["implied"]
                    added = True

    versions = _extract_versions(headers, body, parser, detected)
    return detected, versions


def _extract_versions(headers: dict, body: str, parser: _MetaParser,
                      detected: dict) -> dict[str, str]:
    versions: dict[str, str] = {}

    xpb = headers.get("x-powered-by", "")
    if xpb:
        m = re.search(r"PHP/([\d.]+)", xpb)
        if m:
            versions["PHP"] = m.group(1)
        m = re.search(r"ASP\.NET[\s/]*([\d.]+)", xpb)
        if m:
            versions["ASP.NET"] = m.group(1)

    v = headers.get("x-aspnet-version", "")
    if v:
        versions["ASP.NET"] = v.strip()

    srv = headers.get("server", "")
    if srv:
        for name, pat in [
            ("Nginx", r"nginx/([\d.]+)"),
            ("Apache", r"Apache/([\d.]+)"),
            ("IIS", r"Microsoft-IIS/([\d.]+)"),
            ("LiteSpeed", r"LiteSpeed/([\d.]+)"),
            ("OpenResty", r"openresty/([\d.]+)"),
        ]:
            m = re.search(pat, srv, re.IGNORECASE)
            if m:
                versions[name] = m.group(1)

    if parser.meta_generator:
        for name in ["WordPress", "Drupal", "Joomla", "Ghost", "Hugo",
                      "Jekyll", "Hexo", "TYPO3", "Pelican"]:
            m = re.search(rf"{re.escape(name)}\s+([\d.]+)",
                          parser.meta_generator, re.IGNORECASE)
            if m:
                versions[name] = m.group(1)

    if "Next.js" in detected:
        m = re.search(r'"buildId"\s*:\s*"([^"]+)"', body)
        if m:
            versions["Next.js (buildId)"] = m.group(1)

    m = re.search(r'ng-version="([\d.]+)"', body)
    if m:
        versions["Angular"] = m.group(1)

    m = re.search(r"jquery[/-]([\d.]+)", body, re.IGNORECASE)
    if m:
        versions["jQuery"] = m.group(1)

    m = re.search(r"bootstrap[/-]v?([\d.]+)", body, re.IGNORECASE)
    if m:
        versions["Bootstrap"] = m.group(1)

    sp = headers.get("microsoftsharepointteamservices", "")
    if sp:
        versions["Microsoft SharePoint"] = sp.strip()

    return versions
