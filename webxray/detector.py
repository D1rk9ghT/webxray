"""Detection engine -- matches fingerprints against HTTP responses, JS bundles, and extracts versions."""
from __future__ import annotations

import re
from html.parser import HTMLParser

from .fingerprints import FINGERPRINTS


class _MetaParser(HTMLParser):
    """Extract <meta name="generator">, <script src>, inline scripts, and <link> from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.meta_generator: str = ""
        self.scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script: bool = False
        self._script_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = dict(attrs)
        if tag == "meta" and (d.get("name") or "").lower() == "generator":
            self.meta_generator = d.get("content") or ""
        if tag == "script":
            src = d.get("src") or ""
            if src:
                self.scripts.append(src)
            else:
                self._in_script = True
                self._script_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            self._in_script = False
            content = "".join(self._script_buf)
            if content.strip():
                self.inline_scripts.append(content)


def detect_technologies(result: dict, *,
                        js_content: str = "",
                        script_srcs: list[str] | None = None,
                        ) -> tuple[dict, dict]:
    """
    Run all fingerprints against a fetched response and optional JS content.

    Args:
        result: dict from fetch_url() with keys: headers, body, cookies.
        js_content: concatenated content of fetched JS bundle files.
        script_srcs: raw script src attribute values from HTML.

    Returns:
        (detected, versions)
        - detected: {tech_name: [source_strings, ...]}
        - versions: {tech_name: "x.y.z"}
    """
    headers: dict[str, str] = result["headers"]
    body: str = result["body"]
    cookies: str = result["cookies"]

    if script_srcs is None:
        script_srcs = []

    parser = _MetaParser()
    try:
        parser.feed(body)
    except Exception:
        pass

    all_script_srcs = list(set(parser.scripts + script_srcs))
    script_src_text = " ".join(all_script_srcs)

    inline_js = "\n".join(parser.inline_scripts)

    detected: dict[str, list[str]] = {}

    for tech_name, sigs in FINGERPRINTS.items():
        sources: list[str] = []

        # --- HTTP headers ---
        if "headers" in sigs:
            for hdr, pat in sigs["headers"].items():
                val = headers.get(hdr, "")
                if val and re.search(pat, val, re.IGNORECASE):
                    sources.append(f"header:{hdr}")

        # --- Cookies ---
        if "cookies" in sigs:
            for pat in sigs["cookies"]:
                if re.search(pat, cookies, re.IGNORECASE):
                    sources.append("cookie")
                    break

        # --- HTML body ---
        if "html" in sigs:
            for pat in sigs["html"]:
                if re.search(pat, body, re.IGNORECASE):
                    sources.append("html")
                    break

        # --- Meta generator ---
        if "meta" in sigs and parser.meta_generator:
            if re.search(sigs["meta"], parser.meta_generator, re.IGNORECASE):
                sources.append("meta:generator")

        # --- Script src URLs ---
        if "scriptSrc" in sigs and script_src_text:
            for pat in sigs["scriptSrc"]:
                if re.search(pat, script_src_text, re.IGNORECASE):
                    sources.append("script")
                    break

        # --- JS bundle content ---
        if "js" in sigs and (js_content or inline_js):
            combined_js = js_content + "\n" + inline_js if inline_js else js_content
            for pat in sigs["js"]:
                if re.search(pat, combined_js):
                    sources.append("js")
                    break

        if sources:
            detected[tech_name] = sources

    # URL-based detections
    page_url = result.get("url", "")
    if re.search(r'\.github\.io(?:/|$)', page_url, re.IGNORECASE):
        detected.setdefault("GitHub Pages", []).append("url")

    # Resolve implies chains
    added = True
    while added:
        added = False
        for tech_name in list(detected):
            for implied in FINGERPRINTS.get(tech_name, {}).get("implies", []):
                if implied not in detected:
                    detected[implied] = ["implied"]
                    added = True

    versions = _extract_versions(headers, body, parser, detected, js_content)
    return detected, versions


def _extract_versions(headers: dict, body: str, parser: _MetaParser,
                      detected: dict, js_content: str = "") -> dict[str, str]:
    versions: dict[str, str] = {}

    # --- Header-based versions ---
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

    # --- Meta generator versions ---
    if parser.meta_generator:
        for name in ["WordPress", "Drupal", "Joomla", "Ghost", "Hugo",
                      "Jekyll", "Hexo", "TYPO3", "Pelican"]:
            m = re.search(rf"{re.escape(name)}\s+([\d.]+)",
                          parser.meta_generator, re.IGNORECASE)
            if m:
                versions[name] = m.group(1)

    # --- HTML body versions ---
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

    # --- JS bundle versions ---
    if js_content:
        _extract_js_versions(js_content, detected, versions)

    return versions


def _extract_js_versions(js: str, detected: dict, versions: dict) -> None:
    """Extract technology versions from JS bundle content."""

    if "React" in detected and "React" not in versions:
        m = re.search(
            r'SECRET_INTERNALS_DO_NOT_USE_OR_YOU_WILL_BE_FIRED[^}]{0,200}?'
            r'version\s*:\s*["\'](\d+\.\d+\.\d+)',
            js,
        )
        if not m:
            m = re.search(r'ReactVersion\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'bundleType\s*:\s*\d+\s*,\s*version\s*:\s*["\'](\d+\.\d+\.\d+)',
                js,
            )
        if not m:
            m = re.search(
                r'["\']react["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if m:
            versions["React"] = m.group(1)

    if "React Router" in detected and "React Router" not in versions:
        m = re.search(
            r'["\']react-router["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
            js,
        )
        if not m:
            m = re.search(r'React Router\s+v?(\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'UNSAFE_NavigationContext[^}]{0,300}?["\'](\d+\.\d+\.\d+)["\']',
                js,
            )
        if m:
            versions["React Router"] = m.group(1)

    if "Apollo" in detected and "Apollo" not in versions:
        m = re.search(r'@apollo/client@(\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'["\']@?apollo[/\-]client["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if not m:
            m = re.search(
                r'ApolloClient[^}]{0,200}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if m:
            versions["Apollo"] = m.group(1)

    if "Vue.js" in detected and "Vue.js" not in versions:
        m = re.search(r'Vue\.version\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'["\']vue["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if not m:
            m = re.search(r'__VUE_VERSION__\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if m:
            versions["Vue.js"] = m.group(1)

    if "Angular" in detected and "Angular" not in versions:
        m = re.search(r'VERSION\s*=.*?full\s*:\s*["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'@angular/core@(\d+\.\d+\.\d+)', js,
            )
        if m:
            versions["Angular"] = m.group(1)

    if "jQuery" in detected and "jQuery" not in versions:
        m = re.search(r'jQuery\s+v?(\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(r'fn\.jquery\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if m:
            versions["jQuery"] = m.group(1)

    if "Svelte / SvelteKit" in detected and "Svelte / SvelteKit" not in versions:
        m = re.search(
            r'["\']svelte["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
            js,
        )
        if m:
            versions["Svelte / SvelteKit"] = m.group(1)

    if "Next.js" in detected and "Next.js" not in versions:
        m = re.search(r'Next\.js\s+v?(\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'["\']next["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if m:
            versions["Next.js"] = m.group(1)

    if "Nuxt.js" in detected and "Nuxt.js" not in versions:
        m = re.search(r'Nuxt\.js\s+v?(\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'["\']nuxt["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if m:
            versions["Nuxt.js"] = m.group(1)

    if "Lodash" in detected and "Lodash" not in versions:
        m = re.search(r'lodash\.VERSION\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(r'VERSION\s*=\s*["\'](\d+\.\d+\.\d+)["\'].*?lodash', js)
        if m:
            versions["Lodash"] = m.group(1)

    if "Moment.js" in detected and "Moment.js" not in versions:
        m = re.search(r'momentVersion\s*=\s*["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(
                r'["\']moment["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
                js,
            )
        if m:
            versions["Moment.js"] = m.group(1)

    if "Sentry" in detected and "Sentry" not in versions:
        m = re.search(r'Sentry[^}]{0,100}?version["\s:]+["\'](\d+\.\d+\.\d+)', js)
        if not m:
            m = re.search(r'@sentry/browser@(\d+\.\d+\.\d+)', js)
        if m:
            versions["Sentry"] = m.group(1)

    if "Remix" in detected and "Remix" not in versions:
        m = re.search(
            r'["\']@remix-run/react["\'][^}]{0,80}?version["\s:]+["\'](\d+\.\d+\.\d+)',
            js,
        )
        if m:
            versions["Remix"] = m.group(1)
