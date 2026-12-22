"""Output formatters: compact one-liner (default), detailed table, JSON, CSV."""
from __future__ import annotations

import csv
import io
import json

# ---------------------------------------------------------------------------
# Color helpers
# ---------------------------------------------------------------------------

_CODES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "blue": "\033[94m",
    "magenta": "\033[95m",
    "cyan": "\033[96m",
    "white": "\033[97m",
}


def _c(text: object, color: str, use_color: bool = True) -> str:
    if not use_color:
        return str(text)
    return f"{_CODES.get(color, '')}{text}{_CODES['reset']}"


# ---------------------------------------------------------------------------
# Compact display helpers
# ---------------------------------------------------------------------------

_SHORT = {
    "Google Tag Manager": "GTM",
    "Google Analytics": "GA",
    "Google Analytics 4": "GA4",
    "Microsoft SharePoint": "SharePoint",
    "Microsoft Clarity": "Clarity",
    "Tailwind CSS": "Tailwind",
    "Service Worker": "SW",
    "Google Fonts": "GFonts",
    "Font Awesome": "FA",
    "Amazon CloudFront": "CloudFront",
    "Amazon S3": "S3",
    "Firebase Hosting": "Firebase",
    "GitHub Pages": "GH-Pages",
}

_CAT_ORDER = [
    "Web Server", "CDN / Proxy", "Security / WAF", "Hosting / PaaS",
    "Language", "Backend Framework", "JS Framework", "CSS Framework",
    "CMS", "E-Commerce", "Analytics", "Tag Manager", "A/B Testing",
    "Authentication", "Payments", "Database", "Search", "Caching",
    "Monitoring / Error Tracking", "Chat / Support", "Privacy / Consent",
    "Email", "Advertising", "Video", "Font", "Build Tool", "Other",
]


def _status_color(code: object) -> str:
    if code is None:
        return "red"
    try:
        c = int(code)
    except (TypeError, ValueError):
        return "red"
    if 200 <= c < 300:
        return "green"
    if 300 <= c < 400:
        return "yellow"
    return "red"


def _tech_label(name: str, versions: dict) -> str:
    short = _SHORT.get(name, name)
    ver = versions.get(name, "")
    if ver:
        return f"{short}:{ver}"
    return short


def _ordered_techs(detected: dict, categorized: dict, versions: dict) -> list[str]:
    cat_map: dict[str, str] = {}
    for cat, techs in categorized.items():
        for t in techs:
            cat_map[t] = cat

    def sort_key(tech: str) -> int:
        cat = cat_map.get(tech, "Other")
        try:
            return _CAT_ORDER.index(cat)
        except ValueError:
            return len(_CAT_ORDER)

    ordered = sorted(detected.keys(), key=sort_key)
    return [_tech_label(t, versions) for t in ordered]


def _redirect_display(res: dict, use_color: bool) -> str:
    """Build redirect chain string like httpx: input [301] -> target."""
    C = lambda t, col: _c(t, col, use_color)
    chain = res.get("redirect_chain", [])
    if not chain or len(chain) < 2:
        return ""

    parts = []
    for hop in chain:
        url = hop.get("url", "")
        code = hop.get("status")
        if code is not None:
            parts.append(f"{C(url, 'cyan')} {_c(f'[{code}]', _status_color(code), use_color)}")
        else:
            parts.append(C(url, "cyan"))

    return " -> ".join(parts)


# ---------------------------------------------------------------------------
# Compact one-liner (default) -- httpx style
# ---------------------------------------------------------------------------

def print_compact(res: dict, *, use_color: bool = True) -> None:
    C = lambda t, col: _c(t, col, use_color)
    url = res["url"]
    status = res["status"]
    detected = res["detected"]
    versions = res["versions"]
    categorized = res["categorized"]

    redir = _redirect_display(res, use_color)
    if redir:
        parts: list[str] = [redir]
    else:
        parts = [C(url, "cyan")]
        parts.append(_c(f"[{status}]", _status_color(status), use_color))

    if detected:
        labels = _ordered_techs(detected, categorized, versions)
        parts.append(C(f"[{', '.join(labels)}]", "white"))

    print(" ".join(parts))


# ---------------------------------------------------------------------------
# Detailed table (--detail mode)
# ---------------------------------------------------------------------------

def print_detail(res: dict, *, use_color: bool = True) -> None:
    C = lambda t, col: _c(t, col, use_color)
    divider = "-" * 70
    url = res["url"]
    status = res["status"]
    detected = res["detected"]
    versions = res["versions"]
    categorized = res["categorized"]

    print(f"\n{C(divider, 'dim')}")
    print(f" {C('TARGET', 'bold')}  {C(url, 'cyan')}")
    print(f" {C('STATUS', 'bold')}  {status}")

    redir = _redirect_display(res, use_color)
    if redir:
        print(f" {C('REDIR', 'bold')}   {redir}")

    print(C(divider, "dim"))

    if not detected:
        print(f"  {C('No technologies detected.', 'yellow')}")
        print()
        return

    for cat, techs in categorized.items():
        print(f"\n  {C(f'[ {cat} ]', 'magenta')}")
        for tech in techs:
            sources = detected[tech]
            ver = versions.get(tech, "")
            ver_str = f" {C(ver, 'green')}" if ver else ""
            src_str = C(f"  ({', '.join(sources)})", "dim")
            print(f"    {C('*', 'blue')} {C(tech, 'bold')}{ver_str}{src_str}")

    print()


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def print_summary(total: int, ok: int, err: int, unique_techs: int,
                  *, filtered: int = 0, use_color: bool = True) -> None:
    C = lambda t, col: _c(t, col, use_color)
    err_str = C(str(err), "red") if err else "0"
    filt_str = f" | {C(str(filtered), 'yellow')} filtered" if filtered else ""
    print(
        f"\n{C('[*]', 'blue')} Scanned {C(str(ok), 'green')}/{total} hosts "
        f"| {C(str(unique_techs), 'magenta')} unique techs "
        f"| {err_str} errors{filt_str}"
    )


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def build_json(all_results: list) -> list[dict]:
    out = []
    for res in sorted(all_results, key=lambda r: r["url"]):
        entry: dict = {
            "url": res["url"],
            "input_url": res.get("input_url", res["url"]),
            "status": res["status"],
            "redirect_chain": res.get("redirect_chain", []),
            "technologies": {},
            "error": res["error"],
        }
        for tech, sources in res["detected"].items():
            entry["technologies"][tech] = {
                "sources": sources,
                "version": res["versions"].get(tech),
            }
        out.append(entry)
    return out


def write_json(all_results: list, path: str | None = None) -> str:
    data = build_json(all_results)
    text = json.dumps(data, indent=2, ensure_ascii=False)
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path
    return text


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

_FIELDS = ["url", "input_url", "status", "redirect", "technology", "version",
           "category", "sources", "error"]


def write_csv(all_results: list, path: str | None = None) -> str:
    rows: list[dict] = []
    for res in sorted(all_results, key=lambda r: r["url"]):
        input_url = res.get("input_url", res["url"])
        chain = res.get("redirect_chain", [])
        redir_str = ""
        if chain and input_url != res["url"]:
            redir_str = " -> ".join(
                f"{h['url']} [{h.get('status', '')}]" for h in chain
            )

        if res["error"]:
            rows.append(dict.fromkeys(_FIELDS, ""))
            rows[-1]["url"] = res["url"]
            rows[-1]["input_url"] = input_url
            rows[-1]["error"] = res["error"]
            continue

        cat_map: dict[str, str] = {}
        for cat, techs in res["categorized"].items():
            for t in techs:
                cat_map[t] = cat

        for tech, sources in res["detected"].items():
            rows.append({
                "url": res["url"],
                "input_url": input_url,
                "status": res["status"] or "",
                "redirect": redir_str,
                "technology": tech,
                "version": res["versions"].get(tech, ""),
                "category": cat_map.get(tech, ""),
                "sources": "; ".join(sources),
                "error": "",
            })

        if not res["detected"]:
            rows.append(dict.fromkeys(_FIELDS, ""))
            rows[-1]["url"] = res["url"]
            rows[-1]["input_url"] = input_url
            rows[-1]["status"] = res["status"] or ""
            rows[-1]["redirect"] = redir_str

    if path:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=_FIELDS)
            w.writeheader()
            w.writerows(rows)
        return path

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_FIELDS)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()
