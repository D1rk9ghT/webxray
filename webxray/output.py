"""Output formatters: colored table, JSON, CSV."""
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
# Table
# ---------------------------------------------------------------------------

def print_result(url: str, status: object, detected: dict, versions: dict,
                 categorized: dict, *, use_color: bool = True) -> None:
    C = lambda t, col: _c(t, col, use_color)
    divider = "-" * 70

    print(f"\n{C(divider, 'dim')}")
    print(f" {C('TARGET', 'bold')}  {C(url, 'cyan')}")
    print(f" {C('STATUS', 'bold')}  {status}")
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


def print_summary(all_results: list, *, use_color: bool = True) -> None:
    C = lambda t, col: _c(t, col, use_color)
    total = len(all_results)
    ok = sum(1 for r in all_results if not r["error"])
    err = total - ok
    techs: set[str] = set()
    for r in all_results:
        techs.update(r["detected"].keys())

    print(C("-" * 70, "dim"))
    print(
        f"  {C('SUMMARY', 'bold')}  {ok}/{total} scanned  |  "
        f"{C(str(len(techs)), 'green')} unique technologies  |  "
        f"{C(str(err), 'red') if err else '0'} errors"
    )
    print()


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def build_json(all_results: list) -> list[dict]:
    out = []
    for res in sorted(all_results, key=lambda r: r["url"]):
        entry: dict = {
            "url": res["url"],
            "status": res["status"],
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

_FIELDS = ["url", "status", "technology", "version", "category", "sources", "error"]


def write_csv(all_results: list, path: str | None = None) -> str:
    rows: list[dict] = []
    for res in sorted(all_results, key=lambda r: r["url"]):
        if res["error"]:
            rows.append(dict.fromkeys(_FIELDS, ""))
            rows[-1]["url"] = res["url"]
            rows[-1]["error"] = res["error"]
            continue

        cat_map: dict[str, str] = {}
        for cat, techs in res["categorized"].items():
            for t in techs:
                cat_map[t] = cat

        for tech, sources in res["detected"].items():
            rows.append({
                "url": res["url"],
                "status": res["status"] or "",
                "technology": tech,
                "version": res["versions"].get(tech, ""),
                "category": cat_map.get(tech, ""),
                "sources": "; ".join(sources),
                "error": "",
            })

        if not res["detected"]:
            rows.append(dict.fromkeys(_FIELDS, ""))
            rows[-1]["url"] = res["url"]
            rows[-1]["status"] = res["status"] or ""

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
