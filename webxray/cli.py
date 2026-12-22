"""CLI entry point -- argument parsing, threading, output dispatch."""
from __future__ import annotations

import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .scanner import scan_url
from .output import _c, print_compact, print_detail, print_summary, write_json, write_csv


_BANNER = r"""
                _
 __      _____ | |__  __  ___ __ __ _ _   _
 \ \ /\ / / _ \| '_ \ \ \/ / '__/ _` | | | |
  \ V  V /  __/| |_) | >  <| | | (_| | |_| |
   \_/\_/ \___||_.__/ /_/\_\_|  \__,_|\__, |
                                       |___/
                            made by @hacktube5"""


def _load_urls(path: str) -> list[str]:
    urls: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def _read_stdin() -> list[str]:
    urls: list[str] = []
    for line in sys.stdin:
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def _list_technologies() -> None:
    from .fingerprints import FINGERPRINTS
    from .categories import CATEGORIES

    placed: set[str] = set()
    for cat, members in CATEGORIES.items():
        in_db = [t for t in members if t in FINGERPRINTS]
        if not in_db:
            continue
        print(f"\n  [{cat}]")
        for tech in in_db:
            sigs = FINGERPRINTS[tech]
            methods = [k for k in ("headers", "cookies", "html", "meta") if k in sigs]
            print(f"    {tech}  ({', '.join(methods)})")
            placed.add(tech)

    uncategorized = [t for t in FINGERPRINTS if t not in placed]
    if uncategorized:
        print("\n  [Other]")
        for tech in sorted(uncategorized):
            print(f"    {tech}")

    print(f"\n  Total: {len(FINGERPRINTS)} technologies\n")


def main(argv: list[str] | None = None) -> None:
    if sys.platform == "win32":
        import io as _io
        try:
            sys.stdout = _io.TextIOWrapper(
                sys.stdout.buffer, encoding="utf-8", errors="replace"
            )
            sys.stderr = _io.TextIOWrapper(
                sys.stderr.buffer, encoding="utf-8", errors="replace"
            )
        except AttributeError:
            pass

    ap = argparse.ArgumentParser(
        prog="webxray",
        description="webxray -- Fast, fingerprint-based web technology detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  webxray -u https://example.com
  webxray -l hosts.txt -o results.json
  webxray -l hosts.txt -t 20 --timeout 15
  cat urls.txt | webxray --stdin
  webxray -u https://example.com --detail
  webxray --tech-list""",
    )
    ap.add_argument("-V", "--version", action="version",
                    version=f"%(prog)s {__version__}")

    inp = ap.add_mutually_exclusive_group()
    inp.add_argument("-u", "--url", help="Single URL to scan")
    inp.add_argument("-l", "--list", help="File of URLs (one per line)")
    inp.add_argument("--stdin", action="store_true",
                     help="Read URLs from stdin (pipe)")

    ap.add_argument("-o", "--output", metavar="FILE",
                    help="Save results to FILE (format from extension or --json/--csv)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--csv", action="store_true", help="CSV output")
    ap.add_argument("-t", "--threads", type=int, default=10,
                    help="Concurrent threads (default: 10)")
    ap.add_argument("--timeout", type=int, default=10,
                    help="HTTP timeout in seconds (default: 10)")
    ap.add_argument("--retries", type=int, default=1,
                    help="Retry count (default: 1)")
    ap.add_argument("--user-agent", metavar="UA",
                    help="Custom User-Agent header")
    ap.add_argument("--no-color", action="store_true",
                    help="Disable ANSI colors")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="URL<tab>techs only, no banner/summary")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show full error details")
    ap.add_argument("--detail", action="store_true",
                    help="Expanded categorized output per host")
    ap.add_argument("--tech-list", action="store_true",
                    help="List all detectable technologies and exit")

    args = ap.parse_args(argv)
    color = not args.no_color
    C = lambda t, col: _c(t, col, color)

    if args.tech_list:
        _list_technologies()
        return

    if args.output and not args.json and not args.csv:
        ext = args.output.rsplit(".", 1)[-1].lower() if "." in args.output else ""
        if ext == "json":
            args.json = True
        elif ext == "csv":
            args.csv = True

    urls: list[str] = []
    if args.url:
        urls.append(args.url.strip())
    elif args.list:
        try:
            urls = _load_urls(args.list)
        except FileNotFoundError:
            print(f"{C('[ERR]', 'red')} file not found: {args.list}",
                  file=sys.stderr)
            sys.exit(1)
    elif args.stdin or not sys.stdin.isatty():
        urls = _read_stdin()
    else:
        ap.print_help()
        sys.exit(1)

    if not urls:
        print(f"{C('[ERR]', 'red')} no URLs provided.", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        from .fingerprints import FINGERPRINTS
        n = len(FINGERPRINTS)
        print(C(_BANNER, "cyan"), end="")
        print(C(f"v{__version__}", "bold"))
        print()
        print(f"      {C(f'{n} fingerprints', 'dim')} | "
              f"{C('zero deps', 'dim')} | "
              f"{C('zero API keys', 'dim')}")
        print(f"      {C(f'{len(urls)} target(s)', 'bold')} / "
              f"{C(f'{args.threads} threads', 'bold')}")
        print()

    lock = threading.Lock()
    done = [0]
    total = len(urls)
    all_results: list[dict] = []
    unique_techs: set[str] = set()

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {
            pool.submit(scan_url, url, args.timeout, args.user_agent, args.retries): url
            for url in urls
        }
        for future in as_completed(futures):
            res = future.result()

            with lock:
                done[0] += 1
                all_results.append(res)
                unique_techs.update(res["detected"].keys())
                idx = done[0]

            if res["error"]:
                if not args.quiet:
                    if args.verbose:
                        print(f"{C('[ERR]', 'red')} {res['url']} {C(res['error'], 'dim')}")
                    else:
                        print(f"{C('[ERR]', 'red')} {res['url']}")
                continue

            if args.quiet:
                techs = sorted(res["detected"].keys())
                if techs:
                    print(f"{res['url']}\t{', '.join(techs)}")
            elif not args.json and not args.csv:
                if args.detail:
                    print_detail(
                        res["url"], res["status"],
                        res["detected"], res["versions"],
                        res["categorized"], use_color=color,
                    )
                else:
                    print_compact(
                        res["url"], res["status"],
                        res["detected"], res["versions"],
                        res["categorized"], use_color=color,
                    )

    # File/format output
    if args.json:
        text = write_json(all_results, path=args.output)
        if not args.output and not args.quiet:
            print(text)
        if args.output and not args.quiet:
            print(f"{C('[*]', 'blue')} Saved -> {args.output}")

    elif args.csv:
        text = write_csv(all_results, path=args.output)
        if not args.output:
            print(text)
        if args.output and not args.quiet:
            print(f"{C('[*]', 'blue')} Saved -> {args.output}")

    elif args.output:
        write_json(all_results, path=args.output)
        if not args.quiet:
            print(f"{C('[*]', 'blue')} Saved -> {args.output}")

    # Summary
    if not args.quiet:
        ok = sum(1 for r in all_results if not r["error"])
        err = total - ok
        print_summary(total, ok, err, len(unique_techs), use_color=color)
