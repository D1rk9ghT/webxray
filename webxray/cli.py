"""CLI entry point -- argument parsing, threading, output dispatch."""
from __future__ import annotations

import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .scanner import scan_url
from .output import _c, print_result, print_summary, write_json, write_csv


def _load_urls(path: str) -> list[str]:
    urls: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def _read_stdin() -> list[str]:
    """Read URLs from piped stdin (non-TTY)."""
    urls: list[str] = []
    for line in sys.stdin:
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def _list_technologies() -> None:
    """Print all detectable technologies grouped by category."""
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
            methods: list[str] = []
            if "headers" in sigs:
                methods.append("headers")
            if "cookies" in sigs:
                methods.append("cookies")
            if "html" in sigs:
                methods.append("html")
            if "meta" in sigs:
                methods.append("meta")
            print(f"    {tech}  ({', '.join(methods)})")
            placed.add(tech)

    uncategorized = [t for t in FINGERPRINTS if t not in placed]
    if uncategorized:
        print("\n  [Other]")
        for tech in sorted(uncategorized):
            print(f"    {tech}")

    print(f"\n  Total: {len(FINGERPRINTS)} technologies\n")


def main(argv: list[str] | None = None) -> None:
    # Fix Windows console encoding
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
  webxray -l hosts.txt
  webxray -l hosts.txt -o results.json --json
  webxray -l hosts.txt -o techs.csv --csv
  webxray -l hosts.txt -t 20 --timeout 15
  webxray -l hosts.txt -q
  cat urls.txt | webxray --stdin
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
                    help="Save results to FILE (auto-detects format from extension, or use --json/--csv)")
    ap.add_argument("--json", action="store_true", help="JSON output format")
    ap.add_argument("--csv", action="store_true", help="CSV output format")
    ap.add_argument("-t", "--threads", type=int, default=10,
                    help="Concurrent scan threads (default: 10)")
    ap.add_argument("--timeout", type=int, default=10,
                    help="HTTP timeout per request in seconds (default: 10)")
    ap.add_argument("--retries", type=int, default=1,
                    help="Retry count for failed requests (default: 1)")
    ap.add_argument("--user-agent", metavar="UA",
                    help="Custom User-Agent header")
    ap.add_argument("--no-color", action="store_true",
                    help="Disable ANSI color codes")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="Minimal output: URL<tab>tech1, tech2, ...")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show full error details")
    ap.add_argument("--tech-list", action="store_true",
                    help="List all detectable technologies and exit")

    args = ap.parse_args(argv)
    color = not args.no_color
    C = lambda t, col: _c(t, col, color)

    if args.tech_list:
        _list_technologies()
        return

    # Auto-detect format from output extension
    if args.output and not args.json and not args.csv:
        ext = args.output.rsplit(".", 1)[-1].lower() if "." in args.output else ""
        if ext == "json":
            args.json = True
        elif ext == "csv":
            args.csv = True

    # Collect URLs
    urls: list[str] = []
    if args.url:
        urls.append(args.url.strip())
    elif args.list:
        try:
            urls = _load_urls(args.list)
        except FileNotFoundError:
            print(f"  {C('ERROR', 'red')}: file not found: {args.list}",
                  file=sys.stderr)
            sys.exit(1)
    elif args.stdin or not sys.stdin.isatty():
        urls = _read_stdin()
    else:
        ap.print_help()
        sys.exit(1)

    if not urls:
        print(f"  {C('ERROR', 'red')}: no URLs provided.", file=sys.stderr)
        sys.exit(1)

    # Banner
    if not args.quiet:
        from .fingerprints import FINGERPRINTS
        n = len(FINGERPRINTS)
        print(f"\n  {C('webxray', 'bold')} v{__version__} "
              f"-- Web Technology Detector")
        print(f"  {C(f'{n} fingerprints | zero dependencies | zero API keys', 'dim')}\n")
        print(f"  Scanning {C(str(len(urls)), 'bold')} target(s) with "
              f"{C(str(args.threads), 'bold')} thread(s)...\n")

    # Thread-safe progress counter
    lock = threading.Lock()
    done = [0]
    total = len(urls)

    all_results: list[dict] = []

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
                idx = done[0]

            if res["error"]:
                if args.verbose and not args.quiet:
                    print(f"  [{idx}/{total}] {C('ERROR', 'red')} "
                          f"{res['url']}: {res['error']}")
                elif not args.quiet:
                    print(f"  [{idx}/{total}] {C('FAIL', 'red')}  {res['url']}")
                continue

            if args.quiet:
                techs = sorted(res["detected"].keys())
                if techs:
                    print(f"{res['url']}\t{', '.join(techs)}")
            elif not args.json and not args.csv:
                if total > 1 and not args.quiet:
                    print(f"  [{idx}/{total}]", end="")
                print_result(
                    res["url"], res["status"],
                    res["detected"], res["versions"],
                    res["categorized"], use_color=color,
                )

    # Output dispatch
    if args.json:
        text = write_json(all_results, path=args.output)
        if not args.output and not args.quiet:
            print(text)
        if args.output and not args.quiet:
            print(f"\n  {C('Saved', 'green')} -> {args.output}")

    elif args.csv:
        text = write_csv(all_results, path=args.output)
        if not args.output:
            print(text)
        if args.output and not args.quiet:
            print(f"\n  {C('Saved', 'green')} -> {args.output}")

    elif args.output:
        write_json(all_results, path=args.output)
        if not args.quiet:
            print(f"  {C('Saved', 'green')} -> {args.output}")

    # Summary
    if not args.quiet and not args.json and not args.csv:
        print_summary(all_results, use_color=color)
