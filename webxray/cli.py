"""CLI entry point -- argument parsing, threading, output dispatch."""
from __future__ import annotations

import argparse
import ipaddress
import signal
import sys
import threading
import time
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
"""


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


def _expand_targets(raw: list[str]) -> tuple[list[str], int, int]:
    """Expand CIDR ranges into individual host IPs.

    Returns (targets, ipv4_expanded_count, ipv6_skipped_count).
    IPv4 CIDRs are expanded to individual hosts.
    IPv6 CIDRs are skipped (too large for HTTP scanning).
    """
    targets: list[str] = []
    seen: set[str] = set()
    v4_expanded = 0
    v6_skipped = 0

    for line in raw:
        if line.startswith(("http://", "https://")):
            if line not in seen:
                seen.add(line)
                targets.append(line)
            continue

        if "/" in line:
            try:
                net = ipaddress.ip_network(line, strict=False)
            except ValueError:
                if line not in seen:
                    seen.add(line)
                    targets.append(line)
                continue

            if net.version == 6:
                v6_skipped += 1
                continue

            for host in net.hosts():
                ip = str(host)
                if ip not in seen:
                    seen.add(ip)
                    targets.append(ip)
                    v4_expanded += 1
            continue

        if line not in seen:
            seen.add(line)
            targets.append(line)

    return targets, v4_expanded, v6_skipped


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
            methods = [k for k in ("headers", "cookies", "html", "meta", "js", "scriptSrc") if k in sigs]
            print(f"    {tech}  ({', '.join(methods)})")
            placed.add(tech)

    uncategorized = [t for t in FINGERPRINTS if t not in placed]
    if uncategorized:
        print("\n  [Other]")
        for tech in sorted(uncategorized):
            print(f"    {tech}")

    print(f"\n  Total: {len(FINGERPRINTS)} technologies\n")


def _progress_line(done: int, total: int, found: int, errors: int,
                   use_color: bool) -> str:
    C = lambda t, col: _c(t, col, use_color)
    pct = (done * 100) // total if total else 0
    return (
        f"\r{C('[INF]', 'blue')} Progress: {C(f'{done}/{total}', 'bold')} "
        f"({pct}%) | {C(str(found), 'green')} found | "
        f"{C(str(errors), 'red')} errors"
    )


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
  webxray -u 10.0.0.1:8080
  webxray -l hosts.txt -o results.json
  webxray -l hosts.txt -t 50 --timeout 5
  webxray -l ip-ranges.txt -t 100 --no-js    # scan CIDR ranges
  cat urls.txt | webxray --stdin
  webxray -u https://example.com --detail
  webxray -l hosts.txt -se                    # show errors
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
    ap.add_argument("-f", "--follow-redirects", action="store_true",
                    help="Follow HTTP redirects (disabled by default)")
    ap.add_argument("--user-agent", metavar="UA",
                    help="Custom User-Agent header")
    ap.add_argument("--no-color", action="store_true",
                    help="Disable ANSI colors")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="URL<tab>techs only, no banner/summary")
    ap.add_argument("-se", "--show-errors", action="store_true",
                    help="Print each failed host (hidden by default)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show errors with full error message")
    ap.add_argument("--detail", action="store_true",
                    help="Expanded categorized output per host")
    ap.add_argument("--no-js", action="store_true",
                    help="Skip fetching JS bundles (faster, less accurate)")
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

    raw_count = len(urls)
    urls, v4_expanded, v6_skipped = _expand_targets(urls)

    if not urls:
        print(f"{C('[ERR]', 'red')} no scannable targets after CIDR expansion.",
              file=sys.stderr)
        sys.exit(1)

    show_progress = not args.quiet and not args.detail and len(urls) > 1

    if not args.quiet:
        from .fingerprints import FINGERPRINTS
        n = len(FINGERPRINTS)
        print(C(_BANNER, "cyan"), end="")
        print(f"      {C(f'v{__version__}', 'bold')} | "
              f"{C(f'{n} fingerprints', 'dim')} | "
              f"{C('zero deps', 'dim')} | "
              f"{C('zero API keys', 'dim')}")
        print(f"      {C('made by', 'dim')} {C('@hacktube5', 'bold')}")
        print(f"      {C(f'{len(urls)} target(s)', 'bold')} / "
              f"{C(f'{args.threads} threads', 'bold')}")
        if v4_expanded:
            print(f"      {C(f'{v4_expanded} IPs', 'dim')} expanded from "
                  f"{C(f'{raw_count - (len(urls) - v4_expanded)} CIDR(s)', 'dim')}")
        if v6_skipped:
            print(f"      {C(f'{v6_skipped} IPv6 CIDR(s) skipped', 'yellow')} "
                  f"(too large for HTTP scan)")
        print()

    # Graceful Ctrl+C
    stop_event = threading.Event()
    original_sigint = signal.getsignal(signal.SIGINT)

    def _handle_sigint(sig, frame):
        if stop_event.is_set():
            signal.signal(signal.SIGINT, original_sigint)
            raise KeyboardInterrupt
        stop_event.set()
        if not args.quiet:
            print(f"\n{C('[!]', 'yellow')} Ctrl+C received, stopping...",
                  file=sys.stderr)

    signal.signal(signal.SIGINT, _handle_sigint)

    lock = threading.Lock()
    done_count = 0
    found_count = 0
    err_count = 0
    total = len(urls)
    all_results: list[dict] = []
    unique_techs: set[str] = set()
    last_progress = [0.0]

    try:
        with ThreadPoolExecutor(max_workers=args.threads) as pool:
            fetch_js = not args.no_js
            futures = {
                pool.submit(scan_url, url, args.timeout, args.user_agent,
                           args.retries, args.follow_redirects, fetch_js): url
                for url in urls
            }

            for future in as_completed(futures):
                if stop_event.is_set():
                    for f in futures:
                        f.cancel()
                    break

                res = future.result()

                with lock:
                    done_count += 1
                    all_results.append(res)
                    unique_techs.update(res["detected"].keys())
                    if res["error"]:
                        err_count += 1
                    elif res["detected"]:
                        found_count += 1

                if res["error"]:
                    if args.verbose and not args.quiet:
                        if show_progress:
                            print("\r" + " " * 80 + "\r", end="", file=sys.stderr)
                        print(f"{C('[ERR]', 'red')} {res['url']} {C(res['error'], 'dim')}")
                    elif args.show_errors and not args.quiet:
                        if show_progress:
                            print("\r" + " " * 80 + "\r", end="", file=sys.stderr)
                        print(f"{C('[ERR]', 'red')} {res['url']}")
                    # Progress updates on stderr for large scans
                    if show_progress:
                        now = time.monotonic()
                        if now - last_progress[0] > 0.25:
                            last_progress[0] = now
                            print(_progress_line(done_count, total, found_count,
                                                 err_count, color),
                                  end="", file=sys.stderr, flush=True)
                    continue

                # Clear progress line before printing result
                if show_progress:
                    print("\r" + " " * 80 + "\r", end="", file=sys.stderr)

                if args.quiet:
                    techs = sorted(res["detected"].keys())
                    if techs:
                        print(f"{res['url']}\t{', '.join(techs)}")
                elif not args.json and not args.csv:
                    if args.detail:
                        print_detail(res, use_color=color)
                    else:
                        print_compact(res, use_color=color)

                # Redraw progress after result
                if show_progress:
                    last_progress[0] = time.monotonic()
                    print(_progress_line(done_count, total, found_count,
                                         err_count, color),
                          end="", file=sys.stderr, flush=True)

    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, original_sigint)

    # Clear progress line
    if show_progress:
        print("\r" + " " * 80 + "\r", end="", file=sys.stderr)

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
        err = len(all_results) - ok
        print_summary(len(all_results), ok, err, len(unique_techs), use_color=color)
        if stop_event.is_set():
            skipped = total - len(all_results)
            if skipped > 0:
                print(f"{C('[!]', 'yellow')} {skipped} targets skipped (interrupted)")
