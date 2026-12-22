"""
webxray - Fast, fingerprint-based web technology detector.

Identifies 200+ technologies (frameworks, CMS, CDN, analytics, WAF, languages,
and more) from HTTP headers, cookies, and HTML content.
Zero external dependencies. Zero API keys. Pure Python stdlib.
"""
from __future__ import annotations

__version__ = "1.0.0"
__author__ = "hacktube5"

from .detector import detect_technologies  # noqa: F401
from .scanner import scan_url, fetch_url   # noqa: F401
