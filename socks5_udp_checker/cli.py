from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import ProxyCheckResult, check_proxies_batch


def _fmt_probe(probe) -> str:
    if probe is None:
        return "-"
    if probe.ok:
        ms = f" ({probe.latency_ms}ms)" if probe.latency_ms is not None else ""
        return f"PASS {probe.detail}{ms}"
    return f"FAIL ({probe.detail})"


def _print_table(results: List[ProxyCheckResult]) -> None:
    headers = ["PROXY", "TCP", "EXIT IP", "UDP ASSOC", "WEBRTC STUN", "QUIC :443", "DNS :53"]
    rows = []
    for r in results:
        tcp_col = f"OK ({r.tcp_latency_ms}ms)" if r.tcp_ok else "FAIL"
        assoc_col = "OK" if r.udp_associate_ok else (r.udp_associate_status or "FAIL")
        rows.append(
            [
                r.proxy,
                tcp_col,
                r.exit_ip or "-",
                assoc_col,
                _fmt_probe(r.stun),
                _fmt_probe(r.quic),
                _fmt_probe(r.dns),
            ]
        )

    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)] if rows else [len(h) for h in headers]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print(fmt.format(*row))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="socks5-udp-check",
        description="Test SOCKS5 proxies for real RFC 1928 UDP ASSOCIATE support (WebRTC STUN, QUIC/HTTP3, DNS).",
    )
    parser.add_argument("proxies", nargs="*", help="Proxy strings (socks5://user:pass@host:port or host:port:user:pass)")
    parser.add_argument("-f", "--file", type=Path, help="Read proxy list from a text file (one per line)")
    parser.add_argument("-t", "--timeout", type=float, default=6.0, help="Socket timeout in seconds (default: 6.0)")
    parser.add_argument("-c", "--concurrency", type=int, default=10, help="Max concurrent workers (default: 10)")
    parser.add_argument("--no-tcp", action="store_true", help="Skip TCP exit IP test")
    parser.add_argument("--no-stun", action="store_true", help="Skip WebRTC STUN (:19302) UDP test")
    parser.add_argument("--no-quic", action="store_true", help="Skip QUIC/HTTP3 (:443) UDP test")
    parser.add_argument("--no-dns", action="store_true", help="Skip UDP DNS (:53) test")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON results")
    parser.add_argument("--version", action="version", version=f"socks5-udp-checker {__version__}")

    args = parser.parse_args(argv)

    lines: List[str] = list(args.proxies)
    if args.file:
        content = args.file.read_text(encoding="utf-8")
        for raw in content.splitlines():
            s = raw.strip()
            if s and not s.startswith("#"):
                lines.append(s)

    if not lines:
        parser.print_help()
        return 1

    results = check_proxies_batch(
        lines,
        concurrency=args.concurrency,
        timeout=args.timeout,
        check_tcp=not args.no_tcp,
        check_stun=not args.no_stun,
        check_quic=not args.no_quic,
        check_dns=not args.no_dns,
    )

    if args.as_json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        _print_table(results)

    return 0 if any(r.udp_working for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
