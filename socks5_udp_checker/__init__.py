"""Zero-dependency RFC 1928 SOCKS5 TCP + UDP (WebRTC STUN / QUIC / DNS) proxy checker."""

from .core import (
    ProxyConfig,
    ProxyCheckResult,
    UdpProbeResult,
    check_proxy,
    check_proxies_batch,
    parse_proxy,
)

__all__ = [
    "ProxyConfig",
    "ProxyCheckResult",
    "UdpProbeResult",
    "check_proxy",
    "check_proxies_batch",
    "parse_proxy",
]

__version__ = "1.0.0"
