from __future__ import annotations

import concurrent.futures
import dataclasses
import ipaddress
import os
import socket
import struct
import time
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

SOCKS5_VER = 0x05
AUTH_NONE = 0x00
AUTH_USERPASS = 0x02
AUTH_NO_ACCEPTABLE = 0xFF

CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

STUN_MAGIC_COOKIE = 0x2112A442

REP_MESSAGES = {
    0x00: "succeeded",
    0x01: "general_socks_server_failure",
    0x02: "connection_not_allowed",
    0x03: "network_unreachable",
    0x04: "host_unreachable",
    0x05: "connection_refused",
    0x06: "ttl_expired",
    0x07: "cmd_not_supported",
    0x08: "address_type_not_supported",
}


@dataclasses.dataclass
class ProxyConfig:
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None
    raw: str = ""

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


@dataclasses.dataclass
class UdpProbeResult:
    name: str
    target: str
    ok: bool
    latency_ms: Optional[int] = None
    detail: str = ""


@dataclasses.dataclass
class ProxyCheckResult:
    proxy: str
    tcp_ok: bool = False
    tcp_latency_ms: Optional[int] = None
    exit_ip: Optional[str] = None
    udp_associate_ok: bool = False
    udp_associate_rep: Optional[int] = None
    udp_associate_status: str = ""
    udp_relay: Optional[str] = None
    stun: Optional[UdpProbeResult] = None
    quic: Optional[UdpProbeResult] = None
    dns: Optional[UdpProbeResult] = None
    error: Optional[str] = None

    @property
    def udp_working(self) -> bool:
        return self.udp_associate_ok and any(
            probe is not None and probe.ok
            for probe in (self.stun, self.quic, self.dns)
        )

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def parse_proxy(line: str) -> ProxyConfig:
    """Parse common proxy formats:
    - socks5://user:pass@host:port
    - socks5h://user:pass@host:port
    - user:pass@host:port
    - host:port:user:pass
    - host:port
    """
    raw = line.strip()
    if not raw:
        raise ValueError("Empty proxy line")

    if "://" in raw:
        parsed = urlparse(raw)
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid proxy URL: {raw}")
        return ProxyConfig(
            host=parsed.hostname,
            port=parsed.port,
            username=unquote(parsed.username) if parsed.username is not None else None,
            password=unquote(parsed.password) if parsed.password is not None else None,
            raw=raw,
        )

    parts = raw.split(":")
    if len(parts) >= 4 and parts[1].isdigit() and "@" not in parts[0]:
        return ProxyConfig(
            host=parts[0],
            port=int(parts[1]),
            username=parts[2],
            password=":".join(parts[3:]),
            raw=raw,
        )

    if "@" in raw:
        creds, hostport = raw.rsplit("@", 1)
        user, _, pwd = creds.partition(":")
        host, _, port_str = hostport.rpartition(":")
        if not host or not port_str.isdigit():
            raise ValueError(f"Invalid user:pass@host:port format: {raw}")
        return ProxyConfig(
            host=host.strip("[]"),
            port=int(port_str),
            username=user,
            password=pwd,
            raw=raw,
        )

    if len(parts) == 2 and parts[1].isdigit():
        return ProxyConfig(host=parts[0], port=int(parts[1]), raw=raw)
    raise ValueError(f"Unsupported proxy format: {raw}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from SOCKS5 server")
        buf.extend(chunk)
    return bytes(buf)


def _encode_address(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv4Address):
            return bytes([ATYP_IPV4]) + ip.packed + struct.pack("!H", port)
        return bytes([ATYP_IPV6]) + ip.packed + struct.pack("!H", port)
    except ValueError:
        encoded = host.encode("idna")
        if len(encoded) > 255:
            raise ValueError("Hostname too long for SOCKS5 ATYP_DOMAIN")
        return bytes([ATYP_DOMAIN, len(encoded)]) + encoded + struct.pack("!H", port)


def _read_socks5_reply(sock: socket.socket) -> Tuple[int, str, int]:
    header = _recv_exact(sock, 4)
    ver, rep, _rsv, atyp = header
    if ver != SOCKS5_VER:
        raise ValueError(f"Invalid SOCKS5 reply version: {ver}")
    if atyp == ATYP_IPV4:
        addr = socket.inet_ntop(socket.AF_INET, _recv_exact(sock, 4))
    elif atyp == ATYP_IPV6:
        addr = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
    elif atyp == ATYP_DOMAIN:
        length = _recv_exact(sock, 1)[0]
        addr = _recv_exact(sock, length).decode("utf-8", errors="replace")
    else:
        raise ValueError(f"Unknown SOCKS5 ATYP: {atyp}")
    port = struct.unpack("!H", _recv_exact(sock, 2))[0]
    return rep, addr, port


def _socks5_handshake(proxy: ProxyConfig, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    sock.settimeout(timeout)

    methods = [AUTH_NONE]
    if proxy.username is not None:
        methods.append(AUTH_USERPASS)
    sock.sendall(bytes([SOCKS5_VER, len(methods), *methods]))

    ver, method = _recv_exact(sock, 2)
    if ver != SOCKS5_VER:
        sock.close()
        raise ValueError(f"Server is not SOCKS5 (version={ver})")
    if method == AUTH_NO_ACCEPTABLE:
        sock.close()
        raise PermissionError("SOCKS5 server rejected authentication methods")
    if method == AUTH_USERPASS:
        u = (proxy.username or "").encode("utf-8")
        p = (proxy.password or "").encode("utf-8")
        sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        auth_ver, status = _recv_exact(sock, 2)
        if auth_ver != 0x01 or status != 0x00:
            sock.close()
            raise PermissionError(f"SOCKS5 username/password auth failed (status={status})")
    elif method != AUTH_NONE:
        sock.close()
        raise ValueError(f"Unsupported SOCKS5 auth method selected: {method}")
    return sock


def wrap_socks5_udp(dst_host: str, dst_port: int, payload: bytes) -> bytes:
    """Wrap a UDP datagram with the RFC 1928 SOCKS5 UDP request header."""
    return b"\x00\x00\x00" + _encode_address(dst_host, dst_port) + payload


def unwrap_socks5_udp(packet: bytes) -> Tuple[str, int, bytes]:
    """Strip the RFC 1928 SOCKS5 UDP header and return (src_host, src_port, payload)."""
    if len(packet) < 10:
        raise ValueError("SOCKS5 UDP packet too short")
    atyp = packet[3]
    if atyp == ATYP_IPV4:
        host = socket.inet_ntop(socket.AF_INET, packet[4:8])
        idx = 8
    elif atyp == ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, packet[4:20])
        idx = 20
    elif atyp == ATYP_DOMAIN:
        length = packet[4]
        host = packet[5 : 5 + length].decode("utf-8", errors="replace")
        idx = 5 + length
    else:
        raise ValueError(f"Invalid UDP ATYP: {atyp}")
    port = struct.unpack("!H", packet[idx : idx + 2])[0]
    return host, port, packet[idx + 2 :]


def build_stun_binding_request() -> Tuple[bytes, bytes]:
    """Build an RFC 5389 STUN Binding Request and return (packet, tx_id)."""
    tx_id = os.urandom(12)
    pkt = struct.pack("!HHI12s", 0x0001, 0, STUN_MAGIC_COOKIE, tx_id)
    return pkt, tx_id


def parse_stun_binding_response(data: bytes, expected_tx_id: bytes) -> Optional[str]:
    """Parse an RFC 5389 STUN Binding Success Response and extract external IP:port."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != 0x0101 or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None
    offset = 20
    end = min(len(data), 20 + msg_len)
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        val = data[offset + 4 : offset + 4 + attr_len]
        offset += 4 + ((attr_len + 3) & ~3)
        if attr_type == 0x0020 and len(val) >= 8:  # XOR-MAPPED-ADDRESS
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0] ^ (STUN_MAGIC_COOKIE >> 16)
            if family == 0x01:
                xip = struct.unpack("!I", val[4:8])[0] ^ STUN_MAGIC_COOKIE
                ip_str = socket.inet_ntop(socket.AF_INET, struct.pack("!I", xip))
                return f"{ip_str}:{xport}"
        elif attr_type == 0x0001 and len(val) >= 8 and val[1] == 0x01:  # MAPPED-ADDRESS
            mport = struct.unpack("!H", val[2:4])[0]
            ip_str = socket.inet_ntop(socket.AF_INET, val[4:8])
            return f"{ip_str}:{mport}"
    return "stun_ok"


def build_dns_a_query(domain: str = "cloudflare.com") -> Tuple[bytes, int]:
    tx_id = struct.unpack("!H", os.urandom(2))[0]
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # TYPE A, CLASS IN
    return header + question, tx_id


def build_quic_version_probe() -> bytes:
    """Build a 1200-byte QUIC Long Header packet with a reserved version to elicit
    a fast QUIC Version Negotiation response from HTTP/3 endpoints (port 443)."""
    dcid = os.urandom(8)
    scid = os.urandom(8)
    # Long header (0xC0) + reserved version 0x0a0a0a0a (RFC 9000 Section 6)
    pkt = bytearray([0xC0])
    pkt += b"\x0a\x0a\x0a\x0a"
    pkt.append(len(dcid))
    pkt += dcid
    pkt.append(len(scid))
    pkt += scid
    if len(pkt) < 1200:
        pkt += b"\x00" * (1200 - len(pkt))
    return bytes(pkt)


def _probe_tcp_exit_ip(proxy: ProxyConfig, timeout: float) -> Tuple[bool, Optional[int], Optional[str], Optional[str]]:
    start = time.perf_counter()
    sock = None
    try:
        sock = _socks5_handshake(proxy, timeout)
        req = bytes([SOCKS5_VER, CMD_CONNECT, 0x00]) + _encode_address("api.ipify.org", 80)
        sock.sendall(req)
        rep, _addr, _port = _read_socks5_reply(sock)
        if rep != 0x00:
            return False, None, None, f"TCP CONNECT failed: {REP_MESSAGES.get(rep, hex(rep))}"
        sock.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        body = b"".join(chunks).decode("utf-8", errors="replace")
        exit_ip = body.split("\r\n\r\n", 1)[-1].strip().splitlines()[0].strip() if "\r\n\r\n" in body else None
        return True, elapsed_ms, exit_ip, None
    except Exception as exc:
        return False, None, None, str(exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _resolve_target_ip(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return socket.gethostbyname(host)


def _run_udp_probe(
    udp_sock: socket.socket,
    relay_addr: Tuple[str, int],
    dst_host: str,
    dst_port: int,
    payload: bytes,
    timeout: float,
) -> Tuple[bool, Optional[int], Optional[bytes], str]:
    start = time.perf_counter()
    try:
        dst_ip = _resolve_target_ip(dst_host)
        udp_sock.settimeout(timeout)
        udp_sock.sendto(wrap_socks5_udp(dst_ip, dst_port, payload), relay_addr)
        resp, _ = udp_sock.recvfrom(4096)
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        _src_h, _src_p, inner = unwrap_socks5_udp(resp)
        return True, elapsed_ms, inner, "ok"
    except socket.timeout:
        return False, None, None, "timeout"
    except Exception as exc:
        return False, None, None, str(exc)


def check_proxy(
    proxy_input: str | ProxyConfig,
    *,
    timeout: float = 6.0,
    check_tcp: bool = True,
    check_stun: bool = True,
    check_quic: bool = True,
    check_dns: bool = True,
    stun_host: str = "stun.l.google.com",
    stun_port: int = 19302,
    quic_host: str = "1.1.1.1",
    quic_port: int = 443,
    dns_host: str = "1.1.1.1",
    dns_port: int = 53,
) -> ProxyCheckResult:
    """Run full TCP + RFC 1928 SOCKS5 UDP checks against a single proxy."""
    proxy = parse_proxy(proxy_input) if isinstance(proxy_input, str) else proxy_input
    res = ProxyCheckResult(proxy=proxy.label)

    if check_tcp:
        tcp_ok, tcp_ms, exit_ip, tcp_err = _probe_tcp_exit_ip(proxy, timeout)
        res.tcp_ok = tcp_ok
        res.tcp_latency_ms = tcp_ms
        res.exit_ip = exit_ip
        if not tcp_ok and tcp_err:
            res.error = tcp_err

    ctrl_sock: Optional[socket.socket] = None
    udp_sock: Optional[socket.socket] = None
    try:
        ctrl_sock = _socks5_handshake(proxy, timeout)
        req = bytes([SOCKS5_VER, CMD_UDP_ASSOCIATE, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        ctrl_sock.sendall(req)
        rep, bnd_addr, bnd_port = _read_socks5_reply(ctrl_sock)
        res.udp_associate_rep = rep
        res.udp_associate_status = REP_MESSAGES.get(rep, f"rep_{rep}")

        if rep != 0x00:
            res.udp_associate_ok = False
            return res

        res.udp_associate_ok = True
        # Many proxies return 0.0.0.0 meaning "use the proxy's TCP host"
        relay_host = proxy.host if bnd_addr in ("0.0.0.0", "::", "") else bnd_addr
        relay_addr = (_resolve_target_ip(relay_host), bnd_port)
        res.udp_relay = f"{relay_host}:{bnd_port}"

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("0.0.0.0", 0))

        if check_stun:
            pkt, tx_id = build_stun_binding_request()
            ok, ms, inner, err = _run_udp_probe(udp_sock, relay_addr, stun_host, stun_port, pkt, timeout)
            if ok and inner:
                mapped = parse_stun_binding_response(inner, tx_id)
                res.stun = UdpProbeResult(
                    name="webrtc_stun",
                    target=f"{stun_host}:{stun_port}",
                    ok=mapped is not None,
                    latency_ms=ms,
                    detail=mapped or "invalid_stun_reply",
                )
            else:
                res.stun = UdpProbeResult(name="webrtc_stun", target=f"{stun_host}:{stun_port}", ok=False, detail=err)

        if check_quic:
            pkt = build_quic_version_probe()
            ok, ms, inner, err = _run_udp_probe(udp_sock, relay_addr, quic_host, quic_port, pkt, timeout)
            detail = f"reply_{len(inner)}B" if (ok and inner) else err
            res.quic = UdpProbeResult(
                name="quic_http3",
                target=f"{quic_host}:{quic_port}",
                ok=bool(ok and inner and len(inner) >= 7),
                latency_ms=ms,
                detail=detail,
            )

        if check_dns:
            pkt, tx_id = build_dns_a_query("cloudflare.com")
            ok, ms, inner, err = _run_udp_probe(udp_sock, relay_addr, dns_host, dns_port, pkt, timeout)
            valid_dns = bool(ok and inner and len(inner) >= 12 and struct.unpack("!H", inner[:2])[0] == tx_id)
            res.dns = UdpProbeResult(
                name="udp_dns",
                target=f"{dns_host}:{dns_port}",
                ok=valid_dns,
                latency_ms=ms,
                detail=f"dns_reply_{len(inner)}B" if valid_dns and inner else err,
            )
    except Exception as exc:
        if not res.error:
            res.error = str(exc)
    finally:
        for s in (udp_sock, ctrl_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    return res


def check_proxies_batch(
    proxies: Iterable[str | ProxyConfig],
    *,
    concurrency: int = 10,
    timeout: float = 6.0,
    check_tcp: bool = True,
    check_stun: bool = True,
    check_quic: bool = True,
    check_dns: bool = True,
) -> List[ProxyCheckResult]:
    items = list(proxies)
    if not items:
        return []
    workers = max(1, min(concurrency, len(items)))
    results: List[Optional[ProxyCheckResult]] = [None] * len(items)

    def _run(idx_item: Tuple[int, str | ProxyConfig]) -> Tuple[int, ProxyCheckResult]:
        idx, item = idx_item
        return idx, check_proxy(
            item,
            timeout=timeout,
            check_tcp=check_tcp,
            check_stun=check_stun,
            check_quic=check_quic,
            check_dns=check_dns,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for idx, res in pool.map(_run, enumerate(items)):
            results[idx] = res

    return [r for r in results if r is not None]
