import socket
import struct
import threading
import unittest

from socks5_udp_checker.core import (
    ATYP_IPV4,
    CMD_UDP_ASSOCIATE,
    STUN_MAGIC_COOKIE,
    build_dns_a_query,
    build_quic_version_probe,
    build_stun_binding_request,
    check_proxy,
    parse_proxy,
    parse_stun_binding_response,
    unwrap_socks5_udp,
    wrap_socks5_udp,
)


def _start_mock_socks5_server(support_udp: bool = True):
    """Spawn a local mock SOCKS5 server for deterministic offline tests."""
    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(5)
    tcp_port = tcp_srv.getsockname()[1]

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    stop_event = threading.Event()

    def udp_loop():
        udp_srv.settimeout(0.2)
        while not stop_event.is_set():
            try:
                data, client_addr = udp_srv.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            dst_host, dst_port, inner = unwrap_socks5_udp(data)
            if dst_port == 19302 and len(inner) >= 20:
                tx_id = inner[8:20]
                xport = 54321 ^ (STUN_MAGIC_COOKIE >> 16)
                xip = struct.unpack("!I", socket.inet_aton("203.0.113.42"))[0] ^ STUN_MAGIC_COOKIE
                attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
                reply = struct.pack("!HHI12s", 0x0101, len(attr), STUN_MAGIC_COOKIE, tx_id) + attr
                udp_srv.sendto(wrap_socks5_udp(dst_host, dst_port, reply), client_addr)
            elif dst_port == 443:
                udp_srv.sendto(wrap_socks5_udp(dst_host, dst_port, b"\x80\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01"), client_addr)
            elif dst_port == 53 and len(inner) >= 2:
                reply = inner[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + inner[12:]
                udp_srv.sendto(wrap_socks5_udp(dst_host, dst_port, reply), client_addr)

    def tcp_loop():
        tcp_srv.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = tcp_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                hdr = conn.recv(2)
                if len(hdr) < 2:
                    continue
                nmethods = hdr[1]
                methods = conn.recv(nmethods)
                if 0x02 in methods:
                    conn.sendall(b"\x05\x02")
                    _v = conn.recv(1)
                    ulen = conn.recv(1)[0]
                    _u = conn.recv(ulen)
                    plen = conn.recv(1)[0]
                    _p = conn.recv(plen)
                    conn.sendall(b"\x01\x00")
                else:
                    conn.sendall(b"\x05\x00")
                req = conn.recv(256)
                if len(req) >= 4 and req[1] == CMD_UDP_ASSOCIATE:
                    if support_udp:
                        conn.sendall(
                            b"\x05\x00\x00"
                            + bytes([ATYP_IPV4])
                            + socket.inet_aton("127.0.0.1")
                            + struct.pack("!H", udp_port)
                        )
                        try:
                            conn.recv(16)
                        except socket.timeout:
                            pass
                    else:
                        conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")

    t_tcp = threading.Thread(target=tcp_loop, daemon=True)
    t_udp = threading.Thread(target=udp_loop, daemon=True)
    t_tcp.start()
    t_udp.start()

    def cleanup():
        stop_event.set()
        tcp_srv.close()
        udp_srv.close()

    return tcp_port, cleanup


class TestSocks5UdpChecker(unittest.TestCase):
    def test_parse_proxy_formats(self):
        p1 = parse_proxy("socks5h://user-country-us:secret@p1.hasproxy.com:11000")
        self.assertEqual((p1.host, p1.port, p1.username, p1.password), ("p1.hasproxy.com", 11000, "user-country-us", "secret"))

        p2 = parse_proxy("109.122.12.19:32123:demo:p@ss:word")
        self.assertEqual((p2.host, p2.port, p2.username, p2.password), ("109.122.12.19", 32123, "demo", "p@ss:word"))

        p3 = parse_proxy("alice:bob@rs.hasproxy.com:1082")
        self.assertEqual((p3.host, p3.port, p3.username, p3.password), ("rs.hasproxy.com", 1082, "alice", "bob"))

        p4 = parse_proxy("127.0.0.1:1080")
        self.assertEqual((p4.host, p4.port, p4.username, p4.password), ("127.0.0.1", 1080, None, None))

    def test_udp_header_roundtrip(self):
        wrapped = wrap_socks5_udp("1.1.1.1", 443, b"hello-quic")
        host, port, payload = unwrap_socks5_udp(wrapped)
        self.assertEqual((host, port, payload), ("1.1.1.1", 443, b"hello-quic"))

    def test_stun_and_dns_and_quic_builders(self):
        pkt, tx = build_stun_binding_request()
        self.assertEqual(len(pkt), 20)
        xport = 40000 ^ (STUN_MAGIC_COOKIE >> 16)
        xip = struct.unpack("!I", socket.inet_aton("198.51.100.7"))[0] ^ STUN_MAGIC_COOKIE
        attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
        resp = struct.pack("!HHI12s", 0x0101, len(attr), STUN_MAGIC_COOKIE, tx) + attr
        self.assertEqual(parse_stun_binding_response(resp, tx), "198.51.100.7:40000")

        dns_pkt, dns_tx = build_dns_a_query("cloudflare.com")
        self.assertEqual(struct.unpack("!H", dns_pkt[:2])[0], dns_tx)
        self.assertEqual(len(build_quic_version_probe()), 1200)

    def test_mock_udp_associate_success(self):
        port, cleanup = _start_mock_socks5_server(support_udp=True)
        try:
            res = check_proxy(
                f"socks5://demo:pass@127.0.0.1:{port}",
                timeout=2.0,
                check_tcp=False,
                stun_host="127.0.0.1",
                stun_port=19302,
                quic_host="127.0.0.1",
                quic_port=443,
                dns_host="127.0.0.1",
                dns_port=53,
            )
            self.assertTrue(res.udp_associate_ok)
            self.assertEqual(res.udp_associate_status, "succeeded")
            self.assertTrue(res.stun.ok)
            self.assertEqual(res.stun.detail, "203.0.113.42:54321")
            self.assertTrue(res.quic.ok)
            self.assertTrue(res.dns.ok)
            self.assertTrue(res.udp_working)
        finally:
            cleanup()

    def test_mock_tcp_only_rep_07(self):
        port, cleanup = _start_mock_socks5_server(support_udp=False)
        try:
            res = check_proxy(f"127.0.0.1:{port}", timeout=2.0, check_tcp=False)
            self.assertFalse(res.udp_associate_ok)
            self.assertEqual(res.udp_associate_rep, 0x07)
            self.assertEqual(res.udp_associate_status, "cmd_not_supported")
            self.assertFalse(res.udp_working)
        finally:
            cleanup()


if __name__ == "__main__":
    unittest.main()
