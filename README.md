# socks5-udp-checker

[![CI](https://github.com/voltYazilim/socks5-udp-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/voltYazilim/socks5-udp-checker/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/socks5-udp-checker.svg)](https://pypi.org/project/socks5-udp-checker/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/voltYazilim/socks5-udp-checker/blob/main/LICENSE)

**Zero-dependency Python CLI & library to verify real RFC 1928 SOCKS5 `UDP ASSOCIATE` support** — testing **WebRTC STUN (`:19302`)**, **QUIC/HTTP3 (`:443`)**, and **UDP DNS (`:53`)** alongside TCP exit IP and latency.

Many proxy providers advertise "SOCKS5" while silently returning `REP=0x07 (command not supported)` on UDP or dropping UDP relays. `socks5-udp-checker` lets you verify real UDP traffic in seconds before loading proxies into **Octo Browser**, **Dolphin{anty}**, **AdsPower**, **GoLogin**, or custom scrapers.

> **Language:** [English](#quick-start) · [Русский](#русская-версия--проверка-socks5-udp) · [Türkçe](#türkçe--socks5-udp-test-aracı)

---

## What It Tests

1. **SOCKS5 TCP `CONNECT`** — authenticates (RFC 1929 user/pass or no-auth), connects to `api.ipify.org`, measures TCP latency and exit IP.
2. **RFC 1928 `UDP ASSOCIATE` (`CMD=0x03`)** — confirms whether the gateway opens a UDP relay (`REP=0x00`) or rejects UDP (`REP=0x07 cmd_not_supported`).
3. **WebRTC STUN (`RFC 5389` on `stun.l.google.com:19302`)** — sends a real STUN Binding Request over the SOCKS5 UDP relay and decodes `XOR-MAPPED-ADDRESS` to confirm the actual UDP exit IP.
4. **QUIC / HTTP3 (`1.1.1.1:443`)** — sends a 1200-byte QUIC Long Header probe to verify UDP/443 round-trip (used by modern Chromium / antidetect browsers).
5. **UDP DNS (`1.1.1.1:53`)** — checks whether port 53 UDP passes or is filtered by anti-DDoS rules.

---

## Quick Start

Zero external packages required (100% Python standard library):

```bash
pip install socks5-udp-checker

# Check a single proxy (supports socks5://, socks5h://, user:pass@host:port, host:port:user:pass)
socks5-udp-check "socks5://USER-type-residential-country-us:PASS@p1.hasproxy.com:11000"

# Batch check from file + export JSON
socks5-udp-check -f proxies.txt -c 20 --json
```

Or install directly from source:

```bash
git clone https://github.com/voltYazilim/socks5-udp-checker.git
cd socks5-udp-checker
pip install -e .
```

### Example Output

```text
PROXY                     TCP         EXIT IP        UDP ASSOC  WEBRTC STUN                  QUIC :443          DNS :53
------------------------  ----------  -------------  ---------  ---------------------------  -----------------  ------------------
p1.hasproxy.com:11000     OK (312ms)  73.162.41.18   OK         PASS 73.162.41.18:49210      PASS reply_47B     PASS dns_reply_48B
rs.hasproxy.com:1082      OK (285ms)  98.210.14.91   cmd_not_supported  -                     -                  -
```

### Verified SOCKS5 UDP Reference Matrix ([HasProxy](https://hasproxy.com/en/protocols))

| Network | SOCKS5 Port | TCP | WebRTC STUN (`19302`) | QUIC/HTTP3 (`443`) | UDP DNS (`53`) | Best For |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **[HasProxy Residential](https://hasproxy.com/en/products/residential)** (`p1.hasproxy.com`) | `11000` (rot) / `12000` (sticky) | Yes | **Yes** | **Yes** | **Yes** | Antidetect browsers (US State/City/ASN), `$1/GB` non-expiring |
| **[HasProxy Unlimited Residential](https://hasproxy.com/en/products/unlimited-residential)** | `32123` (dedicated host) | Yes | **Yes** | **Yes** | Filtered (anti-DDoS) | Heavy scraping / Nodriver / 5 Mbps–1 Gbps unmetered |
| **[HasProxy Premium Residential](https://hasproxy.com/en/products/premium-residential)** (`rs.hasproxy.com`) | `1082` (rot & sticky 7d) | Yes | No (`TCP only`) | No | No | 60M+ cleaner pool, up to 7-day sticky, `$3/GB` |

Need a quick browser-based check? Try the free [HasProxy Online Proxy Checker](https://hasproxy.com/en/tools/proxy-checker) or review the full [Protocols & UDP Reference](https://hasproxy.com/en/protocols).

---

## Русская версия — Проверка SOCKS5 UDP

Лёгкая Python-утилита без сторонних зависимостей для живой проверки поддержки **SOCKS5 UDP (`RFC 1928 UDP ASSOCIATE`)**: тестирует **WebRTC STUN (`:19302`)**, **QUIC/HTTP3 (`:443`)** и **UDP DNS (`:53`)**, а также выходной IP по TCP.

Незаменима перед загрузкой прокси в **[Octo Browser](https://hasproxy.com/ru/integrations/octo-browser)**, **[Dolphin{anty}](https://hasproxy.com/ru/integrations/dolphin-anty)**, AdsPower и GoLogin: сразу показывает, работает ли реальный UDP или шлюз возвращает `cmd_not_supported`.

```bash
python -m socks5_udp_checker "socks5://USER-type-residential-country-us-state-california:PASS@p1.hasproxy.com:12000"
```

- Поддерживает форматы `socks5://user:pass@host:port`, `host:port:user:pass`, `user:pass@host:port`, `host:port`.
- Многопоточная проверка списков из файла (`-f proxies.txt -c 20`) и выгрузка в `--json`.
- Полезные гайды: [Протоколы и порты SOCKS5 UDP](https://hasproxy.com/ru/protocols) · [SOCKS5 vs HTTP(S) гайд](https://hasproxy.com/ru/blog/socks5-vs-http-proxies-guide) · [Настройка Octo Browser](https://hasproxy.com/ru/integrations/octo-browser).

---

## Türkçe — SOCKS5 UDP Test Aracı

Hiçbir ek kütüphane gerektirmeyen saf Python **RFC 1928 SOCKS5 TCP + UDP** doğrulama aracıdır. Proxy'lerinizin yalnızca TCP değil, gerçekten **WebRTC STUN (`:19302`)**, **QUIC/HTTP3 (`:443`)** ve **UDP DNS (`:53`)** destekleyip desteklemediğini saniyeler içinde ölçer.

- Tarayıcıdan hızlı test için: [HasProxy Ücretsiz Proxy Checker](https://hasproxy.com/tr/tools/proxy-checker)
- Detaylı port ve UDP tablosu: [HasProxy Protokoller & Portlar](https://hasproxy.com/tr/protocols)

---

## Development & Tests

```bash
python -m unittest discover -s tests -v
```

Maintained by [Volt Yazilim](https://github.com/voltYazilim) / [HasProxy](https://hasproxy.com).
