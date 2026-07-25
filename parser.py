from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from typing import Optional

import dpkt


@dataclass
class ParsedPacket:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    payload: bytes

    @property
    def is_tcp(self) -> bool:
        return self.protocol == "TCP"

    @property
    def is_udp(self) -> bool:
        return self.protocol == "UDP"


def _ip_text(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def read_packets(data: bytes) -> list[bytes]:
    """Read Ethernet frames from classic PCAP or PCAP-NG."""
    packets: list[bytes] = []
    if data[:4] in (b"\x0a\x0d\x0d\x0a",):
        reader = dpkt.pcapng.Reader(__import__("io").BytesIO(data))
    else:
        reader = dpkt.pcap.Reader(__import__("io").BytesIO(data))
    for _timestamp, frame in reader:
        packets.append(frame)
    return packets


def parse_ethernet(frame: bytes) -> Optional[ParsedPacket]:
    try:
        eth = dpkt.ethernet.Ethernet(frame)
        if not isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return None
        ip = eth.data
        transport = ip.data
        if isinstance(transport, dpkt.tcp.TCP):
            protocol = "TCP"
        elif isinstance(transport, dpkt.udp.UDP):
            protocol = "UDP"
        else:
            return None
        return ParsedPacket(
            src_ip=_ip_text(ip.src),
            dst_ip=_ip_text(ip.dst),
            protocol=protocol,
            src_port=transport.sport,
            dst_port=transport.dport,
            payload=bytes(transport.data),
        )
    except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, ValueError):
        return None


def extract_http_host(payload: bytes) -> str:
    try:
        text = payload.decode("latin1", errors="ignore")
        for line in text.split("\r\n"):
            if line.lower().startswith("host:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return ""


def extract_tls_sni(payload: bytes) -> str:
    """Extract the first SNI from a TLS ClientHello payload."""
    try:
        if len(payload) < 43 or payload[0] != 22:
            return ""
        record_len = struct.unpack("!H", payload[3:5])[0]
        body = payload[5:5 + record_len]
        if len(body) < 42 or body[0] != 1:
            return ""
        pos = 4 + 2 + 32
        session_len = body[pos]
        pos += 1 + session_len
        cipher_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2 + cipher_len
        comp_len = body[pos]
        pos += 1 + comp_len
        ext_len = struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        end = min(pos + ext_len, len(body))
        while pos + 4 <= end:
            ext_type, length = struct.unpack("!HH", body[pos:pos + 4])
            pos += 4
            ext = body[pos:pos + length]
            pos += length
            if ext_type != 0 or len(ext) < 5:
                continue
            name_len = struct.unpack("!H", ext[3:5])[0]
            return ext[5:5 + name_len].decode("idna", errors="ignore")
    except (IndexError, struct.error, UnicodeError):
        return ""
    return ""
