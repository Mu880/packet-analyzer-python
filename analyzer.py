from __future__ import annotations

from collections import Counter

from models import AppType, BlockedFlowInfo, DpiReport, FiveTuple, Flow
from parser import extract_http_host, extract_tls_sni, parse_ethernet, read_packets
from rules import RuleManager


APP_KEYWORDS: dict[AppType, tuple[str, ...]] = {
    AppType.YOUTUBE: ("youtube", "ytimg"),
    AppType.GOOGLE: ("google", "gstatic"),
    AppType.FACEBOOK: ("facebook", "fbcdn"),
    AppType.INSTAGRAM: ("instagram",),
    AppType.TWITTER: ("twitter", "x.com"),
    AppType.TIKTOK: ("tiktok",),
    AppType.NETFLIX: ("netflix",),
    AppType.AMAZON: ("amazon",),
    AppType.GITHUB: ("github",),
    AppType.TWITCH: ("twitch",),
    AppType.WHATSAPP: ("whatsapp",),
    AppType.TELEGRAM: ("telegram",),
    AppType.REDDIT: ("reddit",),
    AppType.LINKEDIN: ("linkedin",),
    AppType.ZOOM: ("zoom",),
    AppType.DISCORD: ("discord",),
}


def classify(hostname: str, dst_port: int) -> AppType:
    host = (hostname or "").lower()
    for app, keywords in APP_KEYWORDS.items():
        if any(keyword in host for keyword in keywords):
            return app
    if dst_port == 443:
        return AppType.HTTPS
    if dst_port == 80:
        return AppType.HTTP
    if dst_port == 53:
        return AppType.DNS
    return AppType.UNKNOWN


def analyze_pcap(data: bytes, rules: RuleManager) -> DpiReport:
    frames = read_packets(data)
    flows: dict[FiveTuple, Flow] = {}
    report = DpiReport(total_packets=len(frames))

    for frame in frames:
        pkt = parse_ethernet(frame)
        if pkt is None:
            continue
        report.total_bytes += len(frame)
        report.tcp_packets += int(pkt.is_tcp)
        report.udp_packets += int(pkt.is_udp)
        key = FiveTuple(pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.protocol)
        flow = flows.setdefault(key, Flow(key))
        flow.add_packet(len(frame))
        if not flow.sni and pkt.dst_port == 443:
            flow.sni = extract_tls_sni(pkt.payload)
        if not flow.http_host and pkt.dst_port == 80:
            flow.http_host = extract_http_host(pkt.payload)
        hostname = flow.sni or flow.http_host
        if flow.app_type == AppType.UNKNOWN:
            flow.app_type = classify(hostname, pkt.dst_port)
        flow.blocked = flow.blocked or rules.is_blocked(pkt.src_ip, flow.app_type, hostname)
        if flow.blocked:
            report.dropped += 1
        else:
            report.forwarded += 1

    report.app_breakdown = dict(Counter(
        flow.app_type.value for flow in flows.values()
        for _ in range(flow.packet_count)
    ).most_common())
    report.detected_snis = sorted({f.sni for f in flows.values() if f.sni})
    for flow in flows.values():
        if flow.blocked:
            hostname = flow.sni or flow.http_host
            if flow.tuple.src_ip in rules.blocked_ips:
                reason = "IP_BLOCKED"
            elif flow.app_type in rules.blocked_apps:
                reason = f"APP_BLOCKED({flow.app_type.value})"
            else:
                reason = f"DOMAIN_BLOCKED({hostname})"
            report.blocked_flows.append(
                BlockedFlowInfo(str(flow.tuple), reason, flow.packet_count)
            )
    if not frames:
        report.warnings.append("No packets found in PCAP file.")
    return report
