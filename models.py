from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class AppType(str, Enum):
    UNKNOWN = "UNKNOWN"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    YOUTUBE = "YOUTUBE"
    GOOGLE = "GOOGLE"
    FACEBOOK = "FACEBOOK"
    INSTAGRAM = "INSTAGRAM"
    TWITTER = "TWITTER"
    TIKTOK = "TIKTOK"
    NETFLIX = "NETFLIX"
    AMAZON = "AMAZON"
    GITHUB = "GITHUB"
    TWITCH = "TWITCH"
    WHATSAPP = "WHATSAPP"
    TELEGRAM = "TELEGRAM"
    REDDIT = "REDDIT"
    LINKEDIN = "LINKEDIN"
    ZOOM = "ZOOM"
    DISCORD = "DISCORD"


@dataclass(frozen=True)
class FiveTuple:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str

    def __str__(self) -> str:
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.protocol}]"


@dataclass
class Flow:
    tuple: FiveTuple
    packet_count: int = 0
    byte_count: int = 0
    sni: str = ""
    http_host: str = ""
    app_type: AppType = AppType.UNKNOWN
    blocked: bool = False

    def add_packet(self, size: int) -> None:
        self.packet_count += 1
        self.byte_count += size


@dataclass
class BlockedFlowInfo:
    flow: str
    reason: str
    packets: int


@dataclass
class DpiReport:
    total_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    total_bytes: int = 0
    forwarded: int = 0
    dropped: int = 0
    app_breakdown: dict[str, int] = field(default_factory=dict)
    detected_snis: list[str] = field(default_factory=list)
    blocked_flows: list[BlockedFlowInfo] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
