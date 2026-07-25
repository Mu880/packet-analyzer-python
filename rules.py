from __future__ import annotations

from models import AppType


class RuleManager:
    def __init__(self) -> None:
        self.blocked_ips: set[str] = set()
        self.blocked_apps: set[AppType] = set()
        self.blocked_domains: set[str] = set()

    def clear_all(self) -> None:
        self.blocked_ips.clear()
        self.blocked_apps.clear()
        self.blocked_domains.clear()

    def set_blocked_ips(self, values: list[str]) -> None:
        self.blocked_ips = {v.strip() for v in values if v.strip()}

    def set_blocked_apps(self, values: list[str]) -> None:
        self.blocked_apps = {AppType(v.upper()) for v in values}

    def set_blocked_domains(self, values: list[str]) -> None:
        self.blocked_domains = {v.lower().strip() for v in values if v.strip()}

    def add_ip(self, value: str) -> None:
        self.blocked_ips.add(value.strip())

    def add_app(self, value: str) -> AppType:
        app = AppType(value.upper())
        self.blocked_apps.add(app)
        return app

    def add_domain(self, value: str) -> None:
        self.blocked_domains.add(value.lower().strip())

    def remove_domain(self, value: str) -> None:
        self.blocked_domains.discard(value.lower().strip())

    def is_blocked(self, src_ip: str, app: AppType, hostname: str) -> bool:
        host = (hostname or "").lower()
        return (
            src_ip in self.blocked_ips
            or app in self.blocked_apps
            or any(keyword in host for keyword in self.blocked_domains)
        )

    def as_dict(self) -> dict:
        return {
            "blockedIps": sorted(self.blocked_ips),
            "blockedApps": sorted(a.value for a in self.blocked_apps),
            "blockedDomains": sorted(self.blocked_domains),
        }
