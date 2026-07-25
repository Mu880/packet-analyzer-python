from __future__ import annotations

from dataclasses import asdict
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, Query, UploadFile

from analyzer import analyze_pcap
from models import AppType
from rules import RuleManager

app = FastAPI(title="Python DPI Packet Analyzer", version="1.0.0")
rules = RuleManager()


@app.get("/api/dpi/health")
def health() -> dict:
    return {"status": "UP", "service": "DPI Engine - Python"}


@app.post("/api/dpi/analyze")
async def analyze(
    file: Annotated[UploadFile, File(...)],
    block_apps: Annotated[list[str] | None, Query(alias="blockApps")] = None,
    block_ips: Annotated[list[str] | None, Query(alias="blockIps")] = None,
    block_domains: Annotated[list[str] | None, Query(alias="blockDomains")] = None,
) -> dict:
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="PCAP file is empty")
    try:
        rules.clear_all()
        rules.set_blocked_apps(block_apps or [])
        rules.set_blocked_ips(block_ips or [])
        rules.set_blocked_domains(block_domains or [])
        return asdict(analyze_pcap(data, rules))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc


@app.get("/api/dpi/rules")
def get_rules() -> dict:
    return rules.as_dict()


@app.post("/api/dpi/rules/ip")
def add_ip(body: dict[str, str]) -> dict:
    value = body.get("ip", "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="IP address required")
    rules.add_ip(value)
    return {"message": f"Blocked IP added: {value}"}


@app.post("/api/dpi/rules/app")
def add_app(body: dict[str, str]) -> dict:
    try:
        app_type = rules.add_app(body.get("app", ""))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={
            "error": "Unknown app type",
            "validApps": [item.value for item in AppType],
        }) from exc
    return {"message": f"Blocked app added: {app_type.value}"}


@app.post("/api/dpi/rules/domain")
def add_domain(body: dict[str, str]) -> dict:
    value = body.get("domain", "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="Domain keyword required")
    rules.add_domain(value)
    return {"message": f"Blocked domain added: {value}"}


@app.delete("/api/dpi/rules")
def clear_rules() -> dict:
    rules.clear_all()
    return {"message": "All rules cleared"}


@app.delete("/api/dpi/rules/domain/{name}")
def remove_domain(name: str) -> dict:
    rules.remove_domain(name)
    return {"message": f"Unblocked domain: {name}", "blockedDomains": sorted(rules.blocked_domains)}
