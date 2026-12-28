#!/usr/bin/env python3
"""抓取并检测公开 SOCKS5 代理；出口属性仅作第三方数据库估算。"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone

import requests

DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
]
ENDPOINT_RE = re.compile(r"(?:(?:socks5h?)://)?(?:[^\s/@]+@)?(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):(\d{1,5})")


def parse_endpoints(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in ENDPOINT_RE.finditer(text):
        host = match.group(1)
        clean_host = host.strip("[]")
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue
        try:
            ipaddress.ip_address(clean_host)
        except ValueError:
            if not re.fullmatch(r"(?=.{1,253}$)[a-zA-Z0-9.-]+", clean_host):
                continue
        endpoint = f"{host}:{port}"
        if endpoint not in seen:
            seen.add(endpoint)
            found.append(endpoint)
    return found


def fetch_sources(session: requests.Session, urls: list[str]) -> list[str]:
    source_lists: list[list[str]] = []
    for url in urls:
        try:
            response = session.get(url, timeout=15)
            response.raise_for_status()
            items = parse_endpoints(response.text)
            source_lists.append(items)
            print(f"[SOCKS5] 来源 {url}：获取 {len(items)} 个")
        except requests.RequestException as exc:
            print(f"[SOCKS5] 来源不可用 {url}：{exc}")

    # 轮流取各来源的节点，避免检测上限被第一个大型列表独占。
    endpoints: list[str] = []
    seen: set[str] = set()
    for index in range(max((len(items) for items in source_lists), default=0)):
        for items in source_lists:
            if index < len(items) and items[index] not in seen:
                seen.add(items[index])
                endpoints.append(items[index])
    return endpoints


def check_one(endpoint: str, timeout: float) -> dict:
    host, port = endpoint.rsplit(":", 1)
    proxy = f"socks5h://{host}:{port}"
    proxies = {"http": proxy, "https": proxy}
    result = {"endpoint": endpoint, "success": False, "exit_ip": None,
              "country": None, "country_code": None, "isp": None,
              "network_type": "unknown", "latency_ms": None}
    started = time.monotonic()
    try:
        response = requests.get(
            "https://api.ipify.org?format=json", proxies=proxies,
            timeout=timeout, headers={"User-Agent": "gate-socks5-check/1.0"},
        )
        response.raise_for_status()
        exit_ip = response.json().get("ip")
        ipaddress.ip_address(exit_ip)
        result["success"] = True
        result["exit_ip"] = exit_ip
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
    except Exception as exc:  # 单个公共代理失败不影响整轮检测
        result["error"] = f"{type(exc).__name__}: {exc}"[:240]
        return result

    return result



def enrich_network_metadata(results: list[dict]) -> None:
    """批量查询出口 IP 属性，避免逐个请求触发免费 API 速率限制。"""
    alive = [item for item in results if item.get("success") and item.get("exit_ip")]
    unique_ips = list(dict.fromkeys(item["exit_ip"] for item in alive))
    metadata: dict[str, dict] = {}
    fields = "status,country,countryCode,isp,org,proxy,hosting,mobile"
    for offset in range(0, len(unique_ips), 100):
        batch = unique_ips[offset:offset + 100]
        try:
            response = requests.post(
                f"http://ip-api.com/batch?fields={fields}",
                json=batch, timeout=20,
                headers={"User-Agent": "gate-socks5-check/1.0"},
            )
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, list):
                for ip, info in zip(batch, payload):
                    if isinstance(info, dict) and info.get("status") == "success":
                        metadata[ip] = info
        except Exception as exc:  # 元数据失败不影响 SOCKS5 可用性判断
            print(f"[SOCKS5] 出口属性批量查询失败：{type(exc).__name__}: {exc}")

    for item in alive:
        info = metadata.get(item["exit_ip"])
        if not info:
            continue
        item.update({
            "country": info.get("country"),
            "country_code": info.get("countryCode"),
            "isp": info.get("isp") or info.get("org"),
        })
        if info.get("proxy") or info.get("hosting"):
            item["network_type"] = "datacenter_or_proxy"
        elif info.get("isp"):
            # 仅是 IP 数据库推断，不能证明是家庭宽带。
            item["network_type"] = "isp_or_residential_estimate"


def main() -> None:
    urls = [x.strip() for x in os.getenv("SOCKS5_SOURCES", ",".join(DEFAULT_SOURCES)).split(",") if x.strip()]
    concurrency = max(1, min(int(os.getenv("SOCKS5_CONCURRENCY", "40")), 100))
    timeout = max(3.0, min(float(os.getenv("SOCKS5_TIMEOUT", "10")), 30.0))
    max_check = max(0, int(os.getenv("SOCKS5_MAX_CHECK", "300")))
    session = requests.Session()
    session.headers.update({"User-Agent": "gate-socks5-check/1.0"})
    candidates = fetch_sources(session, urls)
    if max_check:
        candidates = candidates[:max_check]
    print(f"[SOCKS5] 候选 {len(candidates)} 个，开始检测")

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(check_one, item, timeout) for item in candidates]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    enrich_network_metadata(results)
    alive = sorted(
        (item for item in results if item.get("success")),
        key=lambda item: (item.get("latency_ms") is None, item.get("latency_ms") or 0),
    )
    # 仅列出数据库未标记为代理/机房的 ISP 网络；这只是估算，不保证住宅属性。
    isp_estimates = [item for item in alive if item.get("network_type") == "isp_or_residential_estimate"]
    public_dir = os.getenv("PUBLIC_DIR", "./public")
    os.makedirs(public_dir, exist_ok=True)
    with open(os.path.join(public_dir, "socks5.txt"), "w", encoding="utf-8") as handle:
        handle.write("".join(f"socks5://{item['endpoint']}\n" for item in alive))
    with open(os.path.join(public_dir, "socks5-isp-estimate.txt"), "w", encoding="utf-8") as handle:
        handle.write("".join(f"socks5://{item['endpoint']}\n" for item in isp_estimates))
    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "sources": urls,
        "candidates": len(candidates),
        "checked": len(results),
        "alive": len(alive),
        "isp_or_residential_estimate": len(isp_estimates),
        "warning": "公开代理存在窃听、注入和滥用风险；网络类型来自第三方 IP 数据库估算，不等于住宅真实性证明。",
        "nodes": alive,
    }
    with open(os.path.join(public_dir, "socks5.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2)
    print(f"[SOCKS5] 检测完成：可用 {len(alive)}，ISP/住宅属性估算 {len(isp_estimates)}")
    print("[SOCKS5] 已生成 public/socks5.txt、socks5-isp-estimate.txt、socks5.json")


if __name__ == "__main__":
    main()
