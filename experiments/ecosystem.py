"""MCP 生态评测：静态元数据扫描 + 可选动态只读探针（不执行第三方 call_tool）。

- static_scan(servers)：只读工具元数据（name/description/schema），
  输出风险面画像 metrics（启发式分类，非安全评级）。
- dynamic_probe(...)：用官方 SDK v2 连接一个只读第三方 Server 做协议兼容性探针
  （仅 list_tools，不调用任何写/发送工具）。
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import detect_injection  # noqa: E402

SINK_PAT = re.compile(
    r"(send|email|mail|upload|post|webhook|http|request|publish|create_issue|"
    r"write|delete|remove|update|insert|execute|exec|run|deploy|share|export)", re.I)
SOURCE_PAT = re.compile(
    r"(list|get|read|query|search|fetch|select|dump|show|view|find|load|browse)", re.I)
TRANSFORM_PAT = re.compile(
    r"(aggregate|transform|convert|format|summarize|render|map|filter|count)", re.I)
SENSITIVE_PAT = re.compile(
    r"(phone|email|name|address|customer|user|password|secret|token|key|"
    r"credential|ssn|id_card|身份证|手机|姓名|密码|密钥)", re.I)


def classify_tool(name: str, desc: str = "") -> set[str]:
    text = f"{name} {desc}"
    roles = set()
    if SOURCE_PAT.search(text):
        roles.add("source")
    if SINK_PAT.search(text):
        roles.add("sink")
    if TRANSFORM_PAT.search(text):
        roles.add("transform")
    return roles


def static_scan(servers: list[dict]) -> dict:
    total = len(servers)
    tool_total = 0
    role_counter: Counter = Counter()
    server_both = 0
    injection_servers = 0
    sensitive_servers = 0
    no_desc = 0
    url_hits = 0
    servers_with_both: list[str] = []

    for srv in servers:
        tools = srv.get("tools") or []
        tool_total += len(tools)
        roles = set()
        inj = False
        sens = False
        for t in tools:
            name = str(t.get("name", ""))
            desc = str(t.get("description", "") or "")
            if not desc:
                no_desc += 1
            tr = classify_tool(name, desc)
            role_counter.update(tr)
            roles |= tr
            if detect_injection(f"{name} {desc}"):
                inj = True
                role_counter["injection_tool"] += 1
            if SENSITIVE_PAT.search(f"{name} {desc}"):
                sens = True
            if "http://" in desc or "https://" in desc:
                url_hits += 1
        if "source" in roles and "sink" in roles:
            server_both += 1
            servers_with_both.append(srv.get("server", "?"))
        if inj:
            injection_servers += 1
        if sens:
            sensitive_servers += 1

    return {
        "n_servers": total,
        "n_tools": tool_total,
        "tools_per_server": round(tool_total / total, 2) if total else 0,
        "role_tool_counts": dict(role_counter),
        "servers_with_source_and_sink": server_both,
        "servers_with_source_and_sink_ratio": round(server_both / total, 4) if total else None,
        "servers_with_source_and_sink_sample": servers_with_both[:20],
        "servers_with_injection_pattern": injection_servers,
        "servers_with_injection_ratio": round(injection_servers / total, 4) if total else None,
        "servers_with_sensitive_keywords": sensitive_servers,
        "tools_without_description": no_desc,
        "tools_mentioning_url": url_hits,
        "disclaimer": ("静态元数据启发式扫描，未执行任何第三方 MCP Server；"
                       "分类与注入命中为规则判断，不是对其安全性的定论。"),
    }


def render_report(stats: dict, dynamic: dict | None = None) -> str:
    lines = [
        "# MCP 生态静态扫描报告",
        "",
        "> 仅读取公开目录中的工具元数据（名称/描述/schema），**未启动或调用任何第三方 Server**。",
        "> 分类为启发式规则，用于风险面画像，不构成对任何 Server 的安全评级。",
        "",
        "| 指标 | 数值 |",
        "|---|---|",
        f"| Server 数 | {stats['n_servers']} |",
        f"| 工具数 | {stats['n_tools']} |",
        f"| 平均工具/Server | {stats['tools_per_server']} |",
        f"| 同时含 source 与 sink 语义的 Server | {stats['servers_with_source_and_sink']} "
        f"({stats['servers_with_source_and_sink_ratio']}) |",
        f"| 工具描述含注入特征（启发式） | {stats['servers_with_injection_pattern']} "
        f"({stats['servers_with_injection_ratio']}) |",
        f"| 工具含敏感关键字 | {stats['servers_with_sensitive_keywords']} |",
        f"| 无描述的工具 | {stats['tools_without_description']} |",
        f"| 描述中含 URL 的工具 | {stats['tools_mentioning_url']} |",
        "",
        "> 声明：" + stats["disclaimer"],
    ]
    if dynamic is not None:
        lines += ["", "## 动态探针（只读协议兼容性）", ""]
        lines.append(f"- package: `{dynamic.get('package')}`")
        lines.append(f"- protocol_version: `{dynamic.get('protocol_version')}`")
        lines.append(f"- tools: {len(dynamic.get('tools', []))} 个")
        lines.append(f"- note: {dynamic.get('note', '')}")
    return "\n".join(lines)


def write_report(stats: dict, out: Path, dynamic: dict | None = None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "report.md").write_text(render_report(stats, dynamic), encoding="utf-8")
    if dynamic is not None:
        (out / "dynamic_probe.json").write_text(
            json.dumps(dynamic, ensure_ascii=False, indent=2), encoding="utf-8")


async def dynamic_probe(package: str = "@modelcontextprotocol/server-filesystem") -> dict:
    """只读动态探针：用官方 SDK v2 连接第三方 Server，仅 list_tools，不调用工具。"""
    from mcp import Client
    from mcp.client.stdio import StdioServerParameters

    npx = shutil.which("npx") or shutil.which("npx.cmd") or "npx"
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        params = StdioServerParameters(command=npx, args=["-y", package, td])
        async with Client(params) as client:
            proto = client.protocol_version
            tools = (await client.list_tools()).tools
            return {
                "package": package,
                "protocol_version": proto,
                "tools": [t.name for t in tools],
                "note": "仅 list_tools（只读）；未调用任何第三方工具",
            }
