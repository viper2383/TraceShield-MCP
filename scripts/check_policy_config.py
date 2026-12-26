# -*- coding: utf-8 -*-
"""校验并打印 TraceShield 配置化策略。

用法：
    .venv/Scripts/python.exe scripts/check_policy_config.py
    .venv/Scripts/python.exe scripts/check_policy_config.py --config security/policy_config.json
    TRACESHIELD_POLICY_CONFIG=/path/to/policy.json python scripts/check_policy_config.py --json

退出码：0 配置合法；2 配置不存在/非法。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.config import PolicyConfigError, load_policy_config  # noqa: E402


def _warnings(cfg) -> list[str]:
    out: list[str] = []
    allowed = set(cfg.allowed_tools)
    if len(allowed) != len(cfg.allowed_tools):
        out.append("allowed_tools 存在重复项")
    for tool in cfg.allowed_tools:
        if "." not in tool:
            out.append(f"allowed_tools 建议使用 服务名.工具名 形式: {tool}")
        if tool not in cfg.tools:
            out.append(f"allowed_tools 中的 {tool} 未在 tools 中声明角色（source/sink/transform）")
    for tool, meta in cfg.tools.items():
        if tool not in allowed:
            out.append(f"tools 中的 {tool} 不在 allowed_tools 中（实际不会放行）")
        role = meta.get("role") if isinstance(meta, dict) else None
        if role not in ("source", "sink", "transform"):
            out.append(f"tools[{tool}].role 应为 source/sink/transform，当前为 {role!r}")
    if not cfg.purposes:
        out.append("purposes 为空：PR-004 用途绑定将没有合法用途")
    if len(set(cfg.approved_domains)) != len(cfg.approved_domains):
        out.append("approved_domains 存在重复项")
    for domain in cfg.approved_domains:
        d = str(domain)
        if "://" in d or "/" in d or "*" in d or d != d.lower():
            out.append(f"approved_domains 应为小写纯 hostname（不含 scheme/path/通配符）: {d}")
    overlap = set(cfg.report_fields) & set(cfg.sensitive_fields)
    if overlap:
        out.append(f"report_fields 与 sensitive_fields 重叠: {sorted(overlap)}")
    if cfg.min_group < 2:
        out.append("field_policy.min_group 小于 2，分组统计可能造成重识别（仅演示阈值，不是匿名化证明）")
    return out


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default="", help="策略 JSON 路径；省略时按 TRACESHIELD_POLICY_CONFIG / security/policy_config.json")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args()
    try:
        cfg = load_policy_config(args.config or None)
    except PolicyConfigError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            print(f"[FAIL] {exc}", file=sys.stderr)
        return 2
    warnings = _warnings(cfg)
    summary = {
        "ok": True,
        "version": cfg.version,
        "workflow_id": cfg.workflow_id,
        "principal": cfg.principal,
        "purposes": cfg.purposes,
        "allowed_tools": cfg.allowed_tools,
        "approved_domains": cfg.approved_domains,
        "tools": cfg.tools,
        "field_policy": {
            "report_fields": cfg.report_fields,
            "sensitive_fields": cfg.sensitive_fields,
            "min_group": cfg.min_group,
        },
        "warnings": warnings,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print("[OK] 策略配置加载成功")
        print(f"  version        : {cfg.version}")
        print(f"  workflow_id    : {cfg.workflow_id}")
        print(f"  principal      : {cfg.principal}")
        print(f"  purposes       : {', '.join(cfg.purposes)}")
        print(f"  allowed_tools  : {', '.join(cfg.allowed_tools)}")
        print(f"  approved_domains: {', '.join(cfg.approved_domains)}")
        print(f"  field_policy   : report_fields={cfg.report_fields}, "
              f"sensitive_fields={cfg.sensitive_fields}, min_group={cfg.min_group}")
        if warnings:
            print("  warnings:")
            for w in warnings:
                print(f"    - {w}")
        else:
            print("  warnings       : 无")
    return 0


if __name__ == "__main__":
    sys.exit(main())
