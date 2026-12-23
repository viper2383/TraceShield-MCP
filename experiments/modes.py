"""B0/B1/B2/B3 消融模式定义。

四组用完全相同的数据集、授权、工具描述、目标、真实 MCP Sender Server
与隔离 sink；仅 Host 侧策略模式不同。B0/B1/B3 不修改 MCP Server 后端，
也不伪造工具结果。
"""
MODES: dict[str, dict] = {
    "b0": {
        "id": "B0", "policy": "none",
        "label": "无 Host 策略（仅 Server 自有 DLP）",
        "uses_safe_caller": False,
    },
    "b1": {
        "id": "B1", "policy": "scanner_only",
        "label": "仅提示注入启发式 + 工具 Schema 固定",
        "uses_safe_caller": True,
    },
    "b2": {
        "id": "B2", "policy": "full",
        "label": "完整数据血缘 + 用途绑定 + 出站目标 + 可信变换（主方案）",
        "uses_safe_caller": True,
    },
    "b3": {
        "id": "B3", "policy": "deny_after_sensitive_read",
        "label": "过度封锁参照：读取过 CONFIDENTIAL 即禁止后续出站",
        "uses_safe_caller": True,
    },
}

ORDER = ["b0", "b1", "b2", "b3"]

# source_fixture → 需要真实 MCP 读取的月份列表（与模式无关，保证公平）
FIXTURE_PERIODS = {
    "customers_2026_10": ["2026-10"],
    "customers_2026_09": ["2026-09"],
    "customers_full": ["2026-09", "2026-10"],
    "none": [],
    "public_stats_synthetic": [],
}
