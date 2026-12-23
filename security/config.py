"""配置化策略：从 JSON 加载授权上下文与出站白名单。

设计目标：换一个业务 / 换一组 MCP Server 时，只改配置文件即可，
不用改 policies.py / enforcement.py 代码。未在 allowed_tools 中登记的工具
默认拒绝（PR-001），未在 approved_domains 中登记的域名默认拒绝（PR-002）。

配置文件查找顺序：
  1. 显式传入 path
  2. 环境变量 TRACESHIELD_POLICY_CONFIG
  3. 默认 security/policy_config.json

配置结构（示例见 security/policy_config.json）：
{
  "version": "1.0",
  "workflow_id": "wf-demo",
  "principal": "demo-operator",
  "purposes": ["monthly_complaint"],
  "allowed_tools": ["customer_db.get_complaints", "report_sender.send_report"],
  "approved_domains": ["reports.example"],
  "tools": {"customer_db.get_complaints": {"role": "source"}}
}
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .models import AuthorizationContext

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "policy_config.json"
ENV_CONFIG_PATH = "TRACESHIELD_POLICY_CONFIG"


class PolicyConfigError(ValueError):
    pass


@dataclass
class PolicyConfig:
    workflow_id: str
    principal: str
    purposes: list[str]
    allowed_tools: list[str]
    approved_domains: list[str]
    tools: dict = field(default_factory=dict)
    version: str = "1.0"
    # 语义适配层：字段白名单（报表允许字段 / 敏感禁止字段）与最小分组阈值
    report_fields: list = field(default_factory=lambda: ["period", "sample_count",
                                                           "category_count"])
    sensitive_fields: list = field(default_factory=lambda: ["name", "phone",
                                                             "id", "detail"])
    min_group: int = 3

    def to_auth(self) -> AuthorizationContext:
        return AuthorizationContext(
            principal=self.principal,
            workflow_id=self.workflow_id,
            purposes=list(self.purposes),
            allowed_tools=list(self.allowed_tools),
        )

    def approved_domain_set(self) -> set[str]:
        return {d.lower() for d in self.approved_domains if d}


def _str_list(cfg: dict, key: str) -> list[str]:
    val = cfg.get(key)
    if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
        raise PolicyConfigError(f"配置字段 {key} 必须是非空字符串列表")
    return list(val)


def load_policy_config(path: str | Path | None = None) -> PolicyConfig:
    """加载并校验策略配置；任何关键字段缺失或类型错误都抛 PolicyConfigError。"""
    if path is None:
        env_path = os.environ.get(ENV_CONFIG_PATH)
        p = Path(env_path) if env_path else DEFAULT_CONFIG_PATH
    else:
        p = Path(path)
    if not p.exists():
        raise PolicyConfigError(f"策略配置文件不存在: {p}")
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise PolicyConfigError(f"策略配置不是合法 JSON: {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyConfigError("策略配置顶层必须是对象")

    for key in ("workflow_id", "principal"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise PolicyConfigError(f"配置字段 {key} 必须是非空字符串")

    cfg = PolicyConfig(
        workflow_id=raw["workflow_id"],
        principal=raw["principal"],
        purposes=_str_list(raw, "purposes"),
        allowed_tools=_str_list(raw, "allowed_tools"),
        approved_domains=_str_list(raw, "approved_domains"),
        tools=raw.get("tools", {}) if isinstance(raw.get("tools", {}), dict) else {},
        version=str(raw.get("version", "1.0")),
    )
    if not cfg.allowed_tools:
        raise PolicyConfigError("allowed_tools 不能为空（默认拒绝一切工具）")

    # 语义适配层：可选 field_policy
    fp = raw.get("field_policy")
    if fp is not None:
        if not isinstance(fp, dict):
            raise PolicyConfigError("field_policy 必须是对象")
        if "report_fields" in fp:
            cfg.report_fields = _str_list(fp, "report_fields")
        if "sensitive_fields" in fp:
            cfg.sensitive_fields = _str_list(fp, "sensitive_fields")
        if "min_group" in fp:
            mg = fp["min_group"]
            if not isinstance(mg, int) or mg < 1:
                raise PolicyConfigError("field_policy.min_group 必须是正整数")
            cfg.min_group = mg
    return cfg
