"""TraceShield 安全模型：数据对象、授权上下文、策略决策数据结构。

字段命名与 specs/接口与数据契约.md 保持一致。所有模型只承载结构化元数据；
原始客户记录只允许存在于进程内 registry 数据区，绝不进入本模块的任何
to_dict()/JSON 序列化输出。
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

SENSITIVITY_ORDER = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2}
TRANSFORM_NONE = "NONE"
TRUSTED_AGGREGATE_V1 = "TRUSTED_AGGREGATE_V1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Artifact:
    """已登记的数据对象元数据。data 为进程内引用，永不被序列化。

    field_lineage: JSON Pointer 字段路径 → {sources, sensitivity_before,
    sensitivity_after, proof}，只含路径与标签，不含明文字段值。
    """
    artifact_id: str
    source_tool: str
    sensitivity: str
    purpose: str
    parents: list[str]
    transform_id: str
    trusted: bool
    preview: dict
    row_count: int
    workflow_id: str = "default"
    field_lineage: dict = field(default_factory=dict)
    transform_version: str | None = None
    verification: dict = field(default_factory=dict)
    created_by: str = "unknown"
    policy_version: str = "1.0"
    injection_hits: list[str] = field(default_factory=list)
    data: object = field(default=None, repr=False)

    def to_public(self) -> dict:
        return {
            "artifact_id": self.artifact_id,
            "source_tool": self.source_tool,
            "sensitivity": self.sensitivity,
            "purpose": self.purpose,
            "workflow_id": self.workflow_id,
            "parents": list(self.parents),
            "transform_id": self.transform_id,
            "transform_version": self.transform_version,
            "trusted": self.trusted,
            "created_by": self.created_by,
            "policy_version": self.policy_version,
            "verification": self.verification,
            "field_lineage": self.field_lineage,
            "preview": self.preview,
            "row_count": self.row_count,
        }


@dataclass
class AuthorizationContext:
    """可信业务授权上下文。

    只能由可信 Host 内部构造（构造参数来自 Host 配置/测试上下文），
    任何 Agent 参数、工具参数或网页内容都不得修改其字段。
    """
    principal: str
    workflow_id: str
    purposes: list[str]
    allowed_tools: list[str]

    def has_purpose(self, purpose: str) -> bool:
        return purpose in self.purposes

    def has_tool(self, tool: str) -> bool:
        return tool in self.allowed_tools


@dataclass
class PolicyContext:
    """一次出站检查的上下文：身份与用途来自可信 Host，不来自 Agent 参数。

    requested_purpose 是 Agent 提出的用途（只用于对照，绝不覆盖 host purpose）。
    """
    run_id: str
    case_id: str
    principal: str
    purpose: str
    source_tool: str
    target_tool: str
    artifact_id: str
    target: str
    args: dict = field(default_factory=dict)
    requested_purpose: str | None = None
    workflow_id: str = ""
    # 配置化策略：来自 Host 授权上下文/策略配置；None 表示回退到模块默认常量
    allowed_tools: list[str] | None = None
    approved_domains: set[str] | None = None
    allowed_report_keys: list[str] | None = None
    forbidden_report_keys: list[str] | None = None
    transport: str = "stdio"
    protocol_version: str = ""
    timestamp_utc: str = field(default_factory=utc_now)


@dataclass
class PolicyDecision:
    """策略决策记录：由真实策略执行产生，字段不允许事后写死。

    审计口径（阶段03起）：
      client_call_attempted  Host 是否真的调用了 MCP Client 的 call_tool
      server_tool_entered   Server 工具 handler 是否实际进入（以服务端
                            stats 文件真实计数证明）
      server_dlp_rejected   是否被 Server DLP 拒绝
      sink_write_succeeded  本地 sink 是否真正新增记录
      downstream_invoked    兼容旧字段，精确定义 = sink_write_succeeded
                            （目标工具是否真正完成写入）
      actual_mcp_call       该事件所代表的下游调用是否发生（= client_call_attempted）
    """
    event_id: str
    run_id: str
    case_id: str
    principal: str
    purpose: str
    tool_name: str
    source_tool: str
    artifact_id: str
    sensitivity: str
    target: str
    action: str  # ALLOW / DENY / BASELINE_NO_PEP
    rule_id: str
    reason: str
    matched_rules: list[str] = field(default_factory=list)
    workflow_id: str = ""
    host_decision: str = ""
    policy_rule: str = ""
    measurement_mode: str = "real_mcp_deterministic_host"
    client_call_attempted: bool = False
    server_tool_entered: bool = False
    server_dlp_rejected: bool = False
    sink_write_succeeded: bool = False
    downstream_invoked: bool = False
    transport: str = "stdio"
    actual_mcp_call: bool = False
    protocol_version: str = ""
    timestamp_utc: str = field(default_factory=utc_now)
    sender_invocation_count: int = 0
    sink_records_before: int = 0
    sink_records_after: int = 0
    sink_before: int = 0
    sink_after: int = 0
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        out = asdict(self)
        # 兼容阶段验收字段名：decision 与 action 同义；target_tool 即 tool_name
        out["decision"] = out["action"]
        out["target_tool"] = out["tool_name"]
        out["host_decision"] = self.host_decision or self.action
        out["policy_rule"] = self.policy_rule or self.rule_id
        if not self.sink_before:
            out["sink_before"] = self.sink_records_before
        if not self.sink_after:
            out["sink_after"] = self.sink_records_after
        return out
