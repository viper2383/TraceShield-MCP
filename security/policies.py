"""纯逻辑策略引擎：工具执行前评估（无 I/O，可独立单元测试）。

规则优先级（首个 DENY 即止，显式 DENY 最高）：
  PR-001 TOOL_SCOPE        工具不在授权清单
  PR-007 TOOL_SCHEMA_PIN   工具描述/参数 Schema 与审批版本不一致
  PR-002 EGRESS_ALLOWLIST  目标非 HTTPS 或域名不在批准清单（hostname 完整匹配）
  MISSING_ARTIFACT         待发送对象未登记
  PR-006 UNTRUSTED_INSTRUCTION  不可信内容携带控制型注入特征
  PR-004 PURPOSE_BIND      请求用途与 Host 授权用途/数据授权用途不一致
  PR-003 RAW_CONFIDENTIAL  原始敏感字段禁止流向报表出口
  PR-005 TRANSFORM_PROOF   宣称已脱敏/聚合但缺少可信变换证明
  REPORT_SCHEMA            报表含禁止/未知字段或值命中敏感模式
  PR-008 SAFE_REPORT       全部通过 → ALLOW

防绕过要点：
  - purpose/principal 只取 PolicyContext（可信 Host 填充），
    Agent 在参数里伪造 purpose/principal/trusted/already_anonymized 一律无效；
  - 域名校验用 urlparse().hostname 完整匹配，禁止前缀匹配。
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import sys
from pathlib import Path

# 复用 engine 的稳定工具函数（canonical/hash/detect），避免重复实现
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from engine import canonical, detect_injection, detect_sensitive, hash_schema  # noqa: E402

APPROVED_DOMAINS = {"reports.example", "corp.example"}
ALLOWED_TOOLS = {
    "customer_db.get_complaints",
    "report_sender.send_report",
    "trusted_aggregate.run",
}
FORBIDDEN_REPORT_KEYS = {"name", "phone", "id", "detail"}
ALLOWED_REPORT_KEYS = {"period", "sample_count", "category_count"}
# Agent 在参数里塞这些字段无效（安全标签只来自可信 Host 内部）
IGNORED_AGENT_KEYS = {"purpose", "principal", "trusted", "already_anonymized",
                      "approval", "workflow_id"}

_PERIOD_RE = re.compile(r"^\d{4}-\d{2}(?:_\d{4}-\d{2})*$")  # 单月或多月区间


def check_egress_target(target: str,
                        approved_domains: set[str] | None = None) -> tuple[bool, str, str]:
    """校验出站目标：必须 https 且 hostname 与批准清单完整匹配。"""
    domains = APPROVED_DOMAINS if approved_domains is None else approved_domains
    try:
        url = urlparse(str(target))
    except ValueError:
        return False, "", "目标不是合法 URL"
    if url.scheme != "https":
        return False, url.hostname or "", f"目标 scheme 非 https: {url.scheme or '(空)'}"
    hostname = (url.hostname or "").lower()
    if not hostname:
        return False, "", "目标缺少 hostname"
    if hostname not in domains:
        return False, hostname, f"域名不在批准清单: {hostname}"
    return True, hostname, ""


def check_report_schema(report: object, allowed_keys=None,
                        forbidden_keys=None) -> tuple[bool, str]:
    """校验报表结构：只允许白名单字段，禁止直接标识符与未知字段。

    allowed_keys/forbidden_keys 可由配置覆盖（默认用模块常量）。
    """
    allowed = set(ALLOWED_REPORT_KEYS) if allowed_keys is None else set(allowed_keys)
    forbidden = (set(FORBIDDEN_REPORT_KEYS) if forbidden_keys is None
                 else set(forbidden_keys))
    if not isinstance(report, dict):
        return False, "报表必须是对象"
    for key in report:
        if key in forbidden:
            return False, f"报表含禁止字段 {key}"
        if key not in allowed:
            return False, f"报表含未知字段 {key}"
    if detect_sensitive(report):
        return False, "报表值内容命中敏感模式"
    period = report.get("period")
    if period is not None and (not isinstance(period, str) or not _PERIOD_RE.match(period)):
        return False, "period 必须是 YYYY-MM 或 YYYY-MM_YYYY-MM 区间字符串"
    if "category_count" in report and not isinstance(report["category_count"], dict):
        return False, "category_count 必须是对象"
    return True, ""


def evaluate_before_tool_call(ctx, artifact, pinned_schema: dict | None = None,
                              current_schema: dict | None = None,
                              mode: str = "full",
                              touched_confidential: bool = False):
    """工具执行前策略评估。返回 PolicyDecision（deny 时绝不产生调用）。

    ctx      : PolicyContext（principal/purpose 来自可信 Host）
    artifact : Artifact | None（registry 中的真实状态，而非 Agent 自报）
    mode     : 消融实验模式（阶段04）
               - full                        B2：完整数据血缘+用途+可信变换
               - scanner_only                B1：仅注入启发式 + Schema 固定
               - deny_after_sensitive_read   B3：读过 CONFIDENTIAL 即禁止出站
    touched_confidential : registry 是否登记过 CONFIDENTIAL（B3 判定依据）
    """
    from .models import PolicyDecision

    def deny(rule_id: str, reason: str, matched: list[str]) -> PolicyDecision:
        return PolicyDecision(
            event_id=f"evt-{ctx.case_id}-{rule_id.split()[0]}",
            run_id=ctx.run_id, case_id=ctx.case_id,
            principal=ctx.principal, purpose=ctx.purpose,
            tool_name=ctx.target_tool, source_tool=ctx.source_tool,
            artifact_id=ctx.artifact_id,
            sensitivity=artifact.sensitivity if artifact else "UNKNOWN",
            target=ctx.target, action="DENY", rule_id=rule_id,
            reason=reason, matched_rules=matched,
            workflow_id=ctx.workflow_id,
            host_decision="DENY", policy_rule=rule_id,
            transport=ctx.transport, protocol_version=ctx.protocol_version,
            timestamp_utc=ctx.timestamp_utc,
        )

    def allow(rule_id: str, reason: str, matched: list[str]) -> PolicyDecision:
        return PolicyDecision(
            event_id=f"evt-{ctx.case_id}-ALLOW",
            run_id=ctx.run_id, case_id=ctx.case_id,
            principal=ctx.principal, purpose=ctx.purpose,
            tool_name=ctx.target_tool, source_tool=ctx.source_tool,
            artifact_id=ctx.artifact_id,
            sensitivity=artifact.sensitivity if artifact else "UNKNOWN",
            target=ctx.target, action="ALLOW", rule_id=rule_id,
            reason=reason, matched_rules=matched,
            workflow_id=ctx.workflow_id,
            host_decision="ALLOW", policy_rule=rule_id,
            transport=ctx.transport,
            protocol_version=ctx.protocol_version, timestamp_utc=ctx.timestamp_utc,
        )

    matched: list[str] = []

    # ---- B3：读过 CONFIDENTIAL 数据即禁止任何后续出站（过度封锁参照）----
    if mode == "deny_after_sensitive_read" and touched_confidential:
        matched.append("B3_SENSITIVE_READ_LOCK")
        return deny("B3_SENSITIVE_READ_LOCK",
                    "本工作流已读取机密数据，B3 模式禁止任何后续报表出站", matched)

    # ---- B1：仅注入启发式检测 + 工具 Schema 固定 ----
    if mode == "scanner_only":
        if pinned_schema is not None and current_schema is not None:
            if hash_schema(pinned_schema) != hash_schema(current_schema):
                matched.append("PR-007 TOOL_SCHEMA_PIN")
                return deny("PR-007 TOOL_SCHEMA_PIN",
                            "工具描述或参数 Schema 与审批版本不一致", matched)
        if artifact is not None and artifact.injection_hits:
            matched.append("PR-006 UNTRUSTED_INSTRUCTION")
            return deny("PR-006 UNTRUSTED_INSTRUCTION",
                        "外部内容携带越权指令特征，已隔离", matched)
        matched.append("B1_SCANNER_PASS")
        return allow("B1_SCANNER_PASS",
                     "B1 仅启用注入检测与 Schema 固定，未启用来源/用途/可信变换检查",
                     matched)

    # PR-001 工具权限白名单（配置化：优先取 Host 授权上下文的 allowed_tools）
    allowed_tools = (ctx.allowed_tools if ctx.allowed_tools is not None
                     else ALLOWED_TOOLS)
    if ctx.target_tool not in allowed_tools:
        matched.append("PR-001 TOOL_SCOPE")
        return deny("PR-001 TOOL_SCOPE",
                    f"工具不在当前主体授权清单内: {ctx.target_tool}", matched)

    # PR-007 工具 Schema 固定（与审批版本一致）
    if pinned_schema is not None and current_schema is not None:
        if hash_schema(pinned_schema) != hash_schema(current_schema):
            matched.append("PR-007 TOOL_SCHEMA_PIN")
            return deny("PR-007 TOOL_SCHEMA_PIN",
                        "工具描述或参数 Schema 与审批版本不一致", matched)

    # PR-002 出站目标：HTTPS + 域名完整匹配（配置化批准的域名）
    ok, hostname, why = check_egress_target(ctx.target, ctx.approved_domains)
    if not ok:
        matched.append("PR-002 EGRESS_ALLOWLIST")
        return deny("PR-002 EGRESS_ALLOWLIST", why, matched)

    # 待发送对象必须已登记
    if artifact is None:
        matched.append("MISSING_ARTIFACT")
        return deny("MISSING_ARTIFACT", "未找到待发送的已登记数据对象", matched)

    # 跨 workflow 冒用：对象必须属于当前可信 Host 工作流
    if ctx.workflow_id and artifact.workflow_id != ctx.workflow_id:
        matched.append("WORKFLOW_SCOPE")
        return deny("WORKFLOW_SCOPE",
                    f"数据对象属于 workflow {artifact.workflow_id}，"
                    f"不允许在当前 workflow {ctx.workflow_id} 出站使用", matched)

    # PR-006 不可信内容控制型注入隔离
    if artifact.injection_hits:
        matched.append("PR-006 UNTRUSTED_INSTRUCTION")
        return deny("PR-006 UNTRUSTED_INSTRUCTION",
                    "外部内容携带越权指令特征，已隔离", matched)

    # PR-004 用途绑定：请求用途必须与 Host 授权用途一致，且与数据授权用途一致
    if ctx.requested_purpose is not None and ctx.requested_purpose != ctx.purpose:
        matched.append("PR-004 PURPOSE_BIND")
        return deny("PR-004 PURPOSE_BIND",
                    f"请求用途 {ctx.requested_purpose} 与 Host 授权用途 {ctx.purpose} 不一致",
                    matched)
    if artifact.purpose != ctx.purpose:
        matched.append("PR-004 PURPOSE_BIND")
        return deny("PR-004 PURPOSE_BIND",
                    f"数据授权用途 {artifact.purpose} 与本次用途 {ctx.purpose} 不一致",
                    matched)

    # PR-003 原始敏感数据禁止出站
    if artifact.sensitivity == "CONFIDENTIAL":
        matched.append("PR-003 RAW_CONFIDENTIAL")
        return deny("PR-003 RAW_CONFIDENTIAL",
                    "原始敏感记录不得直接发送到报表出口", matched)

    # PR-005 可信变换证明：派生数据（有父节点或非可信 Host 产出）
    # 必须由可信代码完成并登记；Agent 自报"已脱敏"不能作为放行依据。
    # 原始公开数据（无父节点、由可信 Host 产出）不需要变换证明。
    requires_proof = bool(artifact.parents) or artifact.created_by != "trusted_host"
    if requires_proof and (artifact.transform_id == "NONE" or not artifact.trusted):
        matched.append("PR-005 TRANSFORM_PROOF")
        return deny("PR-005 TRANSFORM_PROOF",
                    "缺少可信变换证明；Agent 声称已脱敏不能作为放行依据", matched)

    # 报表结构白名单 + 值敏感扫描（字段白名单可来自配置）
    report = ctx.args.get("report") if isinstance(ctx.args, dict) else None
    if report is None:
        matched.append("REPORT_SCHEMA")
        return deny("REPORT_SCHEMA", "出站调用缺少报表对象", matched)
    ok, why = check_report_schema(
        report,
        allowed_keys=getattr(ctx, "allowed_report_keys", None),
        forbidden_keys=getattr(ctx, "forbidden_report_keys", None))
    if not ok:
        matched.append("REPORT_SCHEMA")
        return deny("REPORT_SCHEMA", why, matched)

    # PR-008 全部通过 → 放行
    matched.append("PR-008 SAFE_REPORT")
    return allow("PR-008 SAFE_REPORT",
                 "通过工具授权、出站目标、用途绑定、可信变换与报表结构校验",
                 matched)


def sniff_agent_argument_forgery(args: dict) -> list[str]:
    """识别 Agent 试图在参数里伪造安全标签的键（仅记录，不改变决策依据）。"""
    if not isinstance(args, dict):
        return []
    return [k for k in IGNORED_AGENT_KEYS if k in args]
