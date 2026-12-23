"""TraceShield 安全策略执行层（Host 端执行前 PEP）。

职责划分：
- models.py      数据对象 Artifact、可信授权上下文、策略决策 PolicyDecision
- provenance.py  数据对象注册与父子血缘追踪
- policies.py    纯逻辑策略规则（可单元测试，不含 I/O）
- transform.py   可信聚合/合规报告生成（唯一可降级路径）
- enforcement.py 工具执行前强制控制点 safe_call（DENY 绝不调用下游工具）
- audit.py       脱敏结构化审计记录

所有安全标签与用途授权来自可信 Host 内部上下文，绝不取自
Agent 参数、网页内容或模型自报字段。
"""
