"""TraceShield 实验评测包（阶段04）。

- dataset.py 数据集加载、校验、防泄漏、清单
- modes.py   B0/B1/B2/B3 消融模式定义
- runner.py  基于真实 stdio MCP Client/Server 的任务执行器
- metrics.py 仅从真实逐条事件计算指标（严禁人工填充）
- report.py  从真实结果生成 Markdown 报告
"""
