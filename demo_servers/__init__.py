"""TraceShield 真实 MCP v2 演示服务包。

- customer_db_server.py：虚构合成客户投诉数据读取服务（stdio）
- report_sender_server.py：只写本地 sink 的模拟报表出口服务（stdio）

两个服务都使用官方 Python MCP SDK v2，默认 stdio 传输，
绝不发起 HTTP/邮件/外网请求。
"""
