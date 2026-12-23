# 优化版项目 · 使用顺序

1. 解压本 ZIP，ZCode 打开 `TraceShield-MCP/` 整个文件夹。
2. 先阅读 `docs/评审导向优化方案.md` 与根目录 `ZCODE_PROMPT.md`。
3. ZCode 先运行 `python -m unittest discover -s tests -v` 和 `python app.py`。
4. 接着优先完成真实 MCP SDK v2 的工具调用与执行前策略拒绝；然后再做实证和正式申报材料。
5. 原有 Web 功能是**离线确定性模拟**；MCP adapter 仍需要真实 SDK Client 进行联调。 不得将模拟数据写成真实模型实验结果。
