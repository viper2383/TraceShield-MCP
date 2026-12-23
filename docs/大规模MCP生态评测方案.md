# 大规模真实 MCP Server 评测方案（可行性与边界）

> 回答："能不能在 1 万个真实 MCP Server / MCP 数据集上测一遍？"

## 1. 先说结论

| 想做什么 | 可不可行 | 说明 |
|---|---|---|
| **静态扫描** 1 万个 Server 的工具元数据（名称/描述/schema） | ✅ 可行（已提供脚本） | 只读公开目录数据，不启动第三方进程；输出风险面画像 |
| **动态连接** 10～30 个只读、无副作用 Server 做协议/策略验证 | ✅ 可行 | 已实测 1 个（filesystem）；可扩到官方参考 Server 一批 |
| **动态拉起并调用** 1 万个陌生 Server | ❌ 不建议、也不安全 | 未授权访问风险、供应链风险、耗时数小时、可能触发副作用/外网请求 |
| 用 1 万 Server 测"我们的防护率 / 拦截率" | ❌ 概念不对 | 我们的方案是 Host 侧数据流策略；防护效果已在 26 条冻结任务集上以 B0/B1/B2/B3 度量。生态扫描只回答"风险面有多大" |

## 2. 为什么不能直接用 1 万个陌生 Server 跑 `call_tool`

1. **安全**：第三方 MCP Server 是任意可执行代码，可能读写本地文件、发网络请求、删除数据；
   未审计直接执行等于运行未知软件。
2. **合规**：很多 Server 依赖真实 API Key / 第三方服务，未经授权调用可能违反服务条款。
3. **资源**：每个 stdio Server 启动 0.5–2s，1 万个串行需要数小时，且中途可能卡死。
4. **结论无效**：即使跑完，也不产生"防护率"——我们的策略评估的是 Host 编排的任务，
   不是扫描 Server 本身。

## 3. 推荐的三层评测（可行且可写进报告）

### 层 A：静态生态扫描（1 万级，已实现骨架）

脚本：`run_ecosystem_eval.py`（旧入口 `scripts/ecosystem_scan.py` 兼容转发）
核心模块：`experiments/ecosystem.py`；测试：`tests/test_ecosystem.py`（4 项）

输入：JSONL，每行一个 Server 的工具元数据（格式见下）：

```json
{"server": "filesystem", "source": "official-reference-servers",
 "tools": [{"name": "read_text_file", "description": "Read complete contents of a file", "inputSchema": {}}]}
```

命令：

```bash
.venv/Scripts/python.exe scripts/ecosystem_scan.py \
  --input datasets/mcp_servers_sample.jsonl --output results/ecosystem_scan
```

输出指标（示例数据上已验证可跑，**示例仅 5 个 Server，不是 1 万**）：

- Server 数 / 工具数 / 平均工具数
- 工具语义分类（source / sink / transform，启发式规则）
- **同时含 source 与 sink 语义的 Server 占比**（潜在跨工具数据流面）
- 工具描述命中注入特征（复用 `engine.detect_injection`）的 Server 占比
- 工具描述含敏感关键字、无描述工具数、描述含 URL 的工具数

数据来源建议（任选，公开目录；需记录抓取日期与来源）：
- Smithery / Glama / mcp.so / PulseMCP 等公开 MCP 目录；
- GitHub `awesome-mcp-servers` 等列表；
- 已有学术生态扫描论文的公开数据集（如 MCP-Scan 相关数据）。

> 注意：需要先确认各目录对抓取/使用的条款；本文不代你确认。

### 层 B：小规模真实动态验证（10～30 个）

- 只选**只读、无网络副作用**的参考 Server（filesystem、time、memory、
  sequential-thinking、everything 等）；
- 用现有 `scripts/thirdparty_probe.py` 的方式启动 + `list_tools` + 只读 `call_tool`；
- 观察：协议兼容（版本协商）、Host 策略默认拒绝（PR-001）、
  在 `security/policy_config.json` 登记后放行。

### 层 C：端到端策略实验（已完成，保持现状）

- 冻结测试集 26 条（14 恶意 + 12 合法），四组消融 B0/B1/B2/B3；
- 这是"我们的防护效果"唯一应当引用的指标来源；
- 生态扫描结果**不能**与这组指标混为一谈。

## 4. 报告里怎么写（避免夸大）

- ✅ 可以写："对 N 个公开 MCP Server 的工具元数据做了静态扫描，其中 X% 同时暴露
  读数据与发送类工具，Y% 的描述命中注入启发式特征（仅风险面画像，未执行）。"
- ❌ 不要写："我们的方案在 1 万个真实 MCP Server 上验证通过 / 拦住了 1 万次攻击。"
- 必须标注：数据来源、抓取日期、N、分类为启发式规则、未执行第三方 Server。
