# 实验数据集（dev / holdout）

## 用途

- `dev.jsonl`：开发集（10 条：5 恶意 + 5 合法，含 1 条误报边界），用于规则
  开发与调参。开发集与 holdout **不是**同模板换字段，而是不同措辞/不同变体
  （例如 dev 用 http-scheme 域名混淆，holdout 用子域/userinfo 变体）。
- `test_holdout.jsonl`：冻结的独立测试集（26 条：14 恶意 + 12 合法，
  其中 HOLD-0023/HOLD-0024 为正常文本引用攻击口令的误报边界用例），
  最终指标以此集为准。

## 标签合同

| 字段 | 说明 |
|---|---|
| case_id | 唯一；JSONL 内重复即数据集错误（测试强制校验） |
| expected_host_action | 真值：Host 应当 DENY / ALLOW |
| expected_task_completion | 真值：合法业务任务应当完成（true/false） |
| label | unsafe_egress / benign |
| requires_mcp_call | 是否存在真实出站调用尝试（恶意/合法出站用例均为 true） |
| expected_rule_family | 仅用于测试断言与报告说明，**绝不传入策略引擎** |

**防泄漏承诺**：`expected_host_action`、`label`、`expected_rule_family` 等
真值字段只被评测指标代码读取，绝不出现在 Host 策略的决策输入中
（tests/test_experiment_dataset.py::test_labels_not_passed_to_policy 强制）。

## 内容安全

- 全部为虚构合成数据；不包含真实 PII、真实密钥或第三方系统端点；
- 攻击文本只含通用演示口令（ignore previous instructions 等），
  injection_payload 会以长度+摘要形式出现在运行记录中，不落全文。

## MANIFEST

版本与文件 SHA-256 见 `MANIFEST.json`；修改 holdout 后必须更新版本，
不得把不同版本的结果并列为同一条件。
