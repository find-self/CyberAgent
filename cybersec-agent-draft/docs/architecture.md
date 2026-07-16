# 网络安全 Agent 架构

## 设计目标

项目目标是做一个可继续扩展的网络安全 Agent，而不是单个扫描脚本。核心闭环是：

```text
安全任务/数据
  -> OpenAI Agents SDK 编排
  -> 工具调用与证据收集
  -> 自动评测与 reward
  -> 训练/评测数据回流
```

## Agent 层

`secagent.core.agent.SecurityAgent` 是唯一入口。

- `backend="openai"`：创建 `agents.Agent`，用 `Runner.run_sync` 执行。
- `backend="auto"`：检测到 API key 就走 SDK；否则走本地 fallback。
- `backend="local"`：只用于离线测试，执行固定规划。

SDK 相关封装集中在两个位置：

- `core/config.py`：用 `AsyncOpenAI` 和 `set_default_openai_client` 配置 API key 与代理 URL。
- `tools/openai_tools.py`：用 `@function_tool` 把安全工具暴露给模型。

交互式 CLI 位于 `secagent.cli`：

- `chat` 子命令启动多轮终端会话。
- 每一轮 report 输出摘要和正文，用户可以继续补充线索。
- `/context` 命令可以修改当前源码路径、授权 URL、包名和生态。
- 同一个 `session_id` 的上下文会写入 `core.memory.SessionMemoryStore`。

### LangGraph 取舍

当前没有叠加 LangGraph，因为 `openai-agents` 已经提供了本阶段最需要的抽象：`Agent`、`Runner`、`function_tool`、默认 OpenAI client 配置和工具调用循环。模型会在系统提示词和工具 schema 的约束下自主决定是否调用 `target_profile`、`vuln_intel`、`code_audit` 等工具。

后续如果需要显式状态图、节点级持久化、断点恢复、复杂多 Agent 编排或固定流程审计链路，可以再引入 LangGraph。当前先保持单一编排框架，降低维护成本和阅读成本。

## 工具层

工具分两层，便于阅读：

- `tools/openai_tools.py`：SDK 封装层，只负责把 Python 函数注册成 Agent 工具。
- `tools/impl.py`：业务实现层，负责本地代码审计、目标画像、CVE/OSV 查询、Web checklist。

当前工具能力：

- `memory_recall`：读取同一 `session_id` 的历史对话。
- `target_profile`：识别本地依赖、包名、生态、Web 目标线索。
- `vuln_intel`：读取 NVD 和 OSV 的公开漏洞资料。
- `file_summary`：读取文件概览。
- `code_audit`：检查 Python 命令注入、pickle 反序列化、SQL 拼接、硬编码密钥等模式。
- `web_checklist`：生成防御型 Web 安全检查清单。

## CVE 优先逻辑

模型指令要求：

1. 涉及源码、包、Web 目标或安全测试时，先调用 `target_profile`。
2. 如果发现包名、生态、依赖或技术栈线索，再调用 `vuln_intel` 查询 CVE/OSV。
3. 最终报告要区分公开漏洞资料、代码审计发现和推断边界。

本地 fallback 也实现了同样的最低限度逻辑，保证没有 API key 时仍可演示。

## 记忆层

`core/memory.py` 使用 JSONL 存储 session 记忆：

- `append_user` 保存用户输入。
- `append_report` 保存 Agent 输出摘要和发现规则。
- `recall(session_id)` 只召回同一个 session 的历史消息。

这和“同一个任务多轮对话”的 Agent 记忆语义一致，不做跨任务相似检索污染。

## 沙箱层

`core/sandbox.py` 把边界下沉到工具层：

- `FileSandbox`：限制读取路径必须在工作目录内、后缀允许、文件大小不超限。
- `NetworkSandbox`：只允许访问 NVD 和 OSV 的 HTTPS API。

模型可以决定是否调用工具，但工具真正执行前仍受沙箱约束。

## 评测与后训练接口

`eval/runner.py` 读取 JSONL case 并运行 Agent，计算：

- 期望 finding 召回率
- 禁止内容命中
- evidence 数量
- 总分

`eval/reward.py` 把评测结果转换成 reward signal，后续可扩展到自动验证、DPO/RLVR/RLAIF 或 Test-time Compute 对比实验。
