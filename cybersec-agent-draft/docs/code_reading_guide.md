# 代码阅读指南

这份文档按“先 SDK 封装，再业务逻辑”的顺序阅读，避免一上来审大量细节代码。

## 1. 先看主入口

从 `src/secagent/core/agent.py` 开始：

- `SecurityAgent.run()`：统一入口。
- `_run_with_openai_agents()`：使用 `agents.Agent` 和 `Runner.run_sync`。
- `_run_local()`：无 API key 时的离线 fallback。

一次 SDK 运行链路：

```text
cli.py
  -> SecurityAgent.run()
  -> configure_openai_agents_client()
  -> agents.Agent(...)
  -> Runner.run_sync(...)
  -> function_tool 工具
  -> final_output
```

交互式终端入口也在 `cli.py`：

- `chat` 子命令启动多轮会话。
- `_run_chat()` 负责读取用户输入。
- `_handle_context_command()` 负责处理 `/context file=...` 等上下文修改。
- `_print_report()` 每轮输出 report 的主要摘要和正文。

## 2. 再看 LLM 配置

阅读 `src/secagent/core/config.py`。

重点是 `configure_openai_agents_client()`：

```python
set_default_openai_client(AsyncOpenAI(api_key=..., base_url=...), use_for_tracing=False)
set_default_openai_api("chat_completions")
```

这就是接入中间代理 URL 的位置。项目不自己拼 HTTP 请求，模型调用交给 OpenAI 官方 SDK。

## 3. 再看工具封装

阅读 `src/secagent/tools/openai_tools.py`。

这里的函数都用 `@function_tool` 修饰，是模型能看到和调用的工具：

- `target_profile`
- `vuln_intel`
- `file_summary`
- `code_audit`
- `web_checklist`

`memory_recall` 依赖当前 `session_id`，所以在 `core/agent.py` 里动态定义。

## 4. 最后看业务实现

阅读 `src/secagent/tools/impl.py`。

这里才是安全工具的具体逻辑：

- 本地 Python AST/正则审计
- requirements/package.json 依赖画像
- NVD/OSV 公开漏洞查询
- Web 防御 checklist 生成

新增工具时，优先按这个模式做：

1. 在 `tools/impl.py` 写可测试的普通函数。
2. 在 `tools/openai_tools.py` 用 `@function_tool` 封装。
3. 在 `core/instructions.py` 或 `_compose_sdk_instructions()` 里补充何时调用。

## 5. 记忆和沙箱

阅读：

- `core/memory.py`
- `core/sandbox.py`

记忆是同一个 `session_id` 的多轮对话记录。沙箱负责限制文件读取和网络访问，模型调用工具前后都不能绕过这些边界。

## 6. 评测与数据

阅读：

- `eval/runner.py`
- `eval/reward.py`
- `data/synthesizer.py`

这部分对应岗位描述里的评测体系、reward 设计、训练数据构建和数据闭环。

## 7. 推荐阅读顺序

1. `README.md`
2. `src/secagent/core/agent.py`
3. `src/secagent/core/config.py`
4. `src/secagent/tools/openai_tools.py`
5. `src/secagent/tools/impl.py`
6. `src/secagent/core/memory.py`
7. `src/secagent/core/sandbox.py`
8. `src/secagent/eval/runner.py`
9. `tests/test_agent.py`
