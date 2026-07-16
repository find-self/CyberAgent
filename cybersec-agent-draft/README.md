# CyberSec Agent Draft

一个面向网络安全场景的 Agent 原型。项目的编排层使用 `openai-agents`
库，尽量复用官方 SDK 的 `Agent`、`Runner`、`function_tool` 和
`set_default_openai_client`，本地代码只保留安全业务逻辑：记忆、沙箱、CVE/OSV
资料读取、代码审计、评测和数据合成。

架构参考了 MIT 许可的 [yv1ing/Z3r0](https://github.com/yv1ing/Z3r0)
的 agent core 分层思路，但没有复制其代码。

## 运行模式

- `openai`：强制使用 OpenAI Agents SDK，由模型决定规划、工具调用和最终回答。
- `auto`：有 API key 时使用 `openai`；没有 key 时自动回退到 `local`。
- `local`：本地确定性 runner，只用于离线演示和单元测试。
- `loop`：兼容旧命令的别名，等价于 `local`。

## LLM 与代理 URL 配置

中间代理 URL 通过官方客户端注入，不手写请求：

```python
from openai import AsyncOpenAI
from agents import set_default_openai_client

custom_client = AsyncOpenAI(base_url="...", api_key="...")
set_default_openai_client(custom_client)
```

本项目对应实现位于 `src/secagent/core/config.py`：

```powershell
$env:SECAGENT_LLM_API_KEY="你的 key"
$env:SECAGENT_LLM_BASE_URL="https://你的中间代理/v1"
$env:SECAGENT_LLM_MODEL="gpt-4.1-mini"
$env:SECAGENT_OPENAI_API_STYLE="chat_completions"
```

`SECAGENT_OPENAI_API_STYLE` 可选 `chat_completions` 或 `responses`。很多中间代理优先兼容 Chat Completions，所以默认是 `chat_completions`。

## 目录结构

```text
cybersec-agent-draft/
  src/secagent/
    cli.py                 命令行入口
    core/
      agent.py             Agent 门面；调用 openai-agents 或 local fallback
      config.py            LLM/API key/base_url 配置
      instructions.py      Agent 系统指令构造
      agent_specs.py       Z3r0-inspired agent/tool 声明
      registry.py          Agent spec 注册表
      memory.py            session 级多轮对话记忆
      sandbox.py           文件/网络沙箱
      reporting.py         本地 runner 报告渲染
      models.py            结构化数据模型
    tools/
      openai_tools.py      function_tool 封装，供 SDK Agent 调用
      impl.py              安全工具业务实现
    data/                  合成安全数据入口
    eval/                  自动评测与 reward
  examples/
    vulnerable_app.py      本地代码审计样例
    eval_cases.jsonl       评测样例
  docs/
    architecture.md
    code_reading_guide.md
  scripts/
    run_eval.py
    synthesize_data.py
```

## 快速运行

```powershell
cd cybersec-agent-draft
$env:PYTHONPATH="src"

python -m secagent.cli audit examples/vulnerable_app.py --backend local
python -m secagent.cli checklist "Create a defensive Web checklist for auth and SQL risks." --backend local
python -m secagent.cli intel --package requests --ecosystem PyPI --backend local
python scripts\run_eval.py --cases examples\eval_cases.jsonl
```

启动交互式终端：

```powershell
python -m secagent.cli chat --backend openai --session-id pentest-demo
python -m secagent.cli chat --backend local --session-id local-demo --file-path examples/vulnerable_app.py
```

交互式命令支持：

- `/context`：查看当前目标上下文
- `/context file=examples/vulnerable_app.py`：设置本地源码路径
- `/context url=https://lab.local`：设置授权 Web 目标
- `/context package=django ecosystem=PyPI`：设置包名和生态
- `/exit`：退出会话

一次性命令也可以接 `--interactive`，先输出首轮 report，再进入多轮对话：

```powershell
python -m secagent.cli audit examples/vulnerable_app.py --backend openai --interactive
```

使用 SDK Agent：

```powershell
$env:PYTHONPATH="src"
$env:SECAGENT_LLM_API_KEY="你的 key"
$env:SECAGENT_LLM_BASE_URL="https://你的中间代理/v1"
$env:SECAGENT_LLM_MODEL="你的模型名"

python -m secagent.cli audit examples/vulnerable_app.py --backend openai --session-id interview-demo
```

## 为什么当前不叠 LangGraph

当前主编排交给 `openai-agents`：`Agent` 负责系统提示词、工具列表和模型配置，`Runner` 负责多轮工具调用循环，`function_tool` 负责工具 schema 生成。对这个原型来说，SDK 已覆盖“模型自主规划 -> 工具调用 -> 继续推理 -> 最终回答”的核心链路。

LangGraph 不是没价值，而是适合在这些需求出现后再引入：

- 需要显式可视化状态图
- 需要长流程断点恢复
- 需要固定节点编排，例如 recon -> exploit-check -> audit -> report
- 需要多 Agent 状态共享和复杂条件分支

目前保留 `agent_specs / registry / tool_snapshot` 这类 Z3r0-inspired 边界，后续可以平滑迁移到 LangGraph，但现在先避免同时维护两套编排框架。

## 记忆、沙箱和 CVE 优先逻辑

- 记忆默认写入 `generated/session_memory.jsonl`。
- memory 是同一个 `session_id` 内的多轮对话记忆，不做跨任务全局召回。
- SDK Agent 会先调用 `memory_recall` 理解当前 session 历史。
- 文件沙箱只允许读取当前工作目录内的常见文本/代码文件，并限制大小。
- 网络沙箱只允许访问 `services.nvd.nist.gov` 和 `api.osv.dev`。
- 涉及源码、包、Web 目标或安全测试时，指令要求模型先调用 `target_profile`。
- 如果目标画像识别到包名、依赖或技术线索，模型应优先调用 `vuln_intel` 查询 CVE/OSV 公开资料。

## 面试讲解重点

1. `openai-agents` 负责 Agent 编排，本地代码不重复造模型调用框架。
2. 工具用 `function_tool` 暴露给模型，业务实现保持可测试、可替换。
3. 记忆是 session-bound 多轮上下文，符合真实 Agent 产品的会话语义。
4. 沙箱把文件和网络边界下沉到工具层，降低模型误调用风险。
5. `eval/reward.py` 给后训练、强化学习和自动验证留接口。
