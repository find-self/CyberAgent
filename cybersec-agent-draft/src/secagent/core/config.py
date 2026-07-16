from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class AgentConfig:
    model: str = "gpt-5-mini"
    api_key: str | None = None
    base_url: str | None = None
    max_turns: int = 8  # 智能体最大多轮交互次数
    api_style: Literal["chat_completions", "responses"] = "chat_completions"
    # 接口模式：传统chat_completions / OpenAI新responses接口
    # chat_completions（传统对话接口）——轻量无状态对话；responses（新一代智能体专用接口）：复杂智能体任务。

    
    @property
    def has_llm_credentials(self) -> bool:
        # 判断是否配置了密钥
        return bool(self.api_key)


def load_config() -> AgentConfig:   # 从环境变量读取并生成配置实例
    return AgentConfig(
        model=os.getenv("SECAGENT_LLM_MODEL") or os.getenv("SECAGENT_OPENAI_MODEL") or "gpt-5-mini",
        api_key=os.getenv("SECAGENT_LLM_API_KEY") or os.getenv("OPENAI_API_KEY"),
        base_url=os.getenv("SECAGENT_LLM_BASE_URL") or None,
        max_turns=int(os.getenv("SECAGENT_MAX_TURNS", "8")),
        api_style=_load_api_style(),
    )


def configure_openai_agents_client(config: AgentConfig) -> None:
    """用 openai-agents 官方入口配置模型客户端。

    中间代理通常实现 OpenAI 兼容接口，所以这里不手写 HTTP 请求，而是把
    `AsyncOpenAI(base_url=..., api_key=...)` 交给 Agents SDK 的默认客户端。
    """

    if not config.api_key:
        raise RuntimeError("SECAGENT_LLM_API_KEY or OPENAI_API_KEY is required for backend='openai'.")

    from agents import set_default_openai_api, set_default_openai_client
    from openai import AsyncOpenAI

    kwargs = {"api_key": config.api_key}
    if config.base_url:
        kwargs["base_url"] = config.base_url
    # AsyncOpenAI 是 OpenAI 官方异步 HTTP 客户端，负责所有和大模型接口的网络通信
    set_default_openai_client(AsyncOpenAI(**kwargs), use_for_tracing=False)
    # set_default_openai_client openai-agents SDK 全局注册默认客户端，是整个智能体框架的底层依赖——框架内所有 Agent、工具调用、子智能体调度时，无需手动传客户端
    set_default_openai_api(config.api_style)
    # 告知 openai-agents SDK 全局使用哪一套接口协议发包


def _load_api_style() -> Literal["chat_completions", "responses"]:  # 校验接口类型环境变量
    raw = os.getenv("SECAGENT_OPENAI_API_STYLE", "chat_completions").strip()
    if raw in {"chat_completions", "responses"}:
        return raw
    raise ValueError("SECAGENT_OPENAI_API_STYLE must be 'chat_completions' or 'responses'.")
