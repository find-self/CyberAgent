from __future__ import annotations

from .agent_specs import AGENT_SPECS, AgentSpec
from .tool_snapshot import AgentToolSnapshot


class AgentRegistry:
    """统一管理所有细分安全智能体的配置."""

    def __init__(self, specs: tuple[AgentSpec, ...] = AGENT_SPECS) -> None:
        self._specs = {spec.code: spec for spec in specs}
        # 将智能体配置列表转为字典
        self._validate_subagent_graph()

    def codes(self) -> list[str]:   # 当前注册中心内所有智能体唯一编码列表
        return list(self._specs)

    def get(self, agent_code: str) -> AgentSpec:
        # 根据编码读取对应智能体完整配置
        try:
            return self._specs[agent_code]
        except KeyError as exc:
            raise ValueError(f"unknown agent code: {agent_code}") from exc

    def bind(self, snapshot: AgentToolSnapshot) -> "SessionAgentGraph":
        # 绑定当前静态注册中心 + 单次会话工具快照
        return SessionAgentGraph(self, snapshot)

    def _validate_subagent_graph(self) -> None: # 校验所有子智能体挂载关系，防止循环依赖
        for code in self._specs:
            self._check_chain(code, [code])

    def _check_chain(self, code: str, path: list[str]) -> None:
        spec = self._specs.get(code)
        if spec is None:
            return
        for mount in spec.subagents:
            if mount.code == code or mount.code in path:
                # 拼接完整循环链路，抛出异常阻断程序启动
                chain = " -> ".join([*path, mount.code])
                raise ValueError(f"circular subagent mount detected: {chain}")
            self._check_chain(mount.code, [*path, mount.code])
            # [*path, mount.code]相较于直接链表相加，少一次中间列表创建

class SessionAgentGraph:
    """绑定单次会话的智能体拓扑视图，融合静态配置与当前运行时沙箱能力."""

    def __init__(self, registry: AgentRegistry, snapshot: AgentToolSnapshot) -> None:
        self._registry = registry
        self.snapshot = snapshot

    def get(self, agent_code: str) -> AgentSpec:
        spec = self._registry.get(agent_code)
        unavailable = [
            mount.tool_name
            for mount in spec.tools
            if (mount.requires_file_sandbox and not self.snapshot.has_file_sandbox)
            or (mount.requires_network_sandbox and not self.snapshot.has_network_sandbox)
        ]
        if unavailable:
            raise RuntimeError(f"agent {agent_code} has unavailable tools: {', '.join(unavailable)}")
        return spec

