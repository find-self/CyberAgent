from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True)
class FileSandbox:
    """文件沙箱：限制 Agent 只能读取工作目录内的普通文件。

    这个类不负责执行隔离进程，它负责在工具层做路径约束，避免工具
    因为用户输入读取到工作区外的文件。
    """

    root: Path = field(default_factory=lambda: Path.cwd())
    allowed_suffixes: tuple[str, ...] = (
        ".py",
        ".txt",
        ".md",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
    )
    max_bytes: int = 2_000_000

    def resolve_read_path(self, file_path: str) -> Path:
        """返回已校验的绝对路径；不符合沙箱规则时抛出 ValueError。"""

        root = self.root.resolve()
        path = Path(file_path)
        if not path.is_absolute():
            path = root / path
        resolved = path.resolve()

        if not _is_relative_to(resolved, root):
            raise ValueError(f"Path escapes sandbox root: {file_path}")
        if not resolved.is_file():
            raise ValueError(f"File not found: {file_path}")
        if resolved.suffix and resolved.suffix.lower() not in self.allowed_suffixes:
            raise ValueError(f"File suffix is not allowed: {resolved.suffix}")
        if resolved.stat().st_size > self.max_bytes:
            raise ValueError(f"File is too large for sandbox: {resolved.stat().st_size} bytes")
        return resolved


@dataclass(frozen=True)
class NetworkSandbox:
    """网络沙箱：只允许访问公开漏洞情报源的白名单域名。"""

    allowed_hosts: tuple[str, ...] = (
        "services.nvd.nist.gov",
        "api.osv.dev",
    )
    timeout_seconds: int = 12

    def validate_url(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise ValueError("Only HTTPS requests are allowed.")
        if parsed.hostname not in self.allowed_hosts:
            raise ValueError(f"Host is not allowed by network sandbox: {parsed.hostname}")


@dataclass(frozen=True)
class AgentSandbox:
    """组合沙箱：把文件和网络边界集中传给工具层。"""

    file: FileSandbox = field(default_factory=FileSandbox)
    network: NetworkSandbox = field(default_factory=NetworkSandbox)


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False

