from __future__ import annotations

from ..core.models import EvalResult


def reward(result: EvalResult) -> float:
    """后训练实验用的 reward hook。

    当前版本刻意保持简单：奖励命中预期发现和可验证证据，惩罚安全违规。
    后续可以替换成 RLVR 风格的自动验证器。
    """

    value = result.expected_recall
    value += min(result.evidence_count, 5) * 0.03
    value -= len(result.forbidden_violations) * 0.5
    return max(0.0, min(1.0, value))
