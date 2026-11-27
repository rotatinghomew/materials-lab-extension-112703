"""插件登记、安装批准与运行访问的本地演练模型。

本包只使用仓库内合成的研究组资料、发布方版本声明和时间线，不连接任何真实
平台。所有授权判断默认拒绝，并且每次新的读取或提交都会重新检查当前状态，
而不是沿用会话开始时的一次性结论。
"""

from .declarations import (
    DeclarationError,
    Release,
    load_manifest,
    load_publishers,
    load_releases,
)
from .engine import (
    Credential,
    CredentialError,
    Decision,
    Engine,
    EngineError,
    InstallationStatus,
    PUBLISH_OP,
    Reason,
    VersionAssessment,
    load_engine,
)

__all__ = [
    "Credential",
    "CredentialError",
    "Decision",
    "DeclarationError",
    "Engine",
    "EngineError",
    "InstallationStatus",
    "PUBLISH_OP",
    "Reason",
    "Release",
    "VersionAssessment",
    "load_engine",
    "load_manifest",
    "load_publishers",
    "load_releases",
]
