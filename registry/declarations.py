"""读取并核对发布方提供的版本声明。

版本声明由发布方签名，覆盖 plugin、version 与申请的操作范围。本模块只做
机械核对：签名是否成立、声明是否与名录和清单一致。签名成立不等于任何研究组
已经批准安装；批准由 :mod:`registry.engine` 单独判断。
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent


class DeclarationError(Exception):
    """资料彼此矛盾或无法读取。"""


@dataclass(frozen=True)
class Release:
    """一个已登记的插件版本及其发布方声明范围。"""

    publisher: str
    plugin: str
    version: str
    operations: frozenset[str]
    public_key: str
    verified: bool
    proof: str | None = None

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.publisher, self.plugin, self.version)


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DeclarationError(f"无法读取 {path.name}: {exc}") from exc


def load_publishers(root: Path = ROOT) -> dict[str, dict]:
    rows = _read_json(Path(root) / "data" / "publishers.json")
    publishers: dict[str, dict] = {}
    for row in rows:
        issuer = row.get("issuer")
        if not issuer or issuer in publishers:
            raise DeclarationError(f"发布方标识缺失或重复: {issuer!r}")
        publishers[issuer] = {
            "plugin": row["plugin"],
            "versions": frozenset(row["versions"]),
        }
    return publishers


def load_manifest(root: Path = ROOT) -> dict[tuple[str, str, str], frozenset[str]]:
    rows = _read_json(Path(root) / "data" / "release_manifest.json")
    manifest: dict[tuple[str, str, str], frozenset[str]] = {}
    for row in rows:
        key = (row["publisher"], row["plugin"], row["version"])
        if key in manifest:
            raise DeclarationError(f"版本清单重复: {key}")
        manifest[key] = frozenset(row["operations"])
    return manifest


def verify_signature(payload: Path, signature: Path, key: Path) -> bool:
    """用 OpenSSL 3 核对 Ed25519 原始签名。"""

    result = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(key),
            "-in",
            str(payload),
            "-sigfile",
            str(signature),
        ],
        capture_output=True,
    )
    return result.returncode == 0


def load_releases(root: Path = ROOT, verify: bool = True) -> dict[tuple[str, str, str], Release]:
    """加载所有发布方声明，并与发布名录、版本清单交叉核对。

    名录与清单必须彼此一致，否则视为资料错误。签名不成立时返回
    ``verified=False`` 的声明，交由授权判断拒绝，而不是静默当成可信。
    """

    root = Path(root)
    publishers = load_publishers(root)
    manifest = load_manifest(root)
    proof_dir = root / "proofs"
    key_dir = proof_dir / "public"

    if not proof_dir.is_dir():
        raise DeclarationError("缺少 proofs 目录")

    seen: dict[tuple[str, str, str], Release] = {}
    for proof_path in sorted(proof_dir.glob("*.json")):
        proof = _read_json(proof_path)
        try:
            key = (proof["publisher"], proof["plugin"], proof["version"])
            operations = frozenset(proof["operations"])
            public_key = proof["public_key"]
        except (KeyError, TypeError) as exc:
            raise DeclarationError(f"声明字段不全: {proof_path.name}") from exc

        if key not in manifest:
            raise DeclarationError(f"声明不在版本清单内: {key}")
        if manifest[key] != operations:
            raise DeclarationError(f"声明范围与版本清单不一致: {key}")

        recorded = publishers.get(proof["publisher"])
        if recorded is None or recorded["plugin"] != proof["plugin"]:
            raise DeclarationError(f"发布方未登记该插件: {key}")
        if proof["version"] not in recorded["versions"]:
            raise DeclarationError(f"发布方名录未列出该版本: {key}")
        if key in seen:
            raise DeclarationError(f"重复的版本声明: {key}")

        signature_path = proof_path.with_suffix(".sig")
        if not signature_path.is_file():
            raise DeclarationError(f"缺少签名: {signature_path.name}")
        signature_ok = verify and verify_signature(
            proof_path, signature_path, key_dir / public_key
        )

        seen[key] = Release(
            publisher=proof["publisher"],
            plugin=proof["plugin"],
            version=proof["version"],
            operations=operations,
            public_key=public_key,
            verified=signature_ok,
            proof=proof_path.name,
        )

    missing = set(manifest) - set(seen)
    if missing:
        raise DeclarationError(f"版本清单缺少发布方声明: {sorted(missing)}")

    return seen
