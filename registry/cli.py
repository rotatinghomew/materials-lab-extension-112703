"""命令行查看安装状态并演练批准、升级与访问判断。

用法示例::

    python3 -m registry.cli status I71
    python3 -m registry.cli upgrade I71 1.5
    python3 -m registry.cli approve I71 1.5 sanitized.read summary.publish --by u17
    python3 -m registry.cli check I71 sanitized.read
    python3 -m registry.cli receipts I81 1.4 rece-8

命令行的状态只在单次进程内有效。它用于核对资料，不写入 ``data/``。
"""

from __future__ import annotations

import argparse
import json
import sys

from .declarations import DeclarationError
from .engine import EngineError, load_engine


def _print(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="registry", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    status = sub.add_parser("status", help="查看某安装为何运行或停滞")
    status.add_argument("installation")

    approve = sub.add_parser("approve", help="由当前管理人批准某版本与操作")
    approve.add_argument("installation")
    approve.add_argument("version")
    approve.add_argument("ops", nargs="+")
    approve.add_argument("--by", required=True)
    approve.add_argument("--at", type=int, default=0)

    upgrade = sub.add_parser("upgrade", help="核对旧承诺是否覆盖新版")
    upgrade.add_argument("installation")
    upgrade.add_argument("version")

    check = sub.add_parser("check", help="按当前状态判断一次访问")
    check.add_argument("installation")
    check.add_argument("op")

    receipts = sub.add_parser("receipt", help="按实例与版本查证外部回执")
    receipts.add_argument("installation")
    receipts.add_argument("version")
    receipts.add_argument("external_id")

    args = parser.parse_args(argv)
    try:
        engine = load_engine()
        if args.command == "status":
            _print(engine.explain(args.installation))
        elif args.command == "approve":
            engine.approve(args.installation, args.version, args.ops, args.by, args.at)
            _print(engine.explain(args.installation))
        elif args.command == "upgrade":
            assessment = engine.assess_upgrade(args.installation, args.version)
            _print({
                "current_version": assessment.current_version,
                "target_version": assessment.target_version,
                "declaration_verified": assessment.declaration_verified,
                "trusted": assessment.trusted,
                "old_ops_cover_new_ops": assessment.old_ops_cover_new_ops,
                "missing_ops": sorted(assessment.missing_ops),
                "no_longer_declared_ops": sorted(assessment.no_longer_declared_ops),
                "requires_new_approval": assessment.requires_new_approval,
            })
        elif args.command == "check":
            installation = engine.installations[args.installation]
            version = engine._version(installation) or ""
            decision = engine.check(
                args.installation, version, args.op,
                purpose=installation.purpose, dataset=installation.dataset,
                source=engine.source_for(args.installation),
            )
            _print({"allowed": decision.allowed, "reason": decision.reason.value,
                    "detail": decision.detail})
        elif args.command == "receipt":
            _print(engine.query_receipt(args.installation, args.version, args.external_id))
    except EngineError as exc:
        _print({"error": exc.reason.value, "detail": exc.detail})
        return 1
    except DeclarationError as exc:
        _print({"error": "declaration", "detail": str(exc)})
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
