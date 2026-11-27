"""插件登记、安装批准与运行访问的本地状态机。

设计要点：

* 安装身份属于研究组，不借用成员的个人会话。批准挂在安装实例上；更换管理人
  不会追溯撤销既有批准，但新批准、收回和停用必须由该组当前管理人执行。
* 发布方签名只核对版本声明本身，不能替代安装方的批准。
* 每个实例独立持有批准，同组内同名插件也各有身份。
* 每次新的读取或提交都重新判断当前状态；已完成的读取记录仍可核对。
* 平台凭据绑定实例与版本，使用时再按当前状态复核。
* 外部回执按关联实例与版本保存，不受此后升级或信任停用的追溯影响。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import secrets

from .declarations import ROOT, Release, load_releases

PUBLISH_OP = "summary.publish"


class Reason(str, Enum):
    OK = "ok"
    NOT_REGISTERED = "not_registered"
    UNKNOWN_VERSION = "unknown_version"
    AMBIGUOUS_VERSION = "ambiguous_version"
    UNVERIFIED_DECLARATION = "unverified_declaration"
    INSTALLATION_DISABLED = "installation_disabled"
    TRUST_REVOKED = "trust_revoked"
    NO_APPROVAL = "no_approval"
    OP_NOT_DECLARED = "op_not_declared"
    OP_NOT_APPROVED = "op_not_approved"
    OP_REVOKED = "op_revoked"
    PURPOSE_MISMATCH = "purpose_mismatch"
    SOURCE_MISMATCH = "source_mismatch"
    NOT_CURRENT_MANAGER = "not_current_manager"
    CREDENTIAL_INSTANCE = "credential_instance"
    CREDENTIAL_SCOPE = "credential_scope"
    DUPLICATE_DELIVERY = "duplicate_delivery"
    NO_PENDING_SUBMISSION = "no_pending_submission"
    NOT_RUNNING = "not_running"
    PENDING_DISPOSITION = "pending_disposition"


class InstallationStatus(str, Enum):
    RUNNING = "running"
    PENDING = "pending_disposition"
    DISABLED = "disabled"
    UNAPPROVED = "unapproved"


class EngineError(Exception):
    """状态机拒绝某次操作，或资料彼此矛盾。"""

    def __init__(self, reason: Reason, detail: str = ""):
        self.reason = reason
        self.detail = detail
        super().__init__(detail or reason.value)


class CredentialError(EngineError):
    pass


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    detail: str = ""

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class VersionAssessment:
    """升级前对旧承诺是否覆盖新版的核对结果。"""

    installation: str
    current_version: str | None
    target_version: str
    declaration_verified: bool
    trusted: bool
    old_ops_cover_new_ops: bool
    missing_ops: frozenset[str]
    no_longer_declared_ops: frozenset[str]
    requires_new_approval: bool = True


@dataclass
class Approval:
    version: str
    ops: frozenset[str]
    approver: str
    at: int
    purpose: str
    dataset: str
    revoked_ops: set[str] = field(default_factory=set)

    def covers(self, op: str) -> bool:
        return op in self.ops and op not in self.revoked_ops

    def covers_scope(self, purpose: str, dataset: str) -> bool:
        return purpose == self.purpose and dataset == self.dataset


@dataclass
class Installation:
    id: str
    group: str
    dataset: str
    purpose: str
    approvals: list[Approval] = field(default_factory=list)
    disabled: bool = False
    status: InstallationStatus = InstallationStatus.UNAPPROVED
    note: str = ""

    @property
    def current_approval(self) -> Approval | None:
        return self.approvals[-1] if self.approvals else None


@dataclass(frozen=True)
class Credential:
    token: str
    installation: str
    version: str
    scope: frozenset[str]


@dataclass
class ReadRecord:
    installation: str
    job: str
    op: str
    dataset: str
    purpose: str
    source: str
    at: int


@dataclass
class Submission:
    installation: str
    job: str
    external_id: str
    version: str
    receipt: str | None = None


def _index_by(rows, key):
    index = {}
    for row in rows:
        value = row[key]
        if value in index:
            raise EngineError(Reason.NOT_REGISTERED, f"标识重复: {value}")
        index[value] = row
    return index


class Engine:
    """由合成资料驱动的本地演练。所有判断默认拒绝。"""

    def __init__(self, releases: dict[tuple[str, str, str], Release], groups, timeline):
        self.releases = releases
        self.groups = _index_by(groups, "id")
        self.installations: dict[str, Installation] = {}
        self.trust_stop: dict[tuple[str, str], int] = {}
        self.credentials: dict[str, Credential] = {}
        self.reads: list[ReadRecord] = []
        self.submissions: dict[tuple[str, str], Submission] = {}
        self.receipts: list[dict] = []
        self.audit: list[str] = []
        self._build_installations()
        self._replay(timeline)

    # ---- 装载 -------------------------------------------------------------
    def _build_installations(self) -> None:
        for group_id, group in self.groups.items():
            self.installations[group["installation"]] = Installation(
                id=group["installation"],
                group=group_id,
                dataset=group["dataset"],
                purpose=group["purpose"],
            )

    def _replay(self, timeline) -> None:
        for event in sorted(timeline, key=lambda e: e["at"]):
            kind, at = event["kind"], event["at"]
            ref, facts = event["ref"], event.get("facts", {})
            if kind == "安装审批":
                self.approve(ref, facts["version"], facts["ops"], facts["approver"], at)
            elif kind == "更换管理人":
                self.change_manager(ref, facts["new"], at)
            elif kind == "升级提议":
                self.propose_upgrade(ref, facts["version"], at)
            elif kind == "批准收回":
                self.revoke_op(ref, facts["op"], at)
            elif kind == "发布信任停用":
                self.stop_trust(ref, facts["version"], at)
            elif kind == "数据读取":
                installation = self.installations[ref]
                self.read(ref, facts["job"], facts["op"], facts["dataset"],
                          installation.purpose, self.source_for(ref), at)
            elif kind == "提交结果":
                self.submit(ref, facts["job"], facts["external_id"], at)
            elif kind == "回执":
                self.receive_receipt(ref, facts["job"], facts["external_id"],
                                     facts["receiver"], at)
            elif kind == "试图继续":
                installation = self.installations[ref]
                decision = self.check(
                    ref, self._version(installation) or "", facts["op"],
                    purpose=installation.purpose, dataset=installation.dataset,
                    source=self.source_for(ref),
                )
                self.audit.append(
                    f"{at}: 试图继续 {ref} {facts['job']} {facts['op']} "
                    f"-> {decision.reason.value}"
                )
            else:
                raise EngineError(Reason.NOT_RUNNING, f"未知事件: {kind}")

    # ---- 身份与信任 -------------------------------------------------------
    def manager(self, group_id: str) -> str:
        return self.groups[group_id]["manager"]

    def change_manager(self, group_id: str, new: str, at: int) -> None:
        if group_id not in self.groups:
            raise EngineError(Reason.NOT_REGISTERED, group_id)
        self.groups[group_id]["manager"] = new
        self.audit.append(f"{at}: 管理人 {group_id} -> {new}")

    def stop_trust(self, publisher: str, version: str, at: int) -> None:
        if not any(r.publisher == publisher and r.version == version
                   for r in self.releases.values()):
            raise EngineError(Reason.UNKNOWN_VERSION, f"{publisher} {version}")
        self.trust_stop[(publisher, version)] = at
        self.audit.append(f"{at}: 信任停用 {publisher} {version}")
        for installation in self.installations.values():
            self._refresh_status(installation)

    def _version(self, installation: Installation) -> str | None:
        approval = installation.current_approval
        return approval.version if approval else None

    def release_for(self, version: str) -> Release | None:
        """按版本解析发布方声明。

        研究组资料不直接记录插件或发布方，版本必须唯一对应一份已签名声明，
        否则视为无法判定，而不是任选其一。
        """

        matches = [release for release in self.releases.values()
                   if release.version == version]
        if not matches:
            return None
        if len(matches) > 1:
            raise EngineError(Reason.AMBIGUOUS_VERSION, version)
        return matches[0]

    def is_trusted(self, release: Release) -> bool:
        return (release.publisher, release.version) not in self.trust_stop

    # ---- 安装批准 ---------------------------------------------------------
    def approve(self, installation_id: str, version: str, ops, approver: str, at: int,
                *, purpose: str | None = None, dataset: str | None = None) -> None:
        installation = self._installation(installation_id)
        if approver != self.manager(installation.group):
            raise EngineError(Reason.NOT_CURRENT_MANAGER,
                              f"{approver} 不是 {installation.group} 当前管理人")
        if installation.disabled:
            raise EngineError(Reason.INSTALLATION_DISABLED,
                              "已停用的安装不能靠新批准恢复")
        purpose = purpose if purpose is not None else installation.purpose
        dataset = dataset if dataset is not None else installation.dataset
        if purpose != installation.purpose or dataset != installation.dataset:
            raise EngineError(Reason.SOURCE_MISMATCH,
                              "批准的数据域或用途超出研究组登记")
        installation.approvals.append(Approval(
            version=version, ops=frozenset(ops), approver=approver, at=at,
            purpose=purpose, dataset=dataset,
        ))
        installation.note = ""
        self._refresh_status(installation)
        self.audit.append(f"{at}: 批准 {installation_id} 版本 {version}")

    def revoke_op(self, installation_id: str, op: str, at: int, by: str | None = None) -> None:
        installation = self._installation(installation_id)
        if by is not None and by != self.manager(installation.group):
            raise EngineError(Reason.NOT_CURRENT_MANAGER, by)
        approval = installation.current_approval
        if approval is None:
            raise EngineError(Reason.NO_APPROVAL, installation_id)
        approval.revoked_ops.add(op)
        self._refresh_status(installation)
        self.audit.append(f"{at}: 收回 {installation_id} 的 {op}")

    def propose_upgrade(self, installation_id: str, version: str, at: int) -> None:
        installation = self._installation(installation_id)
        installation.note = f"提议升级 {version}"
        self._refresh_status(installation)
        self.audit.append(f"{at}: 提议 {installation_id} -> {version}")

    def disable(self, installation_id: str, at: int = 0, by: str | None = None) -> None:
        installation = self._installation(installation_id)
        if by is not None and by != self.manager(installation.group):
            raise EngineError(Reason.NOT_CURRENT_MANAGER, by)
        installation.disabled = True
        self._refresh_status(installation)
        self.audit.append(f"{at}: 停用 {installation_id}")

    def assess_upgrade(self, installation_id: str, target_version: str) -> VersionAssessment:
        installation = self._installation(installation_id)
        approval = installation.current_approval
        release = self.release_for(target_version)
        current = approval.version if approval else None
        old_ops = approval.ops if approval else frozenset()
        target_ops = release.operations if release else frozenset()
        return VersionAssessment(
            installation=installation_id,
            current_version=current,
            target_version=target_version,
            declaration_verified=bool(release and release.verified),
            trusted=bool(release and self.is_trusted(release)),
            old_ops_cover_new_ops=target_ops <= old_ops,
            missing_ops=frozenset(target_ops - old_ops),
            no_longer_declared_ops=frozenset(old_ops - target_ops),
            requires_new_approval=True,
        )

    def _refresh_status(self, installation: Installation) -> None:
        if installation.disabled:
            installation.status = InstallationStatus.DISABLED
            return
        approval = installation.current_approval
        if approval is None:
            installation.status = InstallationStatus.UNAPPROVED
            return
        try:
            release = self.release_for(approval.version)
        except EngineError:
            installation.status = InstallationStatus.PENDING
            return
        if release is None or not release.verified or not self.is_trusted(release):
            installation.status = InstallationStatus.PENDING
            return
        installation.status = InstallationStatus.RUNNING

    # ---- 访问判断 ---------------------------------------------------------
    def check(self, installation_id: str, version: str, op: str, *,
              purpose: str | None = None, dataset: str | None = None,
              source: str | None = None) -> Decision:
        installation = self.installations.get(installation_id)
        if installation is None:
            return Decision(False, Reason.NOT_REGISTERED, installation_id)
        try:
            release = self.release_for(version)
        except EngineError as exc:
            return Decision(False, exc.reason, exc.detail)
        if release is None:
            return Decision(False, Reason.UNKNOWN_VERSION, version)
        if not release.verified:
            return Decision(False, Reason.UNVERIFIED_DECLARATION, release.proof or "")
        if installation.disabled:
            return Decision(False, Reason.INSTALLATION_DISABLED, installation_id)
        if not self.is_trusted(release):
            return Decision(False, Reason.TRUST_REVOKED, f"{release.publisher} {version}")
        approval = installation.current_approval
        if approval is None or approval.version != version:
            return Decision(False, Reason.NO_APPROVAL, f"{installation_id} 未批准 {version}")
        if op not in release.operations:
            return Decision(False, Reason.OP_NOT_DECLARED, op)
        if op not in approval.ops:
            return Decision(False, Reason.OP_NOT_APPROVED, op)
        if op in approval.revoked_ops:
            return Decision(False, Reason.OP_REVOKED, op)
        if dataset is not None and dataset != approval.dataset:
            return Decision(False, Reason.SOURCE_MISMATCH, dataset)
        if purpose is not None and purpose != approval.purpose:
            return Decision(False, Reason.PURPOSE_MISMATCH, purpose)
        if source is not None and not self._source_matches(installation, source):
            return Decision(False, Reason.SOURCE_MISMATCH, source)
        return Decision(True, Reason.OK)

    def source_for(self, installation_id: str) -> str:
        installation = self._installation(installation_id)
        return f"{installation.group}:{installation.purpose}:{installation.dataset}"

    def _source_matches(self, installation: Installation, source: str) -> bool:
        return source == self.source_for(installation.id)

    # ---- 运行 -------------------------------------------------------------
    def issue_credential(self, installation_id: str, version: str) -> Credential:
        installation = self._installation(installation_id)
        approval = installation.current_approval
        if approval is None:
            raise CredentialError(Reason.NO_APPROVAL, installation_id)
        if approval.version != version:
            raise CredentialError(Reason.NO_APPROVAL,
                                  f"{installation_id} 当前批准版本为 {approval.version}")
        live_ops = approval.ops - approval.revoked_ops
        if not live_ops:
            raise CredentialError(Reason.OP_REVOKED, installation_id)
        decision = self.check(installation_id, version, min(live_ops))
        if not decision:
            raise CredentialError(decision.reason, decision.detail)
        credential = Credential(
            token=secrets.token_urlsafe(18),
            installation=installation_id,
            version=version,
            scope=frozenset(live_ops),
        )
        self.credentials[credential.token] = credential
        return credential

    def use_credential(self, token: str, op: str, *,
                       purpose: str | None = None,
                       dataset: str | None = None,
                       source: str | None = None) -> Decision:
        """使用凭据时按当前状态复核，而不信任签发时刻的一次性结论。"""

        credential = self.credentials.get(token)
        if credential is None:
            return Decision(False, Reason.CREDENTIAL_INSTANCE, "未知凭据")
        if op not in credential.scope:
            return Decision(False, Reason.CREDENTIAL_SCOPE, op)
        if credential.version != self._version(self._installation(credential.installation)):
            return Decision(False, Reason.CREDENTIAL_SCOPE, "版本不再匹配")
        return self.check(credential.installation, credential.version, op,
                          purpose=purpose, dataset=dataset, source=source)

    def read(self, installation_id: str, job: str, op: str, dataset: str,
             purpose: str, source: str, at: int, *, strict: bool = True) -> ReadRecord | None:
        installation = self._installation(installation_id)
        version = self._version(installation) or ""
        decision = self.check(installation_id, version, op,
                              purpose=purpose, dataset=dataset, source=source)
        if not decision:
            if strict:
                raise EngineError(decision.reason, decision.detail)
            self.audit.append(f"{at}: 拒绝 {installation_id} {job} {op} ({decision.reason.value})")
            return None
        record = ReadRecord(installation_id, job, op, dataset, purpose, source, at)
        self.reads.append(record)
        return record

    def submit(self, installation_id: str, job: str, external_id: str, at: int) -> Submission:
        installation = self._installation(installation_id)
        version = self._version(installation) or ""
        decision = self.check(installation_id, version, PUBLISH_OP)
        if not decision:
            raise EngineError(decision.reason, decision.detail)
        existing = self.submissions.get((installation_id, job))
        if existing is not None:
            raise EngineError(Reason.DUPLICATE_DELIVERY,
                              f"{installation_id}/{job} 已提交为 {existing.external_id}")
        submission = Submission(installation_id, job, external_id, version)
        self.submissions[(installation_id, job)] = submission
        return submission

    def receive_receipt(self, installation_id: str, job: str, external_id: str,
                        receiver: str, at: int) -> None:
        submission = self.submissions.get((installation_id, job))
        if submission is None:
            raise EngineError(Reason.NO_PENDING_SUBMISSION, job)
        if submission.external_id != external_id:
            raise EngineError(Reason.NO_PENDING_SUBMISSION, external_id)
        if submission.receipt is not None:
            raise EngineError(Reason.DUPLICATE_DELIVERY, external_id)
        submission.receipt = receiver
        self.receipts.append({
            "installation": installation_id,
            "job": job,
            "external_id": external_id,
            "version": submission.version,
            "receiver": receiver,
            "at": at,
        })

    def query_receipt(self, installation_id: str, version: str, external_id: str) -> dict | None:
        """按关联实例与版本查证已接受的回执。"""

        for receipt in self.receipts:
            if (receipt["installation"], receipt["version"], receipt["external_id"]) \
                    == (installation_id, version, external_id):
                return dict(receipt)
        return None

    def query_submission(self, installation_id: str, job: str) -> dict | None:
        """查证本地未确认的提交；这里只读，不触发重新交付。"""

        submission = self.submissions.get((installation_id, job))
        if submission is None:
            return None
        return {
            "installation": installation_id,
            "job": submission.job,
            "external_id": submission.external_id,
            "version": submission.version,
            "receipt": submission.receipt,
            "confirmed": submission.receipt is not None,
        }

    # ---- 调查 -------------------------------------------------------------
    def explain(self, installation_id: str) -> dict:
        installation = self._installation(installation_id)
        self._refresh_status(installation)
        approval = installation.current_approval
        version = approval.version if approval else None
        release = None
        unknown = False
        if version is not None:
            try:
                release = self.release_for(version)
            except EngineError:
                unknown = True
        blockers: list[str] = []
        if installation.disabled:
            blockers.append(Reason.INSTALLATION_DISABLED.value)
        if approval is None:
            blockers.append(Reason.NO_APPROVAL.value)
        elif unknown:
            blockers.append(Reason.AMBIGUOUS_VERSION.value)
        elif release is None:
            blockers.append(Reason.UNKNOWN_VERSION.value)
        elif not release.verified:
            blockers.append(Reason.UNVERIFIED_DECLARATION.value)
        elif not self.is_trusted(release):
            blockers.append(Reason.TRUST_REVOKED.value)
        if approval is not None:
            for op in sorted(approval.ops):
                if op in approval.revoked_ops:
                    blockers.append(f"{Reason.OP_REVOKED.value}:{op}")

        can_run = (installation.status is InstallationStatus.RUNNING
                   and release is not None)
        continuable = sorted(
            op for op in (approval.ops if approval else ())
            if approval is not None and approval.covers(op)
            and op in release.operations
        ) if can_run else []
        pending = [
            {"job": s.job, "external_id": s.external_id, "version": s.version,
             "receipt": s.receipt}
            for s in self.submissions.values()
            if s.installation == installation_id
        ]
        return {
            "installation": installation_id,
            "group": installation.group,
            "status": installation.status.value,
            "version": version,
            "approver": approval.approver if approval else None,
            "approved_at": approval.at if approval else None,
            "manager": self.manager(installation.group),
            "blockers": blockers,
            "continuable_ops": continuable,
            "submissions": pending,
            "usable_reads": [r.job for r in self.reads if r.installation == installation_id],
            "purpose": installation.purpose,
            "dataset": installation.dataset,
            "source": self.source_for(installation_id),
        }

    # ---- 辅助 -------------------------------------------------------------
    def _installation(self, installation_id: str) -> Installation:
        try:
            return self.installations[installation_id]
        except KeyError as exc:
            raise EngineError(Reason.NOT_REGISTERED, installation_id) from exc


def load_engine(root=ROOT) -> Engine:
    """从仓库资料构造引擎，并把时间线重放到当前时刻。"""

    import json
    from pathlib import Path

    root = Path(root)
    read = lambda name: json.loads((root / "data" / name).read_text(encoding="utf-8"))
    return Engine(
        releases=load_releases(root),
        groups=read("research_groups.json"),
        timeline=read("timeline.json"),
    )
