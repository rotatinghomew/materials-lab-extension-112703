"""核对登记、安装批准与运行访问的本地边界。"""

import json
import unittest

from registry import (
    CredentialError,
    DeclarationError,
    Engine,
    EngineError,
    InstallationStatus,
    Reason,
    load_engine,
    load_releases,
)
from registry.declarations import load_manifest, load_publishers
from replay import ROOT

SCALE = "scale-adapter"


def load_json(name):
    return json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))


class DeclarationTests(unittest.TestCase):
    def test_signed_declarations_verify(self):
        releases = load_releases(ROOT)
        self.assertEqual(set(releases), {
            ("pub-a", SCALE, "1.4"),
            ("pub-a", SCALE, "1.5"),
            ("pub-a", SCALE, "2.0"),
            ("pub-b", "another-adapter", "1.1"),
        })
        self.assertTrue(all(r.verified for r in releases.values()))

    def test_manifest_and_names_agree(self):
        publishers = load_publishers(ROOT)
        manifest = load_manifest(ROOT)
        for (publisher, plugin, version), ops in manifest.items():
            self.assertEqual(publishers[publisher]["plugin"], plugin)
            self.assertIn(version, publishers[publisher]["versions"])
            self.assertEqual(load_releases(ROOT)[(publisher, plugin, version)].operations, ops)

    def test_unverified_declaration_is_not_trusted(self):
        releases = load_releases(ROOT, verify=False)
        self.assertFalse(any(r.verified for r in releases.values()))


class ApprovalScopeTests(unittest.TestCase):
    def setUp(self):
        self.engine = load_engine(ROOT)

    def test_baseline_approvals_land_pending_after_trust_stop(self):
        for installation in ("I71", "I81"):
            self.assertEqual(
                self.engine.explain(installation)["status"],
                InstallationStatus.PENDING.value,
            )

    def test_manager_change_keeps_prior_approval_but_blocks_new_ones(self):
        engine = load_engine(ROOT)
        # G7 在时刻 16 换管理人；既有批准仍然有效。
        self.assertEqual(engine.explain("I71")["approver"], "u16")
        with self.assertRaises(EngineError) as caught:
            engine.approve("I71", "1.5", ["sanitized.read"], "u16", 50)
        self.assertEqual(caught.exception.reason, Reason.NOT_CURRENT_MANAGER)
        engine.approve("I71", "1.5", ["sanitized.read"], "u17", 50)

    def test_approval_cannot_cross_installations(self):
        engine = load_engine(ROOT)
        engine.approve("I81", "1.5", ["sanitized.read", "summary.publish"], "u18", 50)
        self.assertTrue(engine.check("I81", "1.5", "sanitized.read"))
        decision = engine.check("I71", "1.5", "sanitized.read")
        self.assertFalse(decision)
        self.assertEqual(decision.reason, Reason.NO_APPROVAL)

    def test_approval_scope_is_bounded_to_group(self):
        engine = load_engine(ROOT)
        with self.assertRaises(EngineError) as caught:
            engine.approve("I71", "1.5", ["sanitized.read"], "u17", 50, dataset="D8")
        self.assertEqual(caught.exception.reason, Reason.SOURCE_MISMATCH)

    def test_signed_release_does_not_replace_installer_approval(self):
        engine = load_engine(ROOT)
        # 1.5 声明已核对，但 G7 未批准该版本。
        self.assertTrue(engine.release_for("1.5").verified)
        self.assertFalse(engine.check("I71", "1.5", "sanitized.read"))

    def test_different_versions_have_different_operations(self):
        engine = load_engine(ROOT)
        self.assertFalse(engine.check("I81", "2.0", "raw.read"))
        self.assertFalse(engine.check("I81", "1.4", "raw.read"))


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.engine = load_engine(ROOT)

    def test_same_scope_upgrade_still_needs_approval(self):
        assessment = self.engine.assess_upgrade("I71", "1.5")
        self.assertTrue(assessment.declaration_verified)
        self.assertTrue(assessment.old_ops_cover_new_ops)
        self.assertTrue(assessment.requires_new_approval)

    def test_wider_scope_upgrade_reports_gap(self):
        assessment = self.engine.assess_upgrade("I81", "2.0")
        self.assertFalse(assessment.old_ops_cover_new_ops)
        self.assertEqual(assessment.missing_ops, frozenset({"raw.read"}))

    def test_stopped_version_cannot_be_revived_without_approval(self):
        engine = load_engine(ROOT)
        engine.approve("I71", "1.4", ["sanitized.read", "summary.publish"], "u17", 50)
        self.assertEqual(engine.explain("I71")["status"],
                         InstallationStatus.PENDING.value)
        # 旧信任停用仍然覆盖 1.4；新批不能令其恢复运行。
        self.assertFalse(engine.check("I71", "1.4", "sanitized.read"))

    def test_pending_installation_does_not_borrow_other_group(self):
        engine = load_engine(ROOT)
        engine.approve("I81", "1.5", ["sanitized.read", "summary.publish"], "u18", 50)
        self.assertTrue(engine.check("I81", "1.5", "sanitized.read"))
        self.assertFalse(engine.check("I71", "1.5", "sanitized.read"))
        self.assertEqual(engine.explain("I71")["status"],
                         InstallationStatus.PENDING.value)


class RuntimeTests(unittest.TestCase):
    def test_revocation_keeps_prior_reads_but_blocks_new_ones(self):
        engine = Engine(
            releases=load_releases(ROOT),
            groups=load_json("research_groups.json"),
            timeline=[],
        )
        engine.approve("I71", "1.4", ["sanitized.read", "summary.publish"], "u16", 1)
        record = engine.read("I71", "JB1", "sanitized.read", "D7", "校准",
                             engine.source_for("I71"), 2)
        engine.revoke_op("I71", "sanitized.read", 3)
        self.assertIn(record, engine.reads)
        with self.assertRaises(EngineError) as caught:
            engine.read("I71", "JB2", "sanitized.read", "D7", "校准",
                        engine.source_for("I71"), 4)
        self.assertEqual(caught.exception.reason, Reason.OP_REVOKED)

    def test_published_revocation_blocks_later_submissions(self):
        engine = load_engine(ROOT)
        # 时刻 26 已收回 I71 的 summary.publish；旧 1.4 又被信任停用。
        with self.assertRaises(EngineError) as caught:
            engine.submit("I71", "JB41", "ext-x", 60)
        self.assertIn(caught.exception.reason,
                      {Reason.TRUST_REVOKED, Reason.OP_REVOKED})

    def test_credential_bound_to_instance_and_version(self):
        engine = Engine(
            releases=load_releases(ROOT),
            groups=load_json("research_groups.json"),
            timeline=[],
        )
        engine.approve("I71", "1.4", ["sanitized.read"], "u16", 1)
        credential = engine.issue_credential("I71", "1.4")
        self.assertTrue(engine.use_credential(credential.token, "sanitized.read",
                                              purpose="校准", dataset="D7",
                                              source="G7:校准:D7"))
        self.assertFalse(engine.use_credential(credential.token, "sanitized.read",
                                               purpose="拼图", dataset="D7"))
        with self.assertRaises(CredentialError):
            engine.issue_credential("I81", "1.4")

    def test_credential_rechecked_after_trust_stop(self):
        engine = Engine(
            releases=load_releases(ROOT),
            groups=load_json("research_groups.json"),
            timeline=[],
        )
        engine.approve("I71", "1.4", ["sanitized.read"], "u16", 1)
        credential = engine.issue_credential("I71", "1.4")
        engine.stop_trust("pub-a", "1.4", 5)
        decision = engine.use_credential(credential.token, "sanitized.read")
        self.assertEqual(decision.reason, Reason.TRUST_REVOKED)

    def test_receipt_queried_by_instance_and_version(self):
        engine = load_engine(ROOT)
        receipt = engine.query_receipt("I81", "1.4", "rece-8")
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["receiver"], "accepted")
        self.assertIsNone(engine.query_receipt("I81", "2.0", "rece-8"))
        self.assertIsNone(engine.query_receipt("I71", "1.4", "rece-8"))

    def test_unconfirmed_submission_can_be_inspected_not_redelivered(self):
        engine = Engine(
            releases=load_releases(ROOT),
            groups=load_json("research_groups.json"),
            timeline=[],
        )
        engine.approve("I81", "1.4", ["sanitized.read", "summary.publish"], "u18", 1)
        engine.submit("I81", "JB9", "ext-9", 2)
        inspected = engine.query_submission("I81", "JB9")
        self.assertFalse(inspected["confirmed"])
        with self.assertRaises(EngineError) as caught:
            engine.submit("I81", "JB9", "ext-9", 3)
        self.assertEqual(caught.exception.reason, Reason.DUPLICATE_DELIVERY)

    def test_disable_is_final_for_credential(self):
        engine = Engine(
            releases=load_releases(ROOT),
            groups=load_json("research_groups.json"),
            timeline=[],
        )
        engine.approve("I71", "1.4", ["sanitized.read"], "u16", 1)
        credential = engine.issue_credential("I71", "1.4")
        engine.disable("I71", 5, by="u16")
        self.assertEqual(engine.use_credential(credential.token, "sanitized.read").reason,
                         Reason.INSTALLATION_DISABLED)
        with self.assertRaises(EngineError) as caught:
            engine.approve("I71", "1.5", ["sanitized.read"], "u16", 6)
        self.assertEqual(caught.exception.reason, Reason.INSTALLATION_DISABLED)


class ExplanationTests(unittest.TestCase):
    def test_explanation_separates_trust_from_approval(self):
        engine = load_engine(ROOT)
        detail = engine.explain("I71")
        self.assertIn(Reason.TRUST_REVOKED.value, detail["blockers"])
        self.assertIn(f"{Reason.OP_REVOKED.value}:summary.publish", detail["blockers"])
        self.assertEqual(detail["source"], "G7:校准:D7")
        self.assertEqual(detail["purpose"], "校准")
        self.assertEqual(detail["dataset"], "D7")
        self.assertEqual(detail["manager"], "u17")

    def test_explanation_lists_prior_reads(self):
        detail = load_engine(ROOT).explain("I71")
        self.assertEqual(detail["usable_reads"], ["JB41"])

    def test_unknown_installation(self):
        with self.assertRaises(EngineError) as caught:
            load_engine(ROOT).explain("I99")
        self.assertEqual(caught.exception.reason, Reason.NOT_REGISTERED)


if __name__ == "__main__":
    unittest.main()
