"""Offline campaign composition with real frozen readers, signed fixtures and AES-GCM."""

import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mlsecops import ci_transfer, signing
from mlsecops.contracts import Rejected, bounded_read, canonical, decode, digest, write_json
from scripts import candidate_lineage_qualification as lineage
from scripts import ci_campaign_producer as producer
from scripts import ci_isolation_campaign as isolation
from scripts import ci_upstream_transfer_qualification as upstream_fixture
from scripts import frozen_candidate_transfer as transfer

KEY = bytes(range(32))  # Public test vector.
ENV = dict(
    GITHUB_REPOSITORY=ci_transfer.REPOSITORY,
    GITHUB_RUN_ID="123456",
    GITHUB_RUN_ATTEMPT="1",
    GITHUB_JOB="candidate",
)
SOURCE = dict(source_revision="a" * 40, source_fingerprint="b" * 64, image_id="sha256:" + "c" * 64)


class ProducerCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(producer, "os", SimpleNamespace(environ=ENV.copy())))
        self.host = self.enterContext(patch.object(producer, "hosted"))
        self.sql = self.enterContext(patch.object(producer.storage_bootstrap, "validate"))

    def prepare(self, key=KEY):
        return producer.prepare(self.root, self.state, key=key)


class Refusals(ProducerCase):
    def setUp(self):
        super().setUp()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / ".runtime"
        self.state.mkdir()
        self.enterContext(patch.object(producer, "source", return_value=SOURCE))
        self.propose = self.enterContext(patch.object(producer.release_native, "qualify"))

    def test_invalid_external_key_fails_before_creating_authority(self):
        for key in (None, b"", b"a" * 31, bytearray(KEY), "a" * 32):
            with self.subTest(key_type=type(key)), self.assertRaises(Rejected):
                self.prepare(key)
        self.propose.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])

    def test_isolation_never_defaults_to_issuing_a_proposal(self):
        with patch.object(isolation, "resume") as resume:
            for pin in (
                None,
                1,
                b"a" * 64,
                "",
                "a" * 63,
                "a" * 65,
                "A" * 64,
                "z" * 64,
                "a" * 64 + "\n",
            ):
                with self.subTest(pin=pin), self.assertRaises(Rejected):
                    producer.prepare_from_isolation(
                        self.root, self.state, key=KEY, isolation_pin=pin
                    )
            with self.assertRaises(Rejected):
                producer.prepare_from_isolation(
                    self.root, self.state, key=b"", isolation_pin="a" * 64
                )
            resume.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])
        self.propose.assert_not_called()

    def test_foreign_run_fails_before_proposal(self):
        with (
            patch.dict(producer.os.environ, GITHUB_REPOSITORY="another/repo"),
            self.assertRaises(Rejected),
        ):
            self.prepare()
        self.propose.assert_not_called()

    def test_existing_proposal_freeze_or_campaign_is_preserved(self):
        for name in (transfer.delivery.PROPOSAL, transfer.RECEIPT, "release-proposals/old/report"):
            with self.subTest(name=name):
                path = self.state / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"previous attempt")
                with self.assertRaises(Rejected):
                    self.prepare()
                self.assertEqual(path.read_bytes(), b"previous attempt")
                self.propose.assert_not_called()
                path.unlink()

    def test_overlapping_call_and_retry_after_interruption_cannot_repropose(self):
        def interrupted(*args):
            with self.assertRaises(Rejected):
                self.prepare()
            raise InterruptedError("proposal may already have reached storage")

        self.propose.side_effect = interrupted
        with self.assertRaises(InterruptedError):
            self.prepare()
        with self.assertRaises(Rejected):
            self.prepare()
        self.propose.assert_called_once()

    def test_another_writer_claiming_after_preflight_wins_exclusively(self):
        check = producer.require_unproposed

        def competing_claim(state):
            check(state)
            (state / producer.CLAIM).mkdir()

        with (
            patch.object(producer, "require_unproposed", competing_claim),
            self.assertRaises(Rejected),
        ):
            self.prepare()
        self.propose.assert_not_called()

    def test_proposal_changed_during_write_refuses_before_freeze(self):
        self.propose.return_value = dict(status="pass", source=SOURCE, source_dirty=False)
        with (
            patch.object(producer, "write_json", lambda path, value: path.write_bytes(b"other")),
            self.assertRaises(Rejected),
        ):
            (self.state / "evidence").mkdir()
            self.prepare()
        self.assertFalse((self.state / transfer.RECEIPT).exists())

    def test_dirty_failed_or_foreign_proposal_cannot_freeze(self):
        valid = dict(status="pass", source=SOURCE, source_dirty=False)
        for change in (
            dict(source_dirty=0),
            dict(status="fail"),
            dict(source=SOURCE | {"image_id": "foreign"}),
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                self.state = Path(directory)
                self.propose.return_value = valid | change
                with self.assertRaises(Rejected):
                    self.prepare()
                self.assertFalse((self.state / transfer.RECEIPT).exists())


class PacketCase(ProducerCase):
    @classmethod
    def setUpClass(cls):
        upstream_fixture.UpstreamTransferTests.setUpClass()
        cls.addClassCleanup(upstream_fixture.UpstreamTransferTests.doClassCleanups)

    def setUp(self):
        super().setUp()
        self.content = canonical(
            [dict(entity_id=1000 + i, features=[0.5] * 6, label=i % 2) for i in range(32)]
        )
        self.sample = upstream_fixture.UpstreamTransferTests()
        with patch.object(
            lineage.CandidateLineageContracts,
            "split_contents",
            {"validation": self.content},
            create=True,
        ):
            self.sample.setUp()
        self.addCleanup(self.sample.doCleanups)
        self.root, self.state = self.sample.root, self.sample.state
        fx = self.sample.fx
        campaign = fx.verified["manifest"]["release_id"]
        self.proposal = fx.proposal | dict(campaign_id=campaign)
        (self.state / transfer.delivery.PROPOSAL).unlink()
        (self.state / transfer.RECEIPT).unlink()
        self.source = self.enterContext(patch.object(producer, "source", return_value=fx.source))
        capture = producer.m18_delivery_freeze
        self.enterContext(patch.object(capture, "source", return_value=fx.source))
        self.enterContext(patch.object(capture.release_bundle, "load", return_value=fx.package))
        self.capture = self.enterContext(patch.object(capture, "capture", wraps=capture.capture))

        def propose(root, state, image):
            write_json(
                state / "release-proposals" / campaign / "policy-envelope.json",
                fx.release.policy_envelope,
            )
            write_json(state / "release-proposals" / campaign / "report.json", self.proposal)
            return self.proposal

        self.propose = self.enterContext(
            patch.object(producer.release_native, "qualify", side_effect=propose)
        )
        self.fetch = self.enterContext(
            patch.object(producer.storage, "get", return_value=self.content)
        )

    def assert_packets(self, result):
        self.assertEqual(result.keys(), {"owner", "reports", "sealed"})
        owner, packets = result["owner"], result["sealed"]
        self.assertEqual(owner["expected"], self.sample.owner["expected"])
        self.assertEqual(owner["run_owner"], self.sample.owner["run_owner"])
        self.assertEqual(result["reports"], self.sample.reports)
        self.assertEqual(owner["freeze_pin"], digest(bounded_read(self.state / transfer.RECEIPT)))
        self.capture.assert_called_once()
        self.fetch.assert_called_once_with(
            self.state.resolve() / "storage-clients/publisher", "validation", digest(self.content)
        )
        phases = {
            "candidate-shared": "M11-M12",
            "candidate-serving": "M13",
            "upstream-serving": "upstream-M13",
            "validation-serving": "validation-M13",
        }
        self.assertEqual(packets.keys(), phases.keys())
        plaintext = {}
        for name, phase in phases.items():
            packet = packets[name]
            context = packet["context"]
            self.assertEqual(context["phase"], phase)
            self.assertEqual(context["proposal_sha256"], self.proposal["proposal_reference"])
            self.assertFalse(packet["release_ready"])
            plaintext[name] = ci_transfer.open(
                packet["envelope"],
                key=KEY,
                expected_context=context,
                expected_ciphertext_sha256=packet["ciphertext_sha256"],
            )
        self.assertEqual(plaintext["candidate-shared"], plaintext["candidate-serving"])
        receipts = decode(plaintext["upstream-serving"])
        self.assertEqual((receipts["authority"], receipts["reports"]), (owner, self.sample.reports))
        for gate, pin in self.sample.reports.items():
            path = f"evidence/{gate}.json"
            raw = signing.decode64(receipts["files"][path])
            self.assertEqual(digest(raw), pin)
            self.assertEqual(raw, bounded_read(self.state / path))
        validation = decode(plaintext["validation-serving"])
        self.assertEqual(validation["authority"], owner)
        self.assertEqual(signing.decode64(validation["validation"]), self.content)
        self.assertEqual(
            packets["candidate-shared"]["manifest_sha256"],
            packets["candidate-serving"]["manifest_sha256"],
        )
        for name in ("candidate-shared", "candidate-serving"):
            manifest, _ = transfer.unpack(plaintext[name], packets[name]["manifest_sha256"])
            self.assertEqual(manifest["freeze_sha256"], owner["freeze_pin"])
            self.assertEqual(manifest["run_owner"], owner["run_owner"])


class PacketTests(PacketCase):
    def test_same_original_archive_in_both_phases_and_one_validation_fetch(self):
        self.assert_packets(self.prepare())
        with self.assertRaises(Rejected):
            self.prepare()
        self.capture.assert_called_once()
        self.propose.assert_called_once()

    def test_legacy_prepare_rejects_a_different_frozen_source(self):
        with (
            patch.object(
                transfer.delivery, "frozen", return_value=(self.sample.fx.values | SOURCE, {}, {})
            ),
            self.assertRaisesRegex(Rejected, "ci_campaign_frozen_source"),
        ):
            self.prepare()
        self.fetch.assert_not_called()

    def test_wrong_storage_bytes_refuse_without_seed_reconstruction(self):
        self.fetch.return_value = canonical([])
        with self.assertRaises(Rejected):
            self.prepare()
        self.fetch.assert_called_once()
        with self.assertRaises(Rejected):
            self.prepare()
        self.capture.assert_called_once()

    def test_different_candidate_archive_between_phases_refuses_handoff(self):
        seal = producer.bridge.seal

        def substituted(*args, **kwargs):
            packet = seal(*args, **kwargs)
            if kwargs["phase"] == "M13":
                packet["manifest_sha256"] = "0" * 64
            return packet

        with patch.object(producer.bridge, "seal", substituted), self.assertRaises(Rejected):
            self.prepare()

    def test_changed_source_after_sealing_refuses_batch(self):
        self.source.side_effect = [self.sample.fx.source, SOURCE]
        with self.assertRaises(Rejected):
            self.prepare()
        self.fetch.assert_called_once()

    def test_fractional_loss_of_last_reserved_second_after_last_packet_refuses_batch(self):
        expires = self.sample.fx.values["proposal_expires_at"]
        original = producer.validation.seal

        completed = []

        def last_packet(*args, **kwargs):
            value = original(*args, **kwargs)
            completed.append(value["context"]["phase"])
            self.enterContext(
                patch.object(time, "time_ns", return_value=(expires - 600) * 10**9 + 1)
            )
            return value

        self.sample.clock = expires - 600
        with patch.object(producer.validation, "seal", last_packet), self.assertRaises(Rejected):
            self.prepare()
        self.fetch.assert_called_once()
        self.assertEqual(completed, ["validation-M13"])


class IsolationTests(PacketCase):
    def setUp(self):
        super().setUp()
        fx = self.sample.fx
        origin = producer.put(
            self.state,
            isolation.intake.RECEIPT,
            dict(
                schema_version=1,
                run_owner=producer.run_owner(),
                source_revision=fx.source["source_revision"],
                demo=fx.freeze[isolation.intake.DEMO],
                controller_reports={g: fx.index["reports"][g] for g in ("M04", "M20")},
                release_ready=False,
            ),
        )
        (self.state / isolation.REPORT).unlink()
        self.m05 = fx.reports["M05"]
        self.m05.pop("release_ready")  # The native M05 wrapper omits this optional field.
        self.m05["input_digests"]["proposal_packet"] = digest(canonical(self.proposal) + b"\n")

        def reconcile(*args, **kwargs):
            return {
                g: digest(bounded_read(self.state / f"evidence/{g}.json"))
                for g in ("M03", "M04", "M05", "M07", "M20")
            }

        # Write the real isolation receipt. Only the native measurements are synthetic.
        with (
            patch.object(
                isolation,
                "os",
                SimpleNamespace(environ={"GITHUB_SHA": fx.source["source_revision"]}),
            ),
            patch.object(isolation.acceptance, "report", return_value=self.m05),
            patch.object(isolation.controller_delivery, "reconcile", reconcile),
            patch.object(isolation.lab, "capture", side_effect=lambda *args, **kw: kw["pins"]),
        ):
            self.pin = isolation.start(self.root, intake_pin=origin)
        self.origin = isolation._read(self.state, self.pin, producer.run_owner())
        self.propose.assert_called_once()
        self.capture.assert_called_once()
        self.host.reset_mock()
        self.resume = self.enterContext(patch.object(isolation, "resume", wraps=isolation.resume))

    def resume_packets(self):
        with patch.object(producer, "freeze_original", side_effect=AssertionError("reissue")):
            return producer.prepare_from_isolation(
                self.root, self.state, key=KEY, isolation_pin=self.pin
            )

    def test_pinned_original_once_at_exact_reserve_and_legacy_cannot_reissue(self):
        self.sample.clock = self.sample.fx.values["proposal_expires_at"] - 600
        result = self.resume_packets()
        self.host.assert_called_once()
        self.sql.assert_called_with(self.state)
        self.resume.assert_called_once_with(
            self.root,
            self.state,
            pin=self.pin,
            run_owner=producer.run_owner(),
            source=self.sample.fx.source,
        )
        self.assertEqual(result["owner"], self.origin["owner"])
        self.assert_packets(result)
        with self.assertRaises(Rejected):
            self.resume_packets()
        with self.assertRaises(Rejected):
            self.prepare()
        self.resume.assert_called_once()
        self.propose.assert_called_once()
        self.capture.assert_called_once()

    def test_overlap_and_interruption_leave_permanent_claim(self):
        def interrupted(*args, **kwargs):
            with self.assertRaises(Rejected):
                self.resume_packets()
            raise KeyboardInterrupt

        self.resume.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt):
            self.resume_packets()
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.resume.assert_called_once()
        self.fetch.assert_not_called()

    def test_tampered_receipt_refused_even_with_original_owner(self):
        producer.put(self.state, isolation.RECEIPT, self.origin | dict(intake_pin="0" * 64))
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_other_attempt_cannot_use_receipt(self):
        with patch.dict(producer.os.environ, GITHUB_RUN_ATTEMPT="2"), self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_other_checkout_cannot_use_receipt(self):
        self.source.return_value = SOURCE
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_foreign_owner_returned_from_resume_is_not_used(self):
        self.resume.return_value = self.origin["owner"] | {"freeze_pin": "0" * 64}
        with patch.object(producer.bridge, "seal") as seal, self.assertRaises(Rejected):
            self.resume_packets()
        seal.assert_not_called()

    def test_second_campaign_directory_refused(self):
        (self.state / "release-proposals" / ("f" * 32)).mkdir()
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_missing_proposal_claim_refused(self):
        (self.state / producer.CLAIM).rmdir()
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_original_campaign_copy_must_match_the_frozen_report(self):
        sibling = self.state / "release-proposals" / self.proposal["campaign_id"] / "report.json"
        sibling.write_bytes(bounded_read(sibling) + b" ")
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_replaced_m05_file_even_if_semantically_identical(self):
        path = self.state / isolation.REPORT
        path.write_bytes(bounded_read(path) + b" ")
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def assert_repinned_m05_rejected(self):
        self.origin["reports"]["M05"] = producer.put(self.state, isolation.REPORT, self.m05)
        self.pin = producer.put(self.state, isolation.RECEIPT, self.origin)
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_not_called()

    def test_repinned_m05_for_a_different_proposal(self):
        self.m05["input_digests"]["proposal_packet"] = self.proposal["proposal_reference"]
        self.assert_repinned_m05_rejected()

    def test_repinned_m05_for_a_different_candidate(self):
        self.m05["input_digests"]["candidate_reference"] = "a" * 64
        self.assert_repinned_m05_rejected()

    def test_repinned_m05_inconclusive(self):
        self.m05.update(status="inconclusive", exit_code=2)
        self.assert_repinned_m05_rejected()

    def test_m03_replacement_after_sealing_refused_without_retry(self):
        seal = producer.validation.seal

        def changed(*args, **kwargs):
            packet = seal(*args, **kwargs)
            producer.put(self.state, "evidence/M03.json", {"gate": "M03"})
            return packet

        with patch.object(producer.validation, "seal", changed), self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_called_once()
        with self.assertRaises(Rejected):
            self.resume_packets()
        self.resume.assert_called_once()

    def test_m07_packet_bytes_must_match_even_when_report_map_is_preserved(self):
        seal = producer.upstream.seal

        def changed(*args, **kwargs):
            packet = seal(*args, **kwargs)
            doc = self.sample.packet(packet)
            doc["files"]["evidence/M07.json"] = signing.encode64(b'{"gate":"M07"}')
            return self.sample.reencrypt(packet, doc)

        with patch.object(producer.upstream, "seal", changed), self.assertRaises(Rejected):
            self.resume_packets()
        self.fetch.assert_called_once()

    def test_same_archive_with_a_swapped_phase_is_not_a_serving_context(self):
        seal = producer.bridge.seal

        def changed(*args, **kwargs):
            packet = seal(*args, **kwargs)
            if kwargs["phase"] == "M13":
                packet["context"]["phase"] = "M11-M12"
            return packet

        with (
            patch.object(producer.bridge, "seal", changed),
            self.assertRaisesRegex(Rejected, "campaign-packet-context"),
        ):
            self.resume_packets()

    def test_changed_upstream_pin_map_is_not_accepted_with_intact_files(self):
        seal = producer.seal_serving

        def changed(*args, **kwargs):
            reports, packets = seal(*args, **kwargs)
            return reports | {"M07": reports["M03"]}, packets

        with (
            patch.object(producer, "seal_serving", changed),
            self.assertRaisesRegex(Rejected, "campaign-isolation-upstream"),
        ):
            self.resume_packets()

    def test_replaced_storage_after_export_refuses_all_packets(self):
        self.sql.side_effect = [dict(container_id="a" * 64), dict(container_id="b" * 64)]
        with self.assertRaisesRegex(Rejected, "campaign-storage-changed"):
            self.resume_packets()
        self.fetch.assert_called_once()

    def test_last_readback_is_included_in_the_original_reserve(self):
        expires = self.sample.fx.values["proposal_expires_at"]
        self.sample.clock = expires - 600
        unpack = producer.upstream._unpack

        def elapsed(*args):
            files = unpack(*args)
            self.enterContext(
                patch.object(time, "time_ns", return_value=(expires - 600) * 10**9 + 1)
            )
            return files

        with (
            patch.object(producer.upstream, "_unpack", side_effect=elapsed) as readback,
            self.assertRaises(Rejected),
        ):
            self.resume_packets()
        readback.assert_called_once()
        self.fetch.assert_called_once()

    def test_fractional_second_under_reserve_before_resume_refuses_export(self):
        expires = self.sample.fx.values["proposal_expires_at"]
        with (
            patch.object(time, "time_ns", return_value=(expires - 600) * 10**9 + 1),
            patch.object(producer.bridge, "seal") as seal,
            self.assertRaises(Rejected),
        ):
            self.resume_packets()
        seal.assert_not_called()
        self.fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
