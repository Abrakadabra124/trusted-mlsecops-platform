"""Resolve the original producer receipts from an authenticated v3 journal witness."""

from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import require_fields
from mlsecops.security_events import hexadecimal
from mlsecops.storage import object_id
from scripts import ci_decision_campaign as decision
from scripts import ci_intake_campaign as intake
from scripts import ci_isolation_campaign as isolation
from scripts import ci_original_controller as controller
from scripts import ci_original_inventory as inventory
from scripts import ci_original_security as security
from scripts import ci_original_statistical as statistical
from scripts import ci_tip_witness


def _read(state, name, pin, binding, *fields):
    record = controller._receipt(state, name, pin)
    require_fields(record, (*binding, *fields))
    final.subset(record, binding, "original-receipt-binding")
    return record


def _pins(pins, fields):
    require_fields(pins, fields)
    for pin in pins.values():
        object_id(pin)


def _distinct(*refs):
    final.need(len({object_id(pin) for pin in refs}) == len(refs), "original-receipt-reuse")


def _count(value):
    final.need(type(value) is int and value > 0, "original-receipt-count")


def _controller(state, originals):
    header = dict(schema_version=1, release_ready=False)
    record = _read(
        state,
        isolation.RECEIPT,
        originals["isolation_pin"],
        header,
        "owner",
        "reports",
        "upstream",
        "intake_pin",
    )
    owner = record["owner"]
    require_fields(owner, isolation.combined.COMMON)
    final.same(owner["freeze_pin"], originals["freeze_pin"], "original-receipt-freeze")
    final.need(
        isinstance(owner["run_owner"], dict)
        and owner["run_owner"]
        and isinstance(owner["expected"], dict)
        and isinstance(owner["freeze"], dict),
        "original-receipt-owner",
    )
    _pins(record["upstream"], controller.producer.upstream.GATES)
    _pins(record["reports"], isolation.lab.GATES)
    binding = dict(
        **header,
        run_owner=owner["run_owner"],
        source_revision=hexadecimal(owner["expected"].get("source_revision"), 40),
        demo=object_id(owner["freeze"].get(intake.DEMO)),
        controller_reports={g: record["reports"][g] for g in intake.AUTHORITY_FIELDS},
    )
    origin = _read(state, intake.RECEIPT, record["intake_pin"], binding, "pins")
    _pins(origin["pins"], intake.retention.FIELDS)
    return owner, record["intake_pin"]


def _archives(state, originals, owner, common):
    # Statistics precede shutdown. Only M19 and M23 carry the offline pin.
    archived = dict(**common, criteria_sha256=originals["criteria_sha256"], status="inconclusive")
    stopped = dict(**archived, offline_pin=originals["offline_pin"])
    record = _read(
        state,
        inventory.RECEIPT,
        originals["inventory_pin"],
        stopped,
        "measurement_pin",
        "pins",
        "count",
    )
    _count(record["count"])
    live_pin = record["measurement_pin"]
    measured = inventory._measurements(state, stopped, live_pin)
    inventory._pins(record["pins"], measured, stopped, live_pin)

    secure = _read(
        state,
        security.ARCHIVE_RECEIPT,
        originals["security_pin"],
        stopped,
        "security_pin",
        "pins",
        "count",
    )
    _count(secure["count"])
    _pins(secure["pins"], ("index", *security.replay.retention.PIN_FIELDS))
    final.subset(
        secure["pins"],
        dict(proposal=owner["freeze"].get(isolation.PROPOSAL), workspace=measured["workspace"]),
        "original-receipt-proposal-workspace",
    )

    stats = _read(
        state,
        statistical.RECEIPT,
        originals["statistical_pin"],
        archived,
        "statistical_pin",
        "pins",
        "counts",
    )
    _pins(stats["pins"], statistical.archive.NAMES)
    _distinct(*stats["pins"].values())
    require_fields(stats["counts"], statistical.archive.NAMES)
    for count in stats["counts"].values():
        _count(count)

    # The inner pins identify measurements, whereas the witness pins the archive receipts.
    _distinct(
        live_pin,
        secure["security_pin"],
        stats["statistical_pin"],
        originals["isolation_pin"],
        originals["decision_pin"],
        originals["inventory_pin"],
        originals["security_pin"],
        originals["statistical_pin"],
        originals["bundle_pin"],
        *(pin for group in originals["recovery_pins"].values() for pin in group.values()),
    )
    return live_pin


def files(state: Path, originals: dict) -> dict[str, str]:
    """Check the seven fixed files without opening a plan, report or archive."""
    originals = ci_tip_witness.validate_originals(originals)
    final.need(originals["schema_version"] == 3, "original-receipts-v3")
    owner, intake_pin = _controller(state, originals)
    common = dict(
        schema_version=1,
        release_ready=False,
        run_owner=owner["run_owner"],
        freeze_pin=originals["freeze_pin"],
        isolation_pin=originals["isolation_pin"],
    )
    record = _read(state, decision.RECEIPT, originals["decision_pin"], common, "pins")
    _pins(record["pins"], decision.decisions.GATES)
    _distinct(
        originals["decision_pin"],
        common["isolation_pin"],
        common["freeze_pin"],
        *record["pins"].values(),
    )
    measurement_pin = _archives(state, originals, owner, common)
    return {
        isolation.RECEIPT: originals["isolation_pin"],
        intake.RECEIPT: intake_pin,
        decision.RECEIPT: originals["decision_pin"],
        inventory.campaign.RECEIPT: measurement_pin,
        inventory.RECEIPT: originals["inventory_pin"],
        security.ARCHIVE_RECEIPT: originals["security_pin"],
        statistical.RECEIPT: originals["statistical_pin"],
    }
