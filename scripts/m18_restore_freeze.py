"""Restore only the original M18 freeze shared by two independently checked archives."""

from mlsecops import final_evidence as final
from mlsecops.contracts import canonical, require_fields
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_combined_retention as combined
from scripts.m18_index_inputs import HEADER


def _files(archive, owner):
    named = {**owner["freeze"], transfer.RECEIPT: owner["freeze_pin"]}

    def read(name, limit):
        pin = name.removeprefix(transfer.CAS) if name.startswith(transfer.CAS) else named[name]
        return final.blob(archive, pin, limit)

    files, _, _ = transfer.checked_files(
        read, freeze_pin=owner["freeze_pin"], freeze=owner["freeze"], expected=owner["expected"]
    )
    return files


def stage(root, state, *, options, draft, put):
    """Stage exact preimages for historical replay. Governance and M18 remain separate."""
    serving, shared = options["serving_archive"], options["shared_archive"]
    final.need(serving != shared, "restore-freeze-archives")
    left, right = combined._owners(options["serving_owner"], options["shared_owner"])
    require_fields(left["freeze"], transfer.delivery.FILES)
    expected = left["expected"]
    pin = left["freeze_pin"]
    final.subset(
        draft,
        dict(freeze_sha256=pin, proposal_reference=expected["proposal_reference"]),
        "restore-freeze-owner",
    )

    # The draft header must reproduce the original receipt, including its final newline.
    header = {key: draft[key] for key in HEADER}
    files = _files(serving, left)
    receipt = files[transfer.RECEIPT]
    final.need(receipt == canonical(header) + b"\n", "restore-freeze-header")
    final.need(files == _files(shared, right), "restore-freeze-disagreement")

    for name, raw in files.items():
        put(name, raw)
    put(transfer.CAS + pin, receipt)
    values, keys, _ = transfer.delivery.frozen(root, state, header)
    final.same({k: values[k] for k in transfer.IDENTITY}, expected, "restore-freeze-identity")
    return values, keys
