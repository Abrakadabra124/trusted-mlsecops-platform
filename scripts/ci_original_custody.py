"""Private producer read-set. A signed local inventory never grants release authority."""

from contextlib import contextmanager

from mlsecops import final_evidence as final
from mlsecops import signing
from mlsecops.contracts import bounded_read, canonical, decode, digest, require_fields
from mlsecops.storage import object_id
from scripts import ci_original_receipts as receipts
from scripts import (
    ci_promotion_campaign,
    ci_repeat_campaign,
    ci_tip_witness,
    m18_adversarial_retention,
    m18_intake_retention,
    m18_inventory_retention,
    m18_isolation_retention,
    m18_owner_plan,
    m18_restore_files,
    m18_security_retention,
)
from scripts import ci_recovery_bundle as bundle

KIND = "campaign-private-original-inventory"
FILE = "evidence/ci-original-custody.private.json"
STORES = (
    m18_isolation_retention.STORE,
    m18_intake_retention.STORE,
    ci_repeat_campaign.STORE,
    ci_promotion_campaign.STORE,
    m18_adversarial_retention.STORE,
    m18_inventory_retention.STORE,
    m18_security_retention.ARCHIVE,
)
MAX_OBJECTS = 65536
LIMIT = 8 * final.LIMIT


@contextmanager
def observe(state):
    """Only successful reads of expected roots count. No scan of the producer workspace."""
    seen = {name: set() for name in STORES}
    with final.observe_blobs({state / name: refs for name, refs in seen.items()}):
        yield seen


def _record(packet, originals, archives):
    pins = ci_tip_witness.validate_originals(originals)
    final.need(pins["schema_version"] == 3, "custody-version")
    final.need(type(packet) is bytes and 0 < len(packet) <= ci_tip_witness.LIMIT, "custody-packet")
    require_fields(archives, STORES)
    count = 0
    for refs in archives.values():
        final.need(type(refs) is list and refs, "custody-archive")
        count += len(refs)
        final.need(count <= MAX_OBJECTS, "custody-count")
        for ref in refs:
            object_id(ref)
        final.need(refs == sorted(set(refs)), "custody-order")
    return dict(
        schema_version=1,
        release_ready=False,
        packet_sha256=digest(packet),
        originals_sha256=digest(canonical(pins)),
        archives=archives,
    )


def _verify(raw, *, packet, originals, trusted_public):
    signed = decode(raw, LIMIT)
    value = signing.verify(signed, KIND, trusted_public)
    require_fields(
        value, ("schema_version", "release_ready", "packet_sha256", "originals_sha256", "archives")
    )
    archives = value["archives"]
    expected = _record(packet, originals, archives)
    final.need(signed["payload"] == signing.encode64(canonical(expected)), "custody-binding")
    signature = signed["signatures"][0]["sig"]
    final.need(signature == signing.encode64(signing.decode64(signature)), "custody-signature")
    final.need(raw == canonical(signed), "custody-encoding")
    return archives


def seal(state, seen, *, packet, originals, trusted_public, key_path):
    """Local only. The publisher has verified the original receipts and sealed this packet."""
    archives = {name: sorted(pins) for name, pins in seen.items()}
    payload = _record(packet, originals, archives)
    raw = canonical(signing.sign(payload, KIND, key_path))
    _verify(raw, packet=packet, originals=originals, trusted_public=trusted_public)
    target = m18_restore_files._path(state, FILE)
    m18_owner_plan._install(target, raw)
    m18_restore_files._read(state, FILE, digest(raw))


def manifest(state, *, packet, originals, trusted_public):
    """Caller authenticates the exact terminal packet. The signed lists supply no paths."""
    raw = bounded_read(m18_restore_files._path(state, FILE), LIMIT)
    archives = _verify(raw, packet=packet, originals=originals, trusted_public=trusted_public)
    files = {
        FILE: digest(raw),
        bundle.FILE: originals["bundle_pin"],
        **receipts.files(state, originals),
    }
    for name, refs in archives.items():
        for ref in refs:
            files[f"{name}/evidence/M18-objects/{ref}"] = ref
    return files
