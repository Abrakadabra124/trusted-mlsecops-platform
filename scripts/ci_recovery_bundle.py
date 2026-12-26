"""Private-local recovery copy. No network, external paths or issuance authority."""

import secrets
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from mlsecops import final_evidence as final
from mlsecops import storage_backup
from mlsecops.contracts import (
    Rejected,
    atomic_write,
    canonical,
    decode,
    digest,
    require_fields,
    safe_child,
)
from mlsecops.storage import object_id
from scripts import ci_campaign_control as control
from scripts import ci_serving_retention as serving
from scripts import frozen_candidate_transfer as transfer
from scripts import m18_canary_retention as canary
from scripts import m18_recovery_retention as recovery

READERS = {"M16": canary, "M17": recovery}
FILE = "ci-recovery-local/originals.bin"
MAGIC = b"MLSRLOC\x01"
MAX_TOTAL = serving.TOTAL + storage_backup.MAX_ARCHIVE
LIMIT = len(MAGIC) + 12 + MAX_TOTAL + 16
HEADER = 32768


def _context(owner, pins):
    require_fields(pins, READERS)
    seen = set()
    for gate, reader in READERS.items():
        require_fields(pins[gate], reader.FIELDS)
        for pin in pins[gate].values():
            final.need(object_id(pin) not in seen, "local-originals-duplicate")
            seen.add(pin)
    source = {k: owner["expected"][k] for k in transfer.delivery.SOURCE}
    control.binding(owner["run_owner"], source)
    return MAGIC + canonical(
        dict(
            run_owner=owner["run_owner"],
            freeze_pin=object_id(owner["freeze_pin"]),
            freeze=owner["freeze"],
            expected=owner["expected"],
            pins=pins,
        )
    )


def _cipher(key):
    final.need(type(key) is bytes and len(key) == 32, "local-originals-key")
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=MAGIC).derive(key)
    return AESGCM(derived)


def _validate(index):
    require_fields(index, (*READERS, "backup", "manifest", "dump"))
    object_id(index["backup"])
    for name, limit in (("manifest", final.LIMIT), ("dump", storage_backup.MAX_ARCHIVE)):
        size = index[name]
        final.need(type(size) is int and 0 < size <= limit, "local-originals-file")
    for gate in READERS:
        sizes = index[gate]
        final.need(isinstance(sizes, dict) and 0 < len(sizes) <= 128, "local-originals-count")
        for pin, size in sizes.items():
            object_id(pin)
            final.need(type(size) is int and 0 < size <= serving.LIMIT, "local-originals-object")
    header = canonical(index)
    total = 4 + len(header) + index["manifest"] + index["dump"]
    total += sum(sum(index[gate].values()) for gate in READERS)
    final.need(len(header) <= HEADER and total <= MAX_TOTAL, "local-originals-total")
    return header, total


def _encode(first, second):
    objects, backup, manifest, dump = second
    groups = dict(M16=first, M17=objects)
    index = {
        gate: {pin: len(data) for pin, data in group.items()} for gate, group in groups.items()
    }
    index.update(backup=backup, manifest=len(manifest), dump=len(dump))
    header, _ = _validate(index)
    # Two fixed backup slots precede both object collections. Neither is a CAS object.
    parts = [len(header).to_bytes(4, "big"), header, manifest, dump]
    private = {digest(dump), digest(manifest)}
    for group in groups.values():
        for pin, data in sorted(group.items()):
            final.need(pin == digest(data) and pin not in private, "local-originals-cas")
            parts.append(data)
    for part in parts[2:]:
        final.need(not transfer.SECRET_BYTES.search(part), "local-originals-private-material")
    return b"".join(parts)


def _unpack(folder, raw):
    size = int.from_bytes(raw[:4], "big")
    final.need(0 < size <= HEADER and 4 + size <= len(raw), "local-originals-header")
    index = decode(raw[4 : 4 + size], HEADER)
    header, total = _validate(index)
    final.need(header == raw[4 : 4 + size] and total == len(raw), "local-originals-frame")
    view = memoryview(raw)
    offset = 4 + size
    backup = folder / recovery.STORE / "backups" / index["backup"]
    private = set()
    for name, field in (("manifest.json", "manifest"), ("data.dump", "dump")):
        content = view[offset : offset + index[field]]
        private.add(digest(content))
        atomic_write(backup / name, content)
        offset += len(content)
    for gate, reader in READERS.items():
        for pin, length in sorted(index[gate].items()):
            data = view[offset : offset + length]
            final.need(pin == digest(data) and pin not in private, "local-originals-object-digest")
            atomic_write(folder / reader.STORE / transfer.CAS / pin, data)
            offset += length


def _verified(root, folder, owner, values, pins):
    def read(gate):
        reader = READERS[gate]
        archive = serving.location(root, folder / reader.STORE)
        return reader.verified_objects(
            root,
            archive,
            values=values,
            freeze=owner["freeze"],
            run_owner=owner["run_owner"],
            pins=pins[gate],
        )

    return _encode(read("M16"), read("M17"))


def _open(packet, cipher, context):
    final.need(packet.startswith(MAGIC) and len(packet) > len(MAGIC) + 28, "local-originals-format")
    body = packet[len(MAGIC) :]
    try:
        return cipher.decrypt(body[:12], body[12:], context)
    except InvalidTag:
        raise Rejected("local-originals-authentication") from None


def seal(root, state, *, owner, values, pins, key):
    """Write one local copy only after both native readers reopen the exact originals."""
    context = _context(owner, pins)
    cipher = _cipher(key)
    target = serving.location(root, safe_child(state, FILE))
    final.need(not target.parent.exists(), "local-originals-exists")
    raw = _verified(root, state, owner, values, pins)
    nonce = secrets.token_bytes(12)
    packet = MAGIC + nonce + cipher.encrypt(nonce, raw, context)
    pin = digest(packet)
    target.parent.mkdir(mode=0o700)
    atomic_write(target, packet)
    check = final.pinned(target, pin, LIMIT)
    final.need(_open(check, cipher, context) == raw, "local-originals-readback")
    return pin


@contextmanager
def restored(root, *, owner, values, pins, key, bundle_pin):
    """The independent attempt, candidate and five pins must come from outside the copy."""
    path = serving.location(root, safe_child(root / ".runtime", FILE))
    context = _context(owner, pins)
    raw = _open(final.pinned(path, bundle_pin, LIMIT), _cipher(key), context)
    with TemporaryDirectory(prefix=".originals-", dir=path.parent.parent) as temp:
        folder = Path(temp)
        _unpack(folder, raw)
        # An otherwise valid ciphertext with even one extra object is not the measured archive.
        final.need(_verified(root, folder, owner, values, pins) == raw, "local-originals-inventory")
        final.pinned(path, bundle_pin, LIMIT)
        yield folder
