"""Keep one independent exact-ID witness per producer cluster during the M23 handoffs."""

from mlsecops import final_evidence as final
from mlsecops.contracts import atomic_write, bounded_read, safe_child
from scripts import ci_producer_cluster as producer
from scripts.controller_serving_handoff import ObservedCluster

STORES = (producer.WITNESS, "security-cluster-witness", "security-transition-witness")


def _claim(state, index):
    return safe_child(state, STORES[index] + ".started")


def _read(state, index):
    path = safe_child(state, STORES[index])
    final.need(
        bounded_read(safe_child(state, "workspace.json"))
        == bounded_read(safe_child(path, "workspace.json")),
        "security-cluster-workspace",
    )
    witness = producer.recovery.Recovery(path)
    final.same(witness.record["run_owner"], producer.driver.run_owner(), "security-cluster-attempt")
    final.need(witness.record["sql"] is None, "security-cluster-sql")
    return witness


def _stop(witness):
    final.same(witness.cleanup(), dict(sql=True, cluster=True), "security-cluster-cleanup")


def hooks(root, index):
    """Return one matched delete/bootstrap pair, usable only on a disposable hosted runner."""
    producer.driver.hosted()
    final.need(type(index) is int and index in (1, 2), "security-cluster-order")
    state = root / ".runtime"
    destination = safe_child(state, STORES[index])
    source = producer.driver.source(root, producer.driver.IMAGE)
    ready = False

    def delete():
        nonlocal ready
        final.need(
            not destination.exists() and not ready and not _claim(state, index).exists(),
            "security-cluster-repeat",
        )
        witness = _read(state, index - 1)
        final.same(witness.record["source"], source, "security-cluster-source")
        _stop(witness)
        ready = True

    def bootstrap():
        nonlocal ready
        final.need(ready and not destination.exists(), "security-cluster-order")
        ready = False
        before = _read(state, index - 1)
        final.same(before.record["source"], source, "security-cluster-source")
        final.same(
            before.record["cleanup"], dict(sql=True, cluster=True), "security-cluster-retired"
        )
        # Record intent outside the witness so a missing journal cannot look like no attempt.
        _claim(state, index).mkdir(mode=0o700, exist_ok=False)
        destination.mkdir(mode=0o700, exist_ok=False)
        atomic_write(
            destination / "workspace.json", bounded_read(safe_child(state, "workspace.json"))
        )
        witness = producer.recovery.Recovery.begin(destination, producer.driver.run_owner(), source)
        witness.arm_cluster()
        try:
            report = producer.cluster.bootstrap(state)
        finally:
            witness.observe_cluster(witness.producer)
        observed = witness.record["cluster"]
        handles = observed["containers"]
        final.need(
            observed["observed"] is True and len(handles) == 1,
            "security-cluster-unobserved",
        )
        (handle,) = handles
        final.need(handle not in before.record["cluster"]["containers"], "security-cluster-reused")
        return ObservedCluster(handle, report["namespace_uid"], source["image_id"])

    return delete, bootstrap


def cleanup(root):
    """A later generation must be absent before rechecking an earlier witness."""
    producer.driver.hosted()
    state = root / ".runtime"
    original = _read(state, 0)
    for index in (2, 1):
        directory = safe_child(state, STORES[index])
        claim = _claim(state, index)
        final.need(
            (not directory.exists() and not claim.exists())
            or (directory.is_dir() and claim.is_dir()),
            "security-cluster-missing-witness",
        )
        if directory.is_dir():
            witness = _read(state, index)
            final.same(
                witness.record["source"], original.record["source"], "security-cluster-source"
            )
            _stop(witness)
    _stop(original)
