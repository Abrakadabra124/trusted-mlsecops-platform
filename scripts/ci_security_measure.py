"""Collect the original M23 stages after the coordinator's serving handoff."""

import os
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from contextvars import ContextVar
from pathlib import Path
from time import monotonic_ns

from mlsecops import final_evidence as final
from mlsecops.contracts import Rejected, canonical, decode, read_json, require_fields, safe_child
from scripts import ci_campaign_producer as producer
from scripts import ci_candidate_transfer as bridge
from scripts import ci_inventory_measure as inventory
from scripts import ci_security_clusters as clusters
from scripts import m23_delivery as delivery
from scripts.ci_campaign_guard import isolated_environment

CHECKOUT = Path(__file__).resolve().parents[1]
PROPOSAL = producer.transfer.delivery.PROPOSAL
CLAIM = "ci-security-measure-claim"
TRANSITION = "evidence/M23-delivery-transition.json"


_TIMING = ContextVar("security_timing", default=None)
_PHASES = (
    "handoff",
    "handoff_ready",
    "sources",
    "setup_start",
    "setup_ready",
    "inventory",
    "outage",
    "transition",
    "total",
)


def mark(phase):
    """Record only a known phase's offset, with no authority over any deadline."""
    active = _TIMING.get()
    if active is not None and type(phase) is str and phase in _PHASES:
        started, elapsed = active
        elapsed[phase] = min(5400, max(0, (monotonic_ns() - started) // 1_000_000_000))


@contextmanager
def timing():
    elapsed = {}
    token = _TIMING.set((monotonic_ns(), elapsed))
    try:
        yield elapsed
    finally:
        try:
            mark("total")
        finally:
            _TIMING.reset(token)


def _claim(state):
    paths = [
        safe_child(state, TRANSITION),
        safe_child(state, "M23-retired-serving"),
        safe_child(state, "evidence/M23.json"),
    ]
    for stage in delivery.STAGES:
        paths.extend((delivery.path(state, stage), delivery.security_gate.stage_path(state, stage)))
    final.need(not any(path.exists() for path in paths), "security-repeat")
    # A failed native stage can already have altered the mutable serving authorities.
    try:
        safe_child(state, CLAIM).mkdir(mode=0o700)
    except FileExistsError:
        raise Rejected("security-repeat") from None


def _fresh(root, state, owner):
    final.same(owner["run_owner"], producer.run_owner(), "security-attempt")
    final.same(owner["expected"]["source_revision"], os.environ["GITHUB_SHA"], "security-revision")
    final.need(Path(os.environ["GITHUB_WORKSPACE"]).resolve() == root.resolve(), "security-root")
    values, _ = bridge._fresh(root, state, owner)
    return values


def _original(state, owner, values):
    # Reuse M19's controller, SQL container and workspace checks. Discard its M19
    # environment, in particular the canonical key digest. M23 pins the raw file.
    with isolated_environment():
        os.environ.pop("GITHUB_OUTPUT", None)
        pins, _, _ = inventory._original(state, owner)
    files = owner["freeze"] | {"storage.json": pins["sql"]}
    env = {key: files[name] for key, name in delivery.FILES.items()}
    env["M23_WORKSPACE_SHA256"] = pins["workspace"]
    os.environ.update(env)
    original = delivery.inputs(state, os.environ)
    expected = owner["expected"].copy()
    expected["release_subject"] = expected.pop("subject_sha256")
    expected.update(files=files, policy_digest=values["policy"])
    final.same(original, expected, "security-original")
    inventory._unchanged(state, owner["freeze"], pins)
    return pins, env, original


def _prepare_serving():
    """Hosted, single-use infrastructure preparation. No admission or proposal authority."""
    from mlsecops import controller_bootstrap, kube_trust
    from scripts.controller_serving_handoff import owned_node

    try:
        with (
            open(os.devnull, "w", encoding="utf-8") as sink,
            redirect_stdout(sink),
            redirect_stderr(sink),
        ):
            producer.hosted()
            root = CHECKOUT
            state = safe_child(root, ".runtime")
            final.need(Path(os.environ["GITHUB_WORKSPACE"]).resolve() == root, "security-root")
            final.need(not any(k.startswith("M23_") for k in os.environ), "security-inherited")
            final.need(safe_child(state, CLAIM).is_dir(), "security-claim")
            for path in ("kubernetes-trust/resources.json", "serving/resources.json"):
                final.need(not safe_child(state, path).exists(), "security-repeat")
            source = producer.source(root, producer.IMAGE)
            final.same(source["source_revision"], os.environ["GITHUB_SHA"], "security-revision")
            witness = clusters._read(state, 1).record
            final.same(witness["source"], source, "security-cluster-source")
            node = owned_node(state)
            cluster = witness["cluster"]
            final.need(cluster["observed"] is True, "security-unobserved")
            final.same(list(cluster["containers"]), [node["container"]], "security-node")
            handoff = read_json(safe_child(state, "evidence/controller-serving-handoff.json"))
            ready = dict(status="ready", release_ready=False)
            final.subset(
                handoff,
                dict(status="pass", release_ready=False, new_cluster=node),
                "security-handoff",
            )
            final.subset(kube_trust.bootstrap(state), ready, "security-trust")
            controller = controller_bootstrap.bootstrap(root, state, producer.IMAGE, serving=True)
            final.subset(controller, ready, "security-serving")
            final.subset(controller["profile"], source, "security-profile")
            return True
    except Exception:
        raise Rejected("M23_preparation_failed") from None


def measure(root, *, owner, handoff=None):
    """Capture on live source SQL, then retire M23 authorities via the existing transition."""
    producer.hosted()
    final.need(not any(k.startswith("M23_") for k in os.environ), "security-inherited")
    owner = decode(canonical(owner))
    state = safe_child(root, ".runtime")
    with (
        isolated_environment(),
        open(os.devnull, "w", encoding="utf-8") as sink,
        redirect_stdout(sink),
        redirect_stderr(sink),
    ):
        os.environ.pop("GITHUB_OUTPUT", None)
        values = _fresh(root, state, owner)
        pins, env, original = _original(state, owner, values)
        _claim(state)
        handoff_pin = None
        attempted = False

        def replace_in_parent():
            nonlocal attempted, handoff_pin
            final.need(not attempted, "security-repeat")
            attempted = True
            # No command files, environment pins or replacement hooks enter the workers.
            _fresh(root, state, owner)
            inventory._unchanged(state, owner["freeze"], pins)
            handoff_pin = delivery.schema.hexadecimal(handoff())
            final.pinned(safe_child(state, "evidence/controller-serving-handoff.json"), handoff_pin)
            _fresh(root, state, owner)
            inventory._unchanged(state, owner["freeze"], pins)
            return True

        def recheck(count):
            if handoff is not None:
                final.need(handoff_pin is not None, "security-handoff-missing")
                final.pinned(
                    safe_child(state, "evidence/controller-serving-handoff.json"), handoff_pin
                )
            final.need("GITHUB_OUTPUT" not in os.environ, "security-output")
            final.same(
                {k: v for k, v in os.environ.items() if k.startswith("M23_")},
                env,
                "security-environment",
            )
            _fresh(root, state, owner)
            inventory._unchanged(state, owner["freeze"], pins)
            # The existing reader also reopens the raw stage files and checks ordering.
            delivery.chain(root, state, os.environ, count)

        # Keep native source dependencies out of pre-proposal controller imports.
        from mlsecops.security_gate_sources import parallel_observers

        options = {"before_prepare": replace_in_parent} if handoff is not None else {}
        for count, stage in enumerate(delivery.STAGES, 1):
            mark(stage)
            scope = (
                parallel_observers(prepare_serving=True, **options)
                if stage == "sources"
                else nullcontext()
            )
            with scope:
                result = delivery.capture(root, state, stage, os.environ)
            require_fields(result, ("sha256", "delivery"))
            for name, field in ((stage, "sha256"), (stage + "_delivery", "delivery")):
                pins[name] = delivery.schema.hexadecimal(result[field])
                key = "M23_" + name.upper() + "_SHA256"
                env[key] = pins[name]
                os.environ[key] = pins[name]
            recheck(count)

        outage = delivery.pinned(delivery.security_gate.stage_path(state, "outage"), pins["outage"])
        final.same(
            outage["binding"]["proposal_sha256"],
            owner["freeze"][PROPOSAL],
            "security-outage-proposal",
        )
        mark("transition")
        delete, bootstrap = clusters.hooks(root, 2)
        result = delivery.transition(root, state, os.environ, delete=delete, bootstrap=bootstrap)
        require_fields(result, ("sha256",))
        pins["transition"] = delivery.schema.hexadecimal(result["sha256"])
        recheck(len(delivery.STAGES))
        record = delivery.pinned(safe_child(state, TRANSITION), pins["transition"])
        delivery.validate_transition(record, original, env)
        return pins
