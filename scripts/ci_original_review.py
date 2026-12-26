"""Bind only the last M22 archive to a complete, independently pinned M18 join."""

from pathlib import Path

from mlsecops import final_evidence as final
from mlsecops.contracts import require_fields
from mlsecops.storage import object_id
from scripts import m18_join_inputs as join

SOURCES = set(join.FIELDS) - {"schema_version", "plan_pin", "review_pin"}
ARCHIVES = tuple(r + "_archive" for r in join.ROLES if r != "review")
PRODUCERS = (
    "producer_security_pin",
    "producer_statistical_pin",
    "producer_decision_pin",
    "producer_inventory_pin",
)


def inputs(root, *, join_pin, plan_pin, options):
    """Compare the operator's join with the verified sources, never fill in missing inputs."""
    require_fields(options, (*SOURCES, *ARCHIVES, *PRODUCERS, "producer_controller_pins"))
    final.need(all(isinstance(options[k], Path) for k in ARCHIVES), "review-archives")
    controllers = options["producer_controller_pins"]
    require_fields(controllers, ("isolation", "intake"))
    for key in PRODUCERS:
        object_id(options[key])
    for pin in controllers.values():
        object_id(pin)

    state, args = join.metadata(Path(root) / ".runtime", join_pin=join_pin, plan_pin=plan_pin)
    review_pin = args.pop("review_pin")
    final.same(args, dict(plan_pin=plan_pin, **{k: options[k] for k in SOURCES}), "review-context")
    return dict(
        review_pin=review_pin, **join.archives(state, ("review",)), producer_join_pin=join_pin
    )


def recheck(state, join_pin) -> None:
    """Require the exact external join again immediately before the draft write."""
    join.pinned(state, join_pin)
