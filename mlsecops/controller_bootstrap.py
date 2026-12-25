import argparse
import copy
import re
import sys
import time
from pathlib import Path

from mlsecops import kube_resource_readback, kube_storage
from mlsecops.cluster import NODE, kubectl
from mlsecops.contracts import Rejected, canonical, decode, digest, now, read_json, write_json
from mlsecops.controller_resources import resources
from mlsecops.inventory import command, source_fingerprint
from mlsecops.kube_storage_resources import WORKSPACE
from mlsecops.kube_worker import image_config, image_document, load_image
from mlsecops.storage_pki import workspace_id


def image_profile(root, state, image):
    tag, image_id = load_image(state, image)
    status = decode(command(["docker", "exec", NODE, "crictl", "inspecti", tag]).encode())["status"]
    references = status.get("repoDigests", [])
    if len(references) != 1 or not re.fullmatch(
        r"[a-z0-9./_-]+@sha256:[0-9a-f]{64}", references[0]
    ):
        raise Rejected("controller_image_reference_invalid")
    reference = references[0]
    manifest_id = reference.split("@", 1)[1]
    config_id = image_config(manifest_id)
    if config_id != image_config(image_id) or status["id"] != config_id:
        raise Rejected("controller_image_config_mismatch")
    aliases = command(
        [
            "docker",
            "exec",
            NODE,
            "ctr",
            "-n",
            "k8s.io",
            "images",
            "list",
            "--quiet",
            f"name=={reference}",
        ]
    )
    if not aliases:
        command(
            [
                "docker",
                "exec",
                NODE,
                "ctr",
                "-n",
                "k8s.io",
                "images",
                "tag",
                f"docker.io/library/{tag}",
                reference,
            ]
        )
    elif aliases != reference:
        raise Rejected("controller_image_alias_ambiguous")
    cached = decode(command(["docker", "exec", NODE, "crictl", "inspecti", reference]).encode())[
        "status"
    ]
    if cached["id"] != config_id:
        raise Rejected("controller_pinned_image_cache_mismatch")
    labels = image_document(config_id)["config"]["Labels"]
    fingerprint = source_fingerprint(root)
    revision = labels.get("org.opencontainers.image.revision", "")
    if labels.get("org.trusted-mlsecops.source-fingerprint") != fingerprint or not re.fullmatch(
        r"[0-9a-f]{40}", revision
    ):
        raise Rejected("controller_image_provenance_invalid")
    return {
        "image": reference,
        "image_id": image_id,
        "config_id": config_id,
        "manifest_id": manifest_id,
        "source_fingerprint": fingerprint,
        "source_revision": revision,
    }


def body(document):
    return {key: value for key, value in document.items() if key not in {"metadata", "status"}}


def _verify_metadata(metadata, uid, owner):
    labels = metadata.get("labels")
    if (
        not isinstance(uid, str)
        or not uid
        or metadata.get("uid") != uid
        or metadata.get("deletionTimestamp") is not None
        or not isinstance(labels, dict)
        or labels.get(WORKSPACE) != owner
    ):
        raise Rejected("controller_resource_identity_or_spec_changed")


def _saved_documents(marker, profiles):
    saved = marker.get("resources")
    if not isinstance(saved, dict) or type(marker.get("ready")) is not bool:
        raise Rejected("controller_resource_inventory_invalid")
    # Derive addresses independently of the saved body and image. Interrupted
    # bootstrap may have recorded only a subset, even none before first create.
    for serving in profiles:
        allowed = {
            kube_storage.reference(doc): kube_resource_readback.identity(doc)
            for doc in resources(marker["workspace_id"], "", serving=serving)
        }
        if saved.keys() == allowed.keys() or (
            not marker["ready"] and saved.keys() < allowed.keys()
        ):
            break
    else:
        raise Rejected("controller_resource_inventory_invalid")

    documents = []
    for key, record in saved.items():
        if not isinstance(record, dict):
            raise Rejected("controller_resource_inventory_invalid")
        doc = record.get("document")
        if kube_resource_readback.identity(doc) != allowed[key]:
            raise Rejected("controller_resource_identity_or_spec_changed")
        _verify_metadata(doc["metadata"], record.get("uid"), marker["workspace_id"])
        documents.append(doc)
    return documents


def _verify_recorded(document, observed, owner):
    if kube_resource_readback.identity(observed) != kube_resource_readback.identity(document):
        raise Rejected("controller_resource_identity_or_spec_changed")
    _verify_metadata(observed["metadata"], document["metadata"]["uid"], owner)
    if canonical(body(observed)) != canonical(body(document)):
        raise Rejected("controller_resource_identity_or_spec_changed")


def verify_saved(state, marker, *, serving=None):
    if not isinstance(marker, dict) or marker.get("workspace_id") != workspace_id(state):
        raise Rejected("controller_workspace_mismatch")
    # Bootstrap knows the profile from the marker path. Standalone checks
    # accept either inventory, never a mixture of the two.
    documents = _saved_documents(marker, (False, True) if serving is None else (serving,))
    current = kube_resource_readback.read(state, documents)
    for document, observed in zip(documents, current, strict=True):
        _verify_recorded(document, observed, marker["workspace_id"])
    return marker


def no_active_jobs(state, namespaces=("ml-publisher", "ml-scorer", "ml-train", "ml-eval")):
    for namespace in namespaces:
        jobs = decode(kubectl(state, ["get", "jobs", "-n", namespace, "-o", "json"]).stdout)[
            "items"
        ]
        if any(
            not any(
                item.get("status") == "True" and item.get("type") in {"Complete", "Failed"}
                for item in job.get("status", {}).get("conditions", [])
            )
            for job in jobs
        ):
            raise Rejected("controller_profile_change_with_active_jobs")


def check_policy(state, document):
    for _ in range(20):
        observed = kube_storage.get(state, document)
        status = observed.get("status", {})
        if (
            status.get("observedGeneration") == observed["metadata"]["generation"]
            and "typeChecking" in status
        ):
            if status["typeChecking"].get("expressionWarnings"):
                raise Rejected("controller_admission_type_warnings")
            return
        time.sleep(0.5)
    raise Rejected("controller_admission_not_checked")


def bootstrap(root, state, image, replace=False, *, serving=False):
    state = Path(state).resolve()
    kube_storage.validate(state)
    profile = image_profile(root, state, image)
    documents = resources(workspace_id(state), profile["image"], serving=serving)
    fingerprint = digest(canonical(documents))
    path = state / ("serving/resources.json" if serving else "controllers/resources.json")
    if path.exists():
        marker = verify_saved(state, read_json(path), serving=serving)
        if marker["spec_digest"] != fingerprint:
            if not replace:
                raise Rejected("controller_profile_change_requires_replace")
            if serving:
                no_active_jobs(state, ("ml-serving", "ml-serve"))
            else:
                no_active_jobs(state)
            if set(marker["resources"]) != {kube_storage.reference(item) for item in documents}:
                raise Rejected("controller_resource_set_change_requires_migration")
    else:
        if any(kube_storage.get(state, item) for item in documents):
            raise Rejected("controller_unowned_resources")
        marker = {
            "schema_version": 1,
            "workspace_id": workspace_id(state),
            "spec_digest": fingerprint,
            "resources": {},
            "ready": False,
        }
    marker["ready"] = False
    write_json(path, marker)
    for document in documents:
        key = kube_storage.reference(document)
        recorded = marker["resources"].get(key)
        observed = kube_storage.get(state, document)
        # A name can be reused after the batch read. Check the saved object
        # before accepting a no-op or replacing it with the desired profile.
        if recorded is not None:
            _verify_recorded(recorded["document"], observed, marker["workspace_id"])
        if recorded is None:
            if observed is not None:
                raise Rejected("controller_unowned_resource")
            observed = decode(kubectl(state, ["create", "-f", "-", "-o", "json"], document).stdout)
        elif not kube_storage.matches(document, observed):
            if not replace:
                raise Rejected("controller_resource_update_not_authorized")
            version = observed["metadata"].get("resourceVersion")
            if not isinstance(version, str) or not version:
                raise Rejected("controller_resource_identity_or_spec_changed")
            updated = copy.deepcopy(document)
            updated["metadata"].update(uid=recorded["uid"], resourceVersion=version)
            observed = decode(kubectl(state, ["replace", "-f", "-", "-o", "json"], updated).stdout)
        if not kube_storage.matches(document, observed) or (
            kube_resource_readback.identity(observed) != kube_resource_readback.identity(document)
        ):
            raise Rejected("controller_applied_resource_mismatch")
        uid = recorded["uid"] if recorded is not None else observed["metadata"].get("uid")
        _verify_metadata(observed["metadata"], uid, marker["workspace_id"])
        marker["resources"][key] = {"uid": uid, "document": observed}
        write_json(path, marker)
        if document["kind"] == "ValidatingAdmissionPolicy":
            check_policy(state, document)
    # Keep the durable checkpoint incomplete until every final read succeeds.
    verify_saved(state, marker, serving=serving)
    ready = dict(marker, spec_digest=fingerprint, profile=profile, ready=True, observed_at=now())
    write_json(path, ready)
    return {
        "status": "ready",
        "scope": "controller-api-bootstrap-not-M04-M20",
        "profile": profile,
        "resources": len(documents),
        "release_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description="Owned, scoped controller API permissions")
    parser.add_argument("--state", type=Path, default=Path(".runtime"))
    parser.add_argument("--image", default="trusted-mlsecops:dev")
    parser.add_argument("--replace-profile", action="store_true")
    parser.add_argument("--serving", action="store_true")
    arguments = parser.parse_args()
    try:
        report = bootstrap(
            Path(__file__).resolve().parents[1],
            arguments.state,
            arguments.image,
            arguments.replace_profile,
            serving=arguments.serving,
        )
        print(canonical(report).decode())
        return 0
    except (Rejected, OSError) as error:
        print(f"Controller bootstrap rejected: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
