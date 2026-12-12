"""Source-derived scan coordinates for the published linux/amd64 etcd image.

Run 49012454824 printed identical complete go version -m transcripts and ELF
hashes from two builds. Hash each transcript from /elf/<name>: through the last
build line, including blank lines, original tabs, trailing whitespace and LF.
Hash dep/=> graphs as in the workflow (awk fields 1..4, spaces, LF).
For Syft use each main verbatim (+dirty), local => (devel) as UNKNOWN under the
dependency name, and one stdlib row per binary from its toolchain header.

The pinned base manifest selects 13 compressed layers. Config diff_ids bind the
uncompressed tar streams. Its six dpkg records each have a status, md5sums and
copyright location. /etc/debian_version is 13.7. Hash the multiset of complete
[type, name, version, foundBy, paths] rows with SHA256(canonical(sorted(rows))).

Upstream Go files, including tests, were compared by module-relative path and
bytes from the commit archive and each versioned proxy ZIP, excluding nested
Go modules. The recipe changes go.mod/go.sum in eight directories. The seven
release coordinates cover unchanged Go source; actual linked versions of
external dependencies are independently bound in the complete inventory.
"""

import re
from typing import NamedTuple

from mlsecops.contracts import Rejected, canonical, digest

PROFILE = "etcd-patched-supplemental"
# Publication run 49013665811 verified this single-platform manifest and config.
_MANIFEST = "sha256:9136ee21874b9bb7ca584406c9ab67bf12a9a059bb922964352f151471346a73"
REFERENCE = "ghcr.io/abrakadabra124/trusted-mlsecops-platform/etcd@" + _MANIFEST
CONFIG = "sha256:1eda83bcea4730d0c84aef42888bf0a962bf8bf8270797417c94cc84a18a18e1"

_RECIPE_SHA256 = "031b7a737b8437b56b68a5a0d986c2d9ea111e84fe899427eed3fed70dabb6b3"
_REVISION = "0689586e360e2c6b46f95ad5634c25d5fa1683db"
_VERSION = "v3.6.17"
_DIRTY = _VERSION + "+dirty"
_TYPES = {"deb": 6, "go-module": 148}
_DISTRO = {"id": "debian", "versionID": "13.7"}
_FULL_ROWS_SHA256 = "c861279a158ea8ad9c6ecb665326f06016313512ccac5ec349b57cbb12258dc3"
_STATIC_PROOF_SHA256 = "e1c16675d599cdc8947a4db618d0e2187ad623ae90a4443469d414e12d066192"
_PUBLICATION_PROOF_SHA256 = "383e71a36f8e828e494850f7d7dfd9257491a9bdef61c8cff50a8eec714f2223"
_MISMATCH = "image_audit_patched_etcd_inventory_mismatch"


class _Source(NamedTuple):
    directory: str
    pristine_zip_sha256: str
    pristine_go_mod_sha256: str
    patched_go_mod_sha256: str
    go_files: int
    go_files_sha256: str


# go_files_sha256 hashes canonical(sorted([relative_path, SHA256(file_bytes)])).
_SOURCES = {
    "go.etcd.io/etcd/api/v3": _Source(
        "api",
        "8d2a44f5425a7e09e134694e0f9183cf4996053503feae6c716b31892f1683d5",
        "36392a2a47fc435230dea94b98f8c28c6ac62ca58a11c2d26f79e9ed2b7aa7c5",
        "1a90e01d8f455841745e674bcee0afa57fc239f59b3a8eeab577448e91043525",
        17,
        "70f4c0f7cfa9f841d8edd2812dee95863e8dd40a302041629d315e0136972c04",
    ),
    "go.etcd.io/etcd/client/pkg/v3": _Source(
        "client/pkg",
        "eb95a2c65a270f75fd0cbaa434967ba33a58b7ed18896f945f84f1110e0aadfc",
        "02d26b3da0d9bb03dee55a2c7fcae0471015c972b3938200bba9d91fca2ac369",
        "cbd10d8d4656951ad4b5f76e6c7e069cbdfa8d9c202f5e5236a05ad1f3f0d507",
        96,
        "c630c6d24dc9d505bdc227df157bc0090f28ba9f6f3b2cb77989bd8d544b88b7",
    ),
    "go.etcd.io/etcd/client/v3": _Source(
        "client/v3",
        "2e3a260a22aa9d0b2bd6c4964726e24a7d474cbb0a6cddad4f843e40453cad90",
        "db5a60b124778be37b6262c0a9530c7a788facdf920854e80512b5b623ca30fe",
        "e03b7b067b869be17a80856325817dc81988f53543fb87f784e51cfaf3ea26a5",
        82,
        "f8b5029061764e73fb610c6cd4f2c22b005ce5cfc568109b79486831c89ec80d",
    ),
    "go.etcd.io/etcd/etcdctl/v3": _Source(
        "etcdctl",
        "72f9c6c8ce5355b2f267b64ccdc4b6769d88f654899f8cbdfbb85e24cc55ba02",
        "e6feeb32590000b828cd210a6d9babd974c050b7508e25f7d3a1fd56a2122692",
        "cdd9726fe93362bfba47c6bf4002143f9a66756f5db79c32c0447e4dd8604557",
        38,
        "8622dfdd210674b2deb3d0aac56e71e22b0fb4a0d4bc66d207b2f1c8ace4aef9",
    ),
    "go.etcd.io/etcd/etcdutl/v3": _Source(
        "etcdutl",
        "c40f162413ca1be8d4db9bcd2f8c4d9ab25f93c861d4e11e7cb5a5a0b984575d",
        "3cc3833032d3e30f71f88178c5a23e904194735d967a8907deb6a6b857af6919",
        "138a4d19b7b0b0af362e9cd0be6c639454edacfa457c20d35c7d9390cea5cd61",
        19,
        "5f56a9e25ce6ddf649b7b1afbbb9e94f607e4f0f925b5df94db395b2950f48e5",
    ),
    "go.etcd.io/etcd/pkg/v3": _Source(
        "pkg",
        "cceb97869a0c0e6ca331562204ad708b843d22b1d00d7a8502c033efdf4ee7a6",
        "8a6f6031b25c065f47812d9e7f1eaca970025005b45e2c2176a0214589bf650d",
        "b942d0a745364f1a7dfa81451382e95baa1ec5b94d57672431418d83b5c97d42",
        84,
        "f0496c12dde956cb5bd08a153bbbbee8756591322939837a3347f950ca5e23a5",
    ),
    "go.etcd.io/etcd/server/v3": _Source(
        "server",
        "19805fbbd5aaae68d5f8ccd885ad39c8302238249f149448f5f314ee54e93b4d",
        "9bb520ead1a25e0eaff722173bac6b171b2de4abc345a1f6053ac63c264af1bb",
        "7f49ff6349b9008c9da7dd220eaa50d6cb1ea145320f1c2e5c6f55a167e87a3e",
        394,
        "4771ecc19a5709f6ea6cb09d610c31aa1900b566a0985071cbd8a494d391ccff",
    ),
}


class _Binary(NamedTuple):
    sha256: str
    transcript_sha256: str
    graph_sha256: str
    rows: int
    main: str
    replacements: tuple[str, ...]


_COMMON = (
    "go.etcd.io/etcd/api/v3",
    "go.etcd.io/etcd/client/pkg/v3",
    "go.etcd.io/etcd/client/v3",
    "go.etcd.io/etcd/pkg/v3",
)
_BINARIES = {
    "/usr/local/bin/etcd": _Binary(
        "af11d4536508636625e96b55b21bac91c8c2980fc4c44ea3c2c22082ebb27cc7",
        "885e0f255828418751e2b783f58be9ea516e2e5f59f23758e2216dde271a6ac5",
        "c5c8a8a199bd7e85f82b152b9865644499242b4b5bffbf04a57c1ee5252f9eae",
        64,
        "go.etcd.io/etcd/server/v3",
        _COMMON,
    ),
    "/usr/local/bin/etcdctl": _Binary(
        "79b4e81be5adffa66654c2ad9cfba8cae52c0f0fad1d9aa11ce278fad9e59609",
        "8df4ad34b2968430b01dc49f5162daf406a77750ec46f3108f4fa9437c7edae4",
        "abc53facbf99bc1949fc5589d7d9eb2c1fc1353bda726e486be0addb0c1c1d7e",
        33,
        "go.etcd.io/etcd/etcdctl/v3",
        _COMMON,
    ),
    "/usr/local/bin/etcdutl": _Binary(
        "fc6cc57d1df1e1b37d010c357e537d02bbfe5c58f5d6c44bb0afbe5d786db87d",
        "6cbd64758828cf92946615911ec50055bf2d0d0698c0175765e61ef781b08411",
        "f9befc06e4e8afb6138efffdc4fb1ea4d62bf7d699ec77c60f3cb08f234bef81",
        51,
        "go.etcd.io/etcd/etcdutl/v3",
        (*_COMMON, "go.etcd.io/etcd/server/v3"),
    ),
}


def _static_materials():
    return {
        "profile": PROFILE,
        "platform": "linux/amd64",
        "recipe_sha256": _RECIPE_SHA256,
        "upstream_revision": _REVISION,
        "upstream_archive_sha256": "a06073d4041092c4892bcf56a810d69d59a29232d1050dfb3fe97ad69bc3bb71",
        # SHA256(canonical(sorted([path, pristine_sha256, patched_sha256] for all 16 files))).
        "module_manifest_changes_sha256": "ff0207c594d5c7db37557e1e352dfa0fb4b2846d37d9d54338a45608583945f1",
        "source_modules": {name: src._asdict() for name, src in _SOURCES.items()},
        "scan_version": _VERSION,
        "observed_main_version": _DIRTY,
        "go_version": "go1.26.12",
        "binary_receipt_run": "49012454824",
        "binary_receipt_commit": "0b36b28797852de1662e0a8d5847f7ad29c9f27d",
        "binaries": {path: binary._asdict() for path, binary in _BINARIES.items()},
        "base_manifest": "gcr.io/distroless/static-debian13@sha256:d03c145fad326bff275ec4106475ed8310426caf709decd9f8cbc494af59bc18",
        "base_config": "sha256:df4fa55a70978584dff116efa35fdc03d13ba60770b4fc60b4a0982e814f898d",
        "dpkg_records_sha256": "b2e20b1b33cf0423b3ccc8c788f94020e12f30610977c93e1ad5d373fad5cc88",
        "distro": _DISTRO,
        "package_types": _TYPES,
        "full_rows_sha256": _FULL_ROWS_SHA256,
    }


def proof_digest() -> str:
    if (
        type(REFERENCE) is not str
        or not re.fullmatch(
            r"ghcr\.io/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)+[a-z0-9]+(?:[._-][a-z0-9]+)*@sha256:[0-9a-f]{64}",
            REFERENCE,
        )
        or any(
            type(pin) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", pin)
            for pin in (CONFIG, _MANIFEST)
        )
    ):
        raise Rejected("image_audit_patched_etcd_publication_unbound")
    if digest(canonical(_static_materials())) != _STATIC_PROOF_SHA256:
        raise Rejected("image_audit_patched_etcd_proof_mismatch")
    proof = digest(
        canonical(
            {
                "static_proof": _STATIC_PROOF_SHA256,
                "reference": REFERENCE,
                "manifest": _MANIFEST,
                "config": CONFIG,
            }
        )
    )
    if proof != _PUBLICATION_PROOF_SHA256:
        raise Rejected("image_audit_patched_etcd_publication_mismatch")
    return proof


def coordinates() -> tuple[tuple[str, str], ...]:
    proof_digest()
    return tuple((module, _VERSION) for module in sorted(_SOURCES))


def validate_coordinate(module, version) -> str:
    allowed = coordinates()
    if type(module) is not str or type(version) is not str or (module, version) not in allowed:
        raise Rejected("image_audit_patched_etcd_coordinate_invalid")
    return f"pkg:golang/{module}@{version}"


def _verify_inventory(observation):
    fields = ("type", "name", "version", "foundBy")
    if (
        observation.keys()
        != {"image_id", "status", "scope", "distro", "package_count", "package_types", "packages"}
        or observation["status"] != "inconclusive"
        or observation["scope"] != "package-observation-not-application-coverage"
        or observation["distro"] != _DISTRO
        or type(observation["package_types"]) is not dict
        or observation["package_types"] != _TYPES
        or any(type(n) is not int for n in observation["package_types"].values())
        or type(observation["package_count"]) is not int
        or observation["package_count"] != sum(_TYPES.values())
        or type(observation["packages"]) is not list
        or len(observation["packages"]) != observation["package_count"]
    ):
        raise Rejected(_MISMATCH)
    rows = []
    for p in observation["packages"]:
        if (
            type(p) is not dict
            or p.keys() != {*fields, "paths"}
            or any(type(p[k]) is not str or not 1 <= len(p[k]) <= 1024 for k in fields)
            or type(p["paths"]) is not list
            or not 1 <= len(p["paths"]) <= 3
            or any(type(x) is not str or not 1 <= len(x) <= 1024 for x in p["paths"])
        ):
            raise Rejected(_MISMATCH)
        rows.append([*(p[k] for k in fields), p["paths"]])
    if digest(canonical(sorted(rows))) != _FULL_ROWS_SHA256:
        raise Rejected(_MISMATCH)


def resolve(observation, reference):
    """Require the published reference/config and the independently expected full inventory."""
    proof = proof_digest()
    config = observation.get("image_id") if type(observation) is dict else None
    if type(config) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", config):
        raise Rejected("image_audit_patched_etcd_config_invalid")
    if config != CONFIG:
        return None
    if type(reference) is not str or reference != REFERENCE:
        raise Rejected("image_audit_patched_etcd_reference_mismatch")
    _verify_inventory(observation)
    instances, mains = [], []
    for path, binary in _BINARIES.items():
        binding = {"binary_path": path, "binary_sha256": binary.sha256, "version": _VERSION}
        mains.append({**binding, "module": binary.main, "observed_version": _DIRTY})
        for module in binary.replacements:
            instances.append(
                {
                    **binding,
                    "module": module,
                    "observed_version": "UNKNOWN",
                    "replace_path": "../" + _SOURCES[module].directory,
                    "replace_version": "(devel)",
                }
            )
    return {
        "schema_version": 1,
        "scope": "etcd-patched-supplemental-mapping",
        "image_config_id": CONFIG,
        "observed_reference": REFERENCE,
        "index_digest": None if REFERENCE.endswith("@" + _MANIFEST) else REFERENCE.split("@")[1],
        "manifest_digest": _MANIFEST,
        "full_rows_sha256": _FULL_ROWS_SHA256,
        "source_revision": _REVISION,
        "proof_digest": proof,
        "instances": instances,
        "main_modules": mains,
        "coordinates": [list(pair) for pair in coordinates()],
    }
