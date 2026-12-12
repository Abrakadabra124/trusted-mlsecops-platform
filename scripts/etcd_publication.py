"""Publish the qualified etcd archive from the fixed delivery authority."""

from scripts.qualified_publication import REPOSITORY, QualifiedPublisher


class EtcdPublisher(QualifiedPublisher):
    COMPONENT = "etcd"
    TAG_PREFIX = "3.6.17-go1.26.12-xnet0.64.0-r1-"
    WORKFLOW = ".github/workflows/etcd-candidate.yml"
    BRANCH = "qualify/r1-etcd-dec12"
    EXPECTED_SOURCE = "0b36b28797852de1662e0a8d5847f7ad29c9f27d"
    WORKFLOW_SHA256 = "8200f016ac5c5a4836c249ab507af13fabb437e0984fe5b7f94180f53c2ee7a2"
    RECIPE = "031b7a737b8437b56b68a5a0d986c2d9ea111e84fe899427eed3fed70dabb6b3"
    STEPS = (
        "Build twice and compare files extracted from both final images",
        "Scan both Docker archives and the three extracted candidate executables",
        "Check original scan reports and require reviewed binaries before execution",
        "Check native versions and run a disposable single-member server",
        "Prepare project workspace and pinned kind tools",
        "Replace and roll back the etcd static Pod on the owned kind node",
        "Remove and verify the disposable kind cluster and node",
        "Bind the original scanned archive to the verified running config",
        "Upload the qualified archive and its receipt",
    )

    def verify_image(self, details):
        labels = details["Config"]["Labels"]
        self.require(
            labels.get("org.opencontainers.image.source") == "https://github.com/" + REPOSITORY
            and labels.get("org.opencontainers.image.version") == "3.6.17"
            and labels.get("org.trusted-mlsecops-platform.etcd.patch")
            == "go1.26.12-x-net-v0.64.0-r1"
            and labels.get("org.trusted-mlsecops-platform.etcd.upstream-revision")
            == "0689586e360e2c6b46f95ad5634c25d5fa1683db",
            "image_labels_invalid",
        )


PUBLISHER = EtcdPublisher()
main = PUBLISHER.main


if __name__ == "__main__":
    raise SystemExit(main())
