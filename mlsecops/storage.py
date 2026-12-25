import re
import time
from pathlib import Path

import psycopg
from psycopg import sql

from mlsecops.contracts import Rejected, bounded_read, decode, digest, require_fields, safe_child
from mlsecops.storage_connection_diagnostics import ConnectionRejected, describe
from mlsecops.storage_pki import CLUSTER_HOST, ROLES, TRUST_HOST
from mlsecops.storage_schema import DATABASE, MAX_BYTES, TABLES
from mlsecops.trust_targets import HOSTS as TRUST_HOSTS


def connection_parameters(directory, *, expected_host=None):
    return connection_materials(directory, expected_host=expected_host)[0]


def connection_materials(directory, *, expected_host=None):
    """Validate fresh files and fingerprint those same bytes; retain no key bytes."""
    if expected_host is not None and (
        type(expected_host) is not str or expected_host not in TRUST_HOSTS
    ):
        raise Rejected("storage_expected_host_invalid")
    allowed = ("127.0.0.1", CLUSTER_HOST, TRUST_HOST) if expected_host is None else (expected_host,)
    directory = Path(directory)
    if directory.is_symlink():
        raise Rejected("storage_client_symlink")
    directory = directory.resolve()
    content = bounded_read(safe_child(directory, "connection.json"), 65536)
    settings = decode(content, 65536)
    files = {"connection.json": digest(content)}
    require_fields(settings, ("schema_version", "role", "host", "port", "certificates"))
    require_fields(settings["certificates"], ("ca.crt", "client.crt"))
    if (
        type(settings.get("schema_version")) is not int
        or settings["schema_version"] != 1
        or settings.get("role") not in ROLES
        or settings.get("host") not in allowed
        or type(settings.get("port")) is not int
        or not 1024 <= settings["port"] <= 65535
        or (settings.get("host") != "127.0.0.1" and settings["port"] != 5432)
    ):
        raise Rejected("storage_client_config_invalid")
    for filename, expected in settings["certificates"].items():
        files[filename] = digest(bounded_read(safe_child(directory, filename), 4096))
        if files[filename] != expected:
            raise Rejected("storage_client_certificate_changed")
    key = safe_child(directory, "client.key")
    files["client.key"] = digest(bounded_read(key, 4096))
    passfile = safe_child(directory, ".no-passwords")
    if passfile.exists():
        raise Rejected("storage_password_file_forbidden")
    parameters = {
        "dbname": DATABASE,
        "host": settings["host"],
        "hostaddr": settings["host"] if settings["host"] == "127.0.0.1" else "",
        "port": settings["port"],
        "user": f"ml_{settings['role']}",
        "sslmode": "verify-full",
        "sslrootcert": str(directory / "ca.crt"),
        "sslcert": str(directory / "client.crt"),
        "sslkey": str(key),
        "ssl_min_protocol_version": "TLSv1.3",
        "ssl_max_protocol_version": "TLSv1.3",
        "gssencmode": "disable",
        "connect_timeout": 5,
        # connect_timeout only covers opening a connection. Bound failure of
        # an established TCP transport too; server statement_timeout cannot
        # interrupt a client waiting for packets lost in a network blackhole.
        "keepalives": 1,
        "keepalives_idle": 5,
        "keepalives_interval": 1,
        "keepalives_count": 3,
        "tcp_user_timeout": 5000,
        "password": "",
        "passfile": str(passfile),
        "application_name": f"trusted-mlsecops-{settings['role']}",
        "options": "-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=2000",
    }
    return parameters, files


def object_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise Rejected("storage_object_id_invalid")
    return value


def table_name(name):
    if not isinstance(name, str) or name not in TABLES:
        raise Rejected("storage_table_invalid")
    return sql.Identifier("ml", name)


def connect(directory, *, expected_host=None):
    options = {} if expected_host is None else {"expected_host": expected_host}
    parameters = connection_parameters(directory, **options)
    started = time.monotonic_ns()
    try:
        return psycopg.connect(**parameters)
    except psycopg.Error as error:
        raise ConnectionRejected(describe(error, time.monotonic_ns() - started)) from error


def put(directory, table, content):
    if not isinstance(content, bytes) or not 1 <= len(content) <= MAX_BYTES:
        raise Rejected("storage_object_size_invalid")
    identifier = digest(content)
    name = table_name(table)
    try:
        with connect(directory) as connection:
            connection.execute(
                sql.SQL(
                    "INSERT INTO {} (sha256, payload) VALUES (%s, %s) ON CONFLICT DO NOTHING"
                ).format(name),
                (identifier, content),
            )
            observed = connection.execute(
                sql.SQL("SELECT payload FROM {} WHERE sha256 = %s").format(name), (identifier,)
            ).fetchone()
            if observed is None or bytes(observed[0]) != content:
                raise Rejected("storage_write_verification_failed")
    except psycopg.Error as error:
        raise Rejected(f"storage_write_rejected:{error.sqlstate or 'unavailable'}") from error
    return identifier


def claim(directory, table, content):
    if not isinstance(content, bytes) or not 1 <= len(content) <= MAX_BYTES:
        raise Rejected("storage_object_size_invalid")
    identifier = digest(content)
    name = table_name(table)
    try:
        with connect(directory) as connection:
            observed = connection.execute(
                sql.SQL(
                    "INSERT INTO {} (sha256, payload) VALUES (%s, %s) "
                    "ON CONFLICT DO NOTHING RETURNING sha256"
                ).format(name),
                (identifier, content),
            ).fetchone()
            if observed not in (None, (identifier,)):
                raise Rejected("storage_claim_verification_failed")
    except psycopg.Error as error:
        raise Rejected(f"storage_claim_rejected:{error.sqlstate or 'unavailable'}") from error
    return observed is not None


def get(directory, table, identifier):
    identifier = object_id(identifier)
    name = table_name(table)
    try:
        with connect(directory) as connection:
            observed = connection.execute(
                sql.SQL("SELECT payload FROM {} WHERE sha256 = %s").format(name), (identifier,)
            ).fetchone()
    except psycopg.Error as error:
        raise Rejected(f"storage_read_rejected:{error.sqlstate or 'unavailable'}") from error
    if observed is None:
        raise Rejected("storage_object_missing")
    content = bytes(observed[0])
    if not 1 <= len(content) <= MAX_BYTES or digest(content) != identifier:
        raise Rejected("storage_object_integrity_failed")
    return content


def get_release_objects(directory, limits):
    """Read the bounded objects of one verified release and capsule index pair."""
    if not limits:
        raise Rejected("storage_object_set_invalid")
    for identifier, limit in limits.items():
        object_id(identifier)
        if type(limit) is not int or not 1 <= limit <= MAX_BYTES:
            raise Rejected("storage_object_size_invalid")
    # Bound each payload before the driver buffers the result. Never rely on row order.
    try:
        with connect(directory) as connection:
            rows = connection.execute(
                "SELECT r.sha256, CASE WHEN octet_length(r.payload) <= wanted.max_bytes "
                "THEN r.payload END FROM ml.releases AS r "
                "JOIN unnest(%s::text[], %s::integer[]) AS wanted(sha256, max_bytes) "
                "ON r.sha256 = wanted.sha256",
                (list(limits), list(limits.values())),
            ).fetchall()
    except psycopg.Error as error:
        raise Rejected(f"storage_read_rejected:{error.sqlstate or 'unavailable'}") from error
    objects = {}
    for identifier, content in rows:
        if identifier not in limits or identifier in objects:
            raise Rejected("storage_object_set_invalid")
        if content is None or len(content) > limits[identifier]:
            raise Rejected("release_storage_material_size")
        if not content or digest(content) != identifier:
            raise Rejected("storage_object_integrity_failed")
        objects[identifier] = content
    if objects.keys() != limits.keys():
        raise Rejected("storage_object_missing")
    return objects
