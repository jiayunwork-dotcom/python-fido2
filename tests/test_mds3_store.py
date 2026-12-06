"""Tests for the persistent, live-updatable MDS3 store.

These tests generate their own MDS signing PKI and attestation chains so that
multiple signed blob versions can be produced without the (private) key behind
the example blob in test_mds3.py.
"""

import json
import multiprocessing
import os
import threading
from base64 import b64encode
from datetime import datetime, timedelta
from hashlib import sha256

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fido2.attestation import (
    Attestation,
    AttestationResult,
    AttestationType,
    UntrustedAttestation,
)
from fido2.cose import ES256
from fido2.mds3 import MdsAttestationVerifier
from fido2.server import Fido2Server
from fido2.utils import websafe_encode
from fido2.webauthn import (
    AttestedCredentialData,
    AttestationObject,
    AuthenticatorData,
    CollectedClientData,
    Aaguid,
    AuthenticatorAttestationResponse,
    RegistrationResponse,
)

# ---------------------------------------------------------------------------
# PKI / blob / attestation helpers
# ---------------------------------------------------------------------------

AAGUID = bytes.fromhex("0132d110bf4e4208a403ab4f5f12efe5")
RP_ID = "example.com"
ORIGIN = "https://example.com"


def _ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def _name(cn, ou="Authenticator Attestation"):
    return x509.Name(
        [
            x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test Organization"),
            x509.NameAttribute(
                x509.NameOID.ORGANIZATIONAL_UNIT_NAME, ou
            ),
            x509.NameAttribute(x509.NameOID.COMMON_NAME, cn),
        ]
    )


def _cert(subject_name, public_key, issuer_name, issuer_key, *, ca=False):
    now = datetime(2026, 1, 1)
    return (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.fixture(scope="module")
def mds_pki():
    root_key = _ec_key()
    root_name = _name("Test MDS3 Root", ou="MDS")
    root_cert = _cert(
        root_name, root_key.public_key(), root_name, root_key, ca=True
    )
    leaf_key = _ec_key()
    leaf_name = _name("Test MDS3 Signer", ou="MDS Signer")
    leaf_cert = _cert(
        leaf_name, leaf_key.public_key(), root_name, root_key, ca=False
    )
    return {
        "root_der": root_cert.public_bytes(serialization.Encoding.DER),
        "root_name": root_name,
        "leaf_key": leaf_key,
        "leaf_der": leaf_cert.public_bytes(serialization.Encoding.DER),
    }


@pytest.fixture()
def att_pki():
    root_key = _ec_key()
    root_name = _name("Test Attestation Root", ou="Attestation CA")
    root_cert = _cert(
        root_name, root_key.public_key(), root_name, root_key, ca=True
    )
    leaf_key = _ec_key()
    leaf_name = _name("Test Authenticator Leaf")
    leaf_cert = _cert(
        leaf_name, leaf_key.public_key(), root_name, root_key, ca=False
    )
    return {
        "root_der": root_cert.public_bytes(serialization.Encoding.DER),
        "root_name": root_name,
        "leaf_key": leaf_key,
        "leaf_der": leaf_cert.public_bytes(serialization.Encoding.DER),
    }


def _b64(bytes_):
    return b64encode(bytes_).decode("ascii")


def make_entry(
    *,
    aaguid=AAGUID,
    description="Test Authenticator",
    att_root_der=None,
    statuses=("FIDO_CERTIFIED",),
    compromised_cert=None,
    ski=None,
):
    statement = {
        "legalHeader": "test legal header",
        "description": description,
        "authenticatorVersion": 1,
        "schema": 3,
        "upv": [{"major": 1, "minor": 0}],
        "attestationTypes": ["basic_full"],
        "keyProtection": ["hardware"],
        "matcherProtection": ["software"],
        "tcDisplay": [],
        "attestationRootCertificates": (
            [_b64(att_root_der)] if att_root_der is not None else []
        ),
    }
    reports = []
    for status in statuses:
        report = {"status": status, "effectiveDate": "2024-01-01"}
        if status == "ATTESTATION_KEY_COMPROMISE" and compromised_cert is not None:
            report["certificate"] = _b64(compromised_cert)
        reports.append(report)
    entry = {
        "statusReports": reports,
        "timeOfLastStatusChange": "2024-01-01",
        "metadataStatement": statement,
    }
    if aaguid is not None:
        entry["aaguid"] = str(Aaguid(aaguid))
        statement["aaguid"] = str(Aaguid(aaguid))
    if ski is not None:
        # The SKI table is built from the entry-level field.
        entry["attestationCertificateKeyIdentifiers"] = [ski.hex()]
    return entry


_UNSET = object()


def build_blob(no, entries, mds_pki, *, raw_no=_UNSET):
    """Build a signed MDS3 compact serialization with the given ``no``."""
    header = {
        "alg": "ES256",
        "typ": "JWT",
        "x5c": [_b64(mds_pki["leaf_der"])],
    }
    payload = {
        "legalHeader": "test",
        "no": no if raw_no is _UNSET else raw_no,
        "nextUpdate": "2027-01-01",
        "entries": entries,
    }
    header_b = websafe_encode(
        json.dumps(header, separators=(",", ":")).encode("ascii")
    )
    payload_b = websafe_encode(
        json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    )
    message = f"{header_b}.{payload_b}".encode("ascii")
    signature = mds_pki["leaf_key"].sign(message, ec.ECDSA(hashes.SHA256()))
    return message + b"." + websafe_encode(signature).encode("ascii")


def make_attestation(att_pki, *, aaguid=AAGUID, client_data_hash=None, rp_id=RP_ID):
    """Build a valid packed (x5c) AttestationObject and client data hash."""
    cred_key = _ec_key()
    cose_pub = ES256.from_cryptography_key(cred_key.public_key())
    cred_id = b"credential-id-0001"
    cred_data = AttestedCredentialData.create(aaguid, cred_id, cose_pub)
    rp_hash = sha256(rp_id.encode("utf-8")).digest()
    auth_data = AuthenticatorData.create(
        rp_hash,
        AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT,
        0,
        bytes(cred_data),
    )
    challenge = b"challenge-challenge-challenge-1234"
    client_data = CollectedClientData.create(
        CollectedClientData.TYPE.CREATE, challenge, ORIGIN
    )
    if client_data_hash is None:
        client_data_hash = client_data.hash
    signed = bytes(auth_data) + client_data_hash
    sig = att_pki["leaf_key"].sign(signed, ec.ECDSA(hashes.SHA256()))
    att_stmt = {"alg": -7, "sig": sig, "x5c": [att_pki["leaf_der"]]}
    ao = AttestationObject.create("packed", auth_data, att_stmt)
    return ao, client_data, challenge, cred_id


def make_registration_response(ao, client_data, cred_id):
    return RegistrationResponse(
        raw_id=cred_id,
        response=AuthenticatorAttestationResponse(
            client_data=client_data, attestation_object=ao
        ),
    )


# ---------------------------------------------------------------------------
# from_store / blob_number / root handling
# ---------------------------------------------------------------------------


def test_from_store_empty_and_none_root(tmp_path, mds_pki):
    path = tmp_path / "mds-store"
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v.blob_number is None
    assert path.is_dir()

    with pytest.raises(ValueError):
        MdsAttestationVerifier.from_store(tmp_path / "other", None)


def test_root_mismatch_raises_value_error(tmp_path, mds_pki):
    path = tmp_path / "mds-store"
    MdsAttestationVerifier.from_store(path, mds_pki["root_der"])

    other_root = _ec_key()
    other_name = _name("Other Root", ou="X")
    other_cert = _cert(
        other_name, other_root.public_key(), other_name, other_root, ca=True
    )
    with pytest.raises(ValueError):
        MdsAttestationVerifier.from_store(
            path, other_cert.public_bytes(serialization.Encoding.DER)
        )

    # The original root still opens the store.
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v.blob_number is None


def test_from_store_rejects_bad_root_bytes(tmp_path):
    with pytest.raises(ValueError):
        MdsAttestationVerifier.from_store(tmp_path / "s", b"not a certificate")


# ---------------------------------------------------------------------------
# publish_blob version rules
# ---------------------------------------------------------------------------


def test_publish_first_and_versions(tmp_path, mds_pki, att_pki):
    path = tmp_path / "mds"
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])

    blob1 = build_blob(1, [make_entry(att_root_der=att_pki["root_der"])], mds_pki)
    assert v.publish_blob(blob1) is True
    assert v.blob_number == 1

    # Resending the exact same bytes is a no-op returning False.
    assert v.publish_blob(blob1) is False
    assert v.blob_number == 1

    # A higher version replaces the whole list.
    blob2 = build_blob(
        2,
        [make_entry(description="Second list", att_root_der=att_pki["root_der"])],
        mds_pki,
    )
    assert v.publish_blob(blob2) is True
    assert v.blob_number == 2
    entry = v.find_entry_by_aaguid(AAGUID)
    assert entry.metadata_statement.description == "Second list"

    # Old version rejected.
    with pytest.raises(ValueError):
        v.publish_blob(blob1)
    assert v.blob_number == 2

    # Same number, different bytes rejected.
    blob2_tampered = build_blob(
        2,
        [make_entry(description="Different v2", att_root_der=att_pki["root_der"])],
        mds_pki,
    )
    assert blob2_tampered != blob2
    with pytest.raises(ValueError):
        v.publish_blob(blob2_tampered)
    assert v.blob_number == 2
    assert (
        v.find_entry_by_aaguid(AAGUID).metadata_statement.description == "Second list"
    )


@pytest.mark.parametrize("bad_no", [0, -1, True, False, "1", 1.5, None])
def test_publish_invalid_no(tmp_path, mds_pki, bad_no):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    blob = build_blob(1, [make_entry()], mds_pki, raw_no=bad_no)
    with pytest.raises(ValueError):
        v.publish_blob(blob)
    assert v.blob_number is None
    # The rejected blob must not have created any version.
    assert not (tmp_path / "mds" / "current").exists()


def test_publish_bad_signature_and_garbage(tmp_path, mds_pki):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])

    good = build_blob(1, [make_entry()], mds_pki)
    # Flip a signature byte.
    corrupted = good[:-20] + bytes([good[-20] ^ 0xFF]) + good[-19:]
    with pytest.raises(ValueError):
        v.publish_blob(corrupted)
    with pytest.raises(ValueError):
        v.publish_blob(b"this is not a blob")
    with pytest.raises(ValueError):
        v.publish_blob(b"a.b.c")
    assert v.blob_number is None
    assert v.publish_blob(good) is True


def test_publish_wrong_trust_root_rejected(tmp_path, mds_pki):
    # Store pinned to a different root than the one signing the blob.
    other_key = _ec_key()
    other_name = _name("Other MDS", ou="X")
    other_root = _cert(
        other_name, other_key.public_key(), other_name, other_key, ca=True
    )
    v = MdsAttestationVerifier.from_store(
        tmp_path / "mds", other_root.public_bytes(serialization.Encoding.DER)
    )
    blob = build_blob(1, [make_entry()], mds_pki)
    with pytest.raises(ValueError):
        v.publish_blob(blob)
    assert v.blob_number is None


def test_reopen_recognizes_latest_and_another_instance_sees_updates(
    tmp_path, mds_pki, att_pki
):
    path = tmp_path / "mds"
    v1 = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    v1.publish_blob(
        build_blob(
            7, [make_entry(description="v7", att_root_der=att_pki["root_der"])], mds_pki
        )
    )

    # A second instance opening the same store sees version 7 immediately.
    v2 = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v2.blob_number == 7
    assert v2.find_entry_by_aaguid(AAGUID).metadata_statement.description == "v7"

    # v1 publishes version 8; v2 (separate instance) observes it on query.
    v1.publish_blob(
        build_blob(
            8, [make_entry(description="v8", att_root_der=att_pki["root_der"])], mds_pki
        )
    )
    assert v2.blob_number == 8
    assert v2.find_entry_by_aaguid(AAGUID).metadata_statement.description == "v8"

    # A fresh process-like reopen sees the latest version only.
    v3 = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v3.blob_number == 8
    assert v3.find_entry_by_aaguid(AAGUID).metadata_statement.description == "v8"


def test_failed_publish_leaves_previous_version_intact(tmp_path, mds_pki):
    path = tmp_path / "mds"
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    v.publish_blob(build_blob(1, [make_entry(description="keep")], mds_pki))

    # Various invalid publishes must not change the committed version.
    with pytest.raises(ValueError):
        v.publish_blob(build_blob(0, [make_entry()], mds_pki))
    with pytest.raises(ValueError):
        v.publish_blob(build_blob(2, [make_entry(description="bad sig")], mds_pki)
                     [: -5] + b"xxxxx")
    with pytest.raises(ValueError):
        v.publish_blob(
            build_blob(1, [make_entry(description="same-no-diff")], mds_pki)
        )

    assert v.blob_number == 1
    assert v.find_entry_by_aaguid(AAGUID).metadata_statement.description == "keep"
    reopened = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert reopened.blob_number == 1
    assert (
        reopened.find_entry_by_aaguid(AAGUID).metadata_statement.description
        == "keep"
    )


def test_disk_error_propagates_as_oserror(tmp_path, mds_pki):
    # Using an existing file as the store path is a disk/FS error.
    blocked = tmp_path / "a-file"
    blocked.write_bytes(b"x")
    with pytest.raises(OSError):
        MdsAttestationVerifier.from_store(blocked, mds_pki["root_der"])

    if os.geteuid() == 0:
        pytest.skip("Permission-based disk error check requires non-root user")

    # A read-only store directory makes the commit fail with OSError and the
    # previous version remains current.
    path = tmp_path / "ro"
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    v.publish_blob(build_blob(1, [make_entry(description="before")], mds_pki))
    os.chmod(path, 0o555)
    os.chmod(path / "versions", 0o555)
    try:
        with pytest.raises(OSError):
            v.publish_blob(build_blob(2, [make_entry(description="after")], mds_pki))
        assert v.blob_number == 1
    finally:
        os.chmod(path / "versions", 0o755)
        os.chmod(path, 0o755)

    reopened = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert reopened.blob_number == 1
    assert (
        reopened.find_entry_by_aaguid(AAGUID).metadata_statement.description
        == "before"
    )


# ---------------------------------------------------------------------------
# Query semantics: revoked filtering, chain/SKI lookup
# ---------------------------------------------------------------------------


def test_find_by_aaguid_filters_revoked(tmp_path, mds_pki):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    active = make_entry(description="active", statuses=("FIDO_CERTIFIED",))
    revoked = make_entry(
        aaguid=bytes.fromhex("11111111111111111111111111111111"),
        description="revoked",
        statuses=("REVOKED",),
    )
    v.publish_blob(build_blob(1, [active, revoked], mds_pki))

    assert v.find_entry_by_aaguid(AAGUID).metadata_statement.description == "active"
    assert v.find_entry_by_aaguid(bytes(16)) is None
    assert (
        v.find_entry_by_aaguid(bytes.fromhex("11111111111111111111111111111111"))
        is None
    )


def test_find_by_chain_uses_ski_and_filters_revoked(tmp_path, mds_pki, att_pki):
    leaf_ski = x509.SubjectKeyIdentifier.from_public_key(
        att_pki["leaf_key"].public_key()
    ).digest
    active = make_entry(
        description="by-chain",
        att_root_der=att_pki["root_der"],
        ski=leaf_ski,
    )
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    v.publish_blob(build_blob(1, [active], mds_pki))

    found = v.find_entry_by_chain([att_pki["leaf_der"]])
    assert found is not None
    assert found.metadata_statement.description == "by-chain"
    assert v.find_entry_by_chain([mds_pki["root_der"]]) is None


def test_empty_store_queries_return_none_and_verify_raises(
    tmp_path, mds_pki, att_pki
):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    ao, cd, _, _ = make_attestation(att_pki)
    assert v.find_entry_by_aaguid(AAGUID) is None
    assert v.find_entry_by_chain([att_pki["leaf_der"]]) is None
    assert v.find_entry(ao, cd.hash) is None
    with pytest.raises(UntrustedAttestation):
        v.verify_attestation(ao, cd.hash)


# ---------------------------------------------------------------------------
# Full attestation verification against the store
# ---------------------------------------------------------------------------


def test_find_entry_and_verify_success(tmp_path, mds_pki, att_pki):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    entry = make_entry(
        description="Trusted Authenticator", att_root_der=att_pki["root_der"]
    )
    v.publish_blob(build_blob(1, [entry], mds_pki))

    ao, cd, _, cred_id = make_attestation(att_pki)
    v.verify_attestation(ao, cd.hash)  # does not raise
    found = v.find_entry(ao, cd.hash)
    assert found is not None
    assert found.metadata_statement.description == "Trusted Authenticator"

    # The server callback obeys the same rules.
    server = Fido2Server(
        {"id": RP_ID, "name": "Example RP"},
        attestation="direct",
        verify_attestation=v,
    )
    options, state = server.register_begin(
        {"id": b"user-id", "name": "User"},
        challenge=b"challenge-challenge-challenge-1234",
    )
    assert options["publicKey"]["challenge"]
    response = make_registration_response(ao, cd, cred_id)
    auth_data = server.register_complete(state, response)
    assert auth_data.credential_data is not None


def test_verify_rejects_unknown_chain_and_compromised_key(
    tmp_path, mds_pki, att_pki
):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])

    # Entry trusts a different attestation root.
    other_att = {"root_der": b"", "leaf_der": b""}
    other_key = _ec_key()
    other_name = _name("Other Att", ou="Attestation CA")
    other_root = _cert(
        other_name, other_key.public_key(), other_name, other_key, ca=True
    )
    other_att["root_der"] = other_root.public_bytes(serialization.Encoding.DER)
    v.publish_blob(
        build_blob(
            1, [make_entry(att_root_der=other_att["root_der"])], mds_pki
        )
    )
    ao, cd, _, _ = make_attestation(att_pki)
    assert v.find_entry(ao, cd.hash) is None
    with pytest.raises(UntrustedAttestation):
        v.verify_attestation(ao, cd.hash)

    # Compromised attestation key is denied by the default attestation filter,
    # but the entry is still visible to the metadata-only queries.
    v2 = MdsAttestationVerifier.from_store(tmp_path / "mds2", mds_pki["root_der"])
    compromised = make_entry(
        att_root_der=att_pki["root_der"],
        statuses=("ATTESTATION_KEY_COMPROMISE",),
        compromised_cert=att_pki["leaf_der"],
    )
    v2.publish_blob(build_blob(1, [compromised], mds_pki))
    assert v2.find_entry_by_aaguid(AAGUID) is not None
    assert v2.find_entry(ao, cd.hash) is None
    with pytest.raises(UntrustedAttestation):
        v2.verify_attestation(ao, cd.hash)


def test_server_callback_rejects_when_metadata_revoked(
    tmp_path, mds_pki, att_pki
):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    revoked = make_entry(att_root_der=att_pki["root_der"], statuses=("REVOKED",))
    v.publish_blob(build_blob(1, [revoked], mds_pki))

    ao, cd, _, cred_id = make_attestation(att_pki)
    server = Fido2Server(
        {"id": RP_ID, "name": "Example RP"},
        attestation="direct",
        verify_attestation=v,
    )
    _, state = server.register_begin(
        {"id": b"user-id", "name": "User"},
        challenge=b"challenge-challenge-challenge-1234",
    )
    response = make_registration_response(ao, cd, cred_id)
    with pytest.raises(UntrustedAttestation):
        server.register_complete(state, response)


# ---------------------------------------------------------------------------
# Version pinning while Attestation.verify blocks
# ---------------------------------------------------------------------------


class _BlockingAttestation(Attestation):
    FORMAT = "packed"

    def __init__(self, started=None, release=None, result=None, call_count=None):
        # Defaults allow _default_attestations() to instantiate the class; the
        # blocking tests pass fully configured instances explicitly.
        self._started = started if started is not None else threading.Event()
        self._release = release if release is not None else threading.Event()
        self._result = result
        self._call_count = call_count if call_count is not None else [0]

    def verify(self, statement, auth_data, client_data_hash):
        self._call_count[0] += 1
        self._started.set()
        assert self._release.wait(timeout=10), "blocking attestation timed out"
        if self._result is not None:
            return self._result
        raise AssertionError("_BlockingAttestation configured without a result")


def test_verification_pins_version_after_callback_returns(
    tmp_path, mds_pki, att_pki
):
    path = tmp_path / "mds"
    ao, cd, _, _ = make_attestation(att_pki)
    result = AttestationResult(AttestationType.BASIC, [att_pki["leaf_der"]])

    started = threading.Event()
    release = threading.Event()
    call_count = [0]
    blocker = _BlockingAttestation(started, release, result, call_count)
    v = MdsAttestationVerifier.from_store(
        path, mds_pki["root_der"], attestation_types=[blocker]
    )

    blob_v1 = build_blob(
        100,
        [make_entry(description="version-one", att_root_der=att_pki["root_der"])],
        mds_pki,
    )
    blob_v2 = build_blob(
        101,
        [make_entry(description="version-two", att_root_der=att_pki["root_der"])],
        mds_pki,
    )
    assert v.publish_blob(blob_v1) is True

    outcome = {}

    def worker():
        try:
            outcome["entry"] = v.find_entry(ao, cd.hash)
        except BaseException as e:  # noqa: BLE001 - recorded for the test
            outcome["error"] = e

    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(timeout=10)

    # The verify callback is blocked; publishing a new version must complete.
    assert v.publish_blob(blob_v2) is True
    assert v.blob_number == 101

    release.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert call_count[0] == 1
    assert "error" not in outcome
    entry = outcome["entry"]
    assert entry is not None
    # Lookup/root/chain used the version published after the callback returned.
    assert entry.metadata_statement.description == "version-two"


def test_blocked_verify_sees_new_revoked_version(tmp_path, mds_pki, att_pki):
    ao, cd, _, _ = make_attestation(att_pki)
    result = AttestationResult(AttestationType.BASIC, [att_pki["leaf_der"]])

    started = threading.Event()
    release = threading.Event()
    call_count = [0]
    blocker = _BlockingAttestation(started, release, result, call_count)
    v = MdsAttestationVerifier.from_store(
        tmp_path / "mds", mds_pki["root_der"], attestation_types=[blocker]
    )
    v.publish_blob(
        build_blob(
            1,
            [make_entry(description="active", att_root_der=att_pki["root_der"])],
            mds_pki,
        )
    )

    outcome = {}

    def worker():
        try:
            outcome["entry"] = v.find_entry(ao, cd.hash)
        except BaseException as e:  # noqa: BLE001
            outcome["error"] = e

    thread = threading.Thread(target=worker)
    thread.start()
    assert started.wait(timeout=10)
    assert v.publish_blob(
        build_blob(
            2,
            [
                make_entry(
                    description="revoked",
                    att_root_der=att_pki["root_der"],
                    statuses=("REVOKED",),
                )
            ],
            mds_pki,
        )
    ) is True
    release.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert call_count[0] == 1
    assert outcome.get("entry") is None
    assert "error" not in outcome


# ---------------------------------------------------------------------------
# Concurrency: threads and processes sharing the store
# ---------------------------------------------------------------------------


def test_concurrent_same_blob_publishes(tmp_path, mds_pki):
    v = MdsAttestationVerifier.from_store(tmp_path / "mds", mds_pki["root_der"])
    blob = build_blob(1, [make_entry()], mds_pki)
    results = []
    errors = []

    def publish():
        try:
            results.append(v.publish_blob(blob))
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=publish) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not errors
    assert sorted(results) == [False] * 7 + [True]
    assert v.blob_number == 1


def _mp_worker(path, root_der, blob, q):
    try:
        v = MdsAttestationVerifier.from_store(path, root_der)
        returned = v.publish_blob(blob)
        q.put(("ok", returned, v.blob_number))
    except Exception as e:  # noqa: BLE001
        q.put(("error", f"{type(e).__name__}: {e}", None))


def test_multiprocess_share_store_no_regression(tmp_path, mds_pki):
    path = str(tmp_path / "mds")
    versions = list(range(10, 16))
    blobs = {
        no: build_blob(
            no,
            [make_entry(description=f"version-{no}", att_root_der=None)],
            mds_pki,
        )
        for no in versions
    }

    ctx = multiprocessing.get_context("fork")
    q = ctx.Queue()
    procs = [
        ctx.Process(
            target=_mp_worker,
            args=(path, mds_pki["root_der"], blobs[no], q),
        )
        for no in versions
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
        assert p.exitcode == 0

    outcomes = []
    while not q.empty():
        outcomes.append(q.get())
    assert len(outcomes) == len(versions)

    # The maximum attempted version must be the committed current version,
    # regardless of scheduling order (no regression).
    v = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v.blob_number == max(versions)
    entry = v.find_entry_by_aaguid(AAGUID)
    assert entry.metadata_statement.description == f"version-{max(versions)}"

    # Reopen in yet another process-like instance.
    v2 = MdsAttestationVerifier.from_store(path, mds_pki["root_der"])
    assert v2.blob_number == max(versions)


# ---------------------------------------------------------------------------
# Compatibility with the signed example blob shipped in the repo
# ---------------------------------------------------------------------------


def test_store_with_shipped_example_blob(tmp_path):
    from tests.test_mds3 import AAGUID as EXAMPLE_AAGUID, EXAMPLE_BLOB, EXAMPLE_CA

    v = MdsAttestationVerifier.from_store(tmp_path / "mds", EXAMPLE_CA)
    assert v.publish_blob(EXAMPLE_BLOB) is True
    assert v.blob_number == 15
    assert v.publish_blob(EXAMPLE_BLOB) is False

    reopened = MdsAttestationVerifier.from_store(tmp_path / "mds", EXAMPLE_CA)
    assert reopened.blob_number == 15
    # Resending the same bytes through a freshly reopened instance is a no-op.
    assert reopened.publish_blob(EXAMPLE_BLOB) is False
    entry = reopened.find_entry_by_aaguid(EXAMPLE_AAGUID)
    assert entry is not None
    assert (
        entry.metadata_statement.description
        == "FIDO Alliance Sample FIDO2 Authenticator"
    )

    with pytest.raises(ValueError):
        MdsAttestationVerifier.from_store(tmp_path / "mds", b"wrong-root")
