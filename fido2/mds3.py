# Copyright (c) 2022 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or
#   without modification, are permitted provided that the following
#   conditions are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above
#       copyright notice, this list of conditions and the following
#       disclaimer in the documentation and/or other materials provided
#       with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
# FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

from __future__ import annotations

import json
import logging
import os
import threading
from base64 import b64decode, b64encode
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import date
from enum import unique
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

try:  # POSIX file locking, used to coordinate publishers in other processes
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from .attestation import (
    Attestation,
    AttestationVerifier,
    InvalidSignature,
    UntrustedAttestation,
    UnsupportedAttestation,
    verify_x509_chain,
)
from .cose import CoseKey
from .utils import _JsonDataObject, websafe_decode
from .webauthn import Aaguid, AttestationObject, _StringEnum

logger = logging.getLogger(__name__)


@dataclass(eq=False, frozen=True)
class Version(_JsonDataObject):
    major: int
    minor: int


@dataclass(eq=False, frozen=True)
class RogueListEntry(_JsonDataObject):
    sk: bytes
    date: int


@dataclass(eq=False, frozen=True)
class BiometricStatusReport(_JsonDataObject):
    cert_level: int
    modality: str
    effective_date: int
    certification_descriptor: str
    certificate_number: str
    certification_policy_version: str
    certification_requirements_version: str


@dataclass(eq=False, frozen=True)
class CodeAccuracyDescriptor(_JsonDataObject):
    base: int
    min_length: int
    max_retries: int | None = None
    block_slowdown: int | None = None


@dataclass(eq=False, frozen=True)
class BiometricAccuracyDescriptor(_JsonDataObject):
    self_attested_frr: float | None = field(
        default=None, metadata=dict(name="selfAttestedFRR")
    )
    self_attested_far: float | None = field(
        default=None, metadata=dict(name="selfAttestedFAR")
    )
    iapar_threshold: float | None = field(
        default=None, metadata=dict(name="iAPARThreshold")
    )
    max_templates: int | None = None
    max_retries: int | None = None
    block_slowdown: int | None = None


@dataclass(eq=False, frozen=True)
class PatternAccuracyDescriptor(_JsonDataObject):
    min_complexity: int
    max_retries: int | None = None
    block_slowdown: int | None = None


@dataclass(eq=False, frozen=True)
class VerificationMethodDescriptor(_JsonDataObject):
    user_verification_method: str | None = None
    ca_desc: CodeAccuracyDescriptor | None = None
    ba_desc: BiometricAccuracyDescriptor | None = None
    pa_desc: PatternAccuracyDescriptor | None = None


@dataclass(eq=False, frozen=True)
class RgbPaletteEntry(_JsonDataObject):
    r: int
    g: int
    b: int


@dataclass(eq=False, frozen=True)
class DisplayPngCharacteristicsDescriptor(_JsonDataObject):
    width: int
    height: int
    bit_depth: int
    color_type: int
    compression: int
    filter: int
    interlace: int
    plte: Sequence[RgbPaletteEntry] | None = None


@dataclass(eq=False, frozen=True)
class EcdaaTrustAnchor(_JsonDataObject):
    x: str = field(metadata=dict(name="X"))
    y: str = field(metadata=dict(name="Y"))
    c: str
    sx: str
    sy: str
    g1_curve: str = field(metadata=dict(name="G1Curve"))


@unique
class AuthenticatorStatus(_StringEnum):
    """Status of an Authenticator."""

    NOT_FIDO_CERTIFIED = "NOT_FIDO_CERTIFIED"
    FIDO_CERTIFIED = "FIDO_CERTIFIED"
    USER_VERIFICATION_BYPASS = "USER_VERIFICATION_BYPASS"
    ATTESTATION_KEY_COMPROMISE = "ATTESTATION_KEY_COMPROMISE"
    USER_KEY_REMOTE_COMPROMISE = "USER_KEY_REMOTE_COMPROMISE"
    USER_KEY_PHYSICAL_COMPROMISE = "USER_KEY_PHYSICAL_COMPROMISE"
    UPDATE_AVAILABLE = "UPDATE_AVAILABLE"
    RETIRED = "RETIRED"
    REVOKED = "REVOKED"
    SELF_ASSERTION_SUBMITTED = "SELF_ASSERTION_SUBMITTED"
    FIDO_CERTIFIED_L1 = "FIDO_CERTIFIED_L1"
    FIDO_CERTIFIED_L1plus = "FIDO_CERTIFIED_L1plus"
    FIDO_CERTIFIED_L2 = "FIDO_CERTIFIED_L2"
    FIDO_CERTIFIED_L2plus = "FIDO_CERTIFIED_L2plus"
    FIDO_CERTIFIED_L3 = "FIDO_CERTIFIED_L3"
    FIDO_CERTIFIED_L3plus = "FIDO_CERTIFIED_L3plus"
    FIPS140_CERTIFIED_L1 = "FIPS140_CERTIFIED_L1"
    FIPS140_CERTIFIED_L2 = "FIPS140_CERTIFIED_L2"
    FIPS140_CERTIFIED_L3 = "FIPS140_CERTIFIED_L3"
    FIPS140_CERTIFIED_L4 = "FIPS140_CERTIFIED_L4"


@dataclass(eq=False, frozen=True)
class StatusReport(_JsonDataObject):
    status: AuthenticatorStatus
    effective_date: date | None = field(
        metadata=dict(
            deserialize=date.fromisoformat,
            serialize=lambda x: x.isoformat(),
        ),
        default=None,
    )
    authenticator_version: int | None = None
    batch_certificate: bytes | None = field(
        metadata=dict(deserialize=b64decode, serialize=lambda x: b64encode(x).decode()),
        default=None,
    )
    certificate: bytes | None = field(
        metadata=dict(deserialize=b64decode, serialize=lambda x: b64encode(x).decode()),
        default=None,
    )
    url: str | None = None
    certification_descriptor: str | None = None
    certificate_number: str | None = None
    certification_policy_version: str | None = None
    certification_profiles: Sequence[str] | None = None
    certification_requirements_version: str | None = None
    sunset_date: date | None = field(
        metadata=dict(
            deserialize=date.fromisoformat,
            serialize=lambda x: x.isoformat(),
        ),
        default=None,
    )
    fips_revision: int | None = None
    fips_physical_security_level: int | None = None


@dataclass(eq=False, frozen=True)
class ExtensionDescriptor(_JsonDataObject):
    fail_if_unknown: bool = field(metadata=dict(name="fail_if_unknown"))
    id: str
    tag: int | None = None
    data: str | None = None


@dataclass(eq=False, frozen=True)
class MetadataStatement(_JsonDataObject):
    description: str
    authenticator_version: int
    schema: int
    upv: Sequence[Version]
    attestation_types: Sequence[str]
    key_protection: Sequence[str]
    matcher_protection: Sequence[str]
    tc_display: Sequence[str]
    attestation_root_certificates: Sequence[bytes] = field(
        metadata=dict(
            deserialize=lambda xs: [b64decode(x) for x in xs],
            serialize=lambda xs: [b64encode(x).decode() for x in xs],
        )
    )
    legal_header: str | None = None
    aaid: str | None = None
    aaguid: Aaguid | None = field(
        metadata=dict(
            deserialize=Aaguid.parse,
            serialize=lambda x: str(x),
        ),
        default=None,
    )
    attestation_certificate_key_identifiers: Sequence[bytes] | None = field(
        metadata=dict(
            deserialize=lambda xs: [bytes.fromhex(x) for x in xs],
            serialize=lambda xs: [x.hex() for x in xs],
        ),
        default=None,
    )
    friendly_names: Mapping[str, str] | None = None
    alternative_descriptions: Mapping[str, str] | None = None
    protocol_family: str | None = None
    authentication_algorithms: Sequence[str] | None = None
    public_key_alg_and_encodings: Sequence[str] | None = None
    user_verification_details: (
        Sequence[Sequence[VerificationMethodDescriptor]] | None
    ) = field(
        metadata=dict(serialize=lambda xss: [[dict(x) for x in xs] for xs in xss]),
        default=None,
    )
    attachment_hint: Sequence[str] | None = None
    is_key_restricted: bool | None = None
    is_fresh_user_verification_required: bool | None = None
    crypto_strength: int | None = None
    operating_env: str | None = None
    tc_display_content_type: str | None = None
    tc_display_png_characteristics: (
        Sequence[DisplayPngCharacteristicsDescriptor] | None
    ) = field(
        metadata=dict(name="tcDisplayPNGCharacteristics"),
        default=None,
    )
    ecdaa_trust_anchors: Sequence[EcdaaTrustAnchor] | None = None
    icon: str | None = None
    icon_dark: str | None = None
    provider_logo_light: str | None = None
    provider_logo_dark: str | None = None
    supported_extensions: Sequence[ExtensionDescriptor] | None = None
    multi_device_credential_support: str | None = None
    authenticator_get_info: Mapping[str, Any] | None = None
    cx_config_url: str | None = field(metadata=dict(name="cxConfigURL"), default=None)


@dataclass(eq=False, frozen=True)
class MetadataBlobPayloadEntry(_JsonDataObject):
    status_reports: Sequence[StatusReport]
    time_of_last_status_change: date = field(
        metadata=dict(
            deserialize=date.fromisoformat,
            serialize=lambda x: x.isoformat(),
        )
    )
    aaid: str | None = None
    aaguid: Aaguid | None = field(
        metadata=dict(
            deserialize=Aaguid.parse,
            serialize=lambda x: str(x),
        ),
        default=None,
    )
    attestation_certificate_key_identifiers: Sequence[bytes] | None = field(
        metadata=dict(
            deserialize=lambda xs: [bytes.fromhex(x) for x in xs],
            serialize=lambda xs: [x.hex() for x in xs],
        ),
        default=None,
    )
    metadata_statement: MetadataStatement | None = None
    biometric_status_reports: Sequence[BiometricStatusReport] | None = None
    rogue_list_url: str | None = field(metadata=dict(name="rogueListURL"), default=None)
    rogue_list_hash: bytes | None = field(
        metadata=dict(
            deserialize=bytes.fromhex,
            serialize=lambda x: x.hex(),
        ),
        default=None,
    )


@dataclass(eq=False, frozen=True)
class MetadataBlobPayload(_JsonDataObject):
    legal_header: str
    no: int
    next_update: date = field(
        metadata=dict(
            deserialize=date.fromisoformat,
            serialize=lambda x: x.isoformat(),
        )
    )
    entries: Sequence[MetadataBlobPayloadEntry]


EntryFilter = Callable[[MetadataBlobPayloadEntry], bool]
LookupFilter = Callable[[MetadataBlobPayloadEntry, Sequence[bytes]], bool]


def filter_revoked(entry: MetadataBlobPayloadEntry) -> bool:
    """Filters out any revoked metadata entry.

    This filter will remove any metadata entry which has a status_report with
    the REVOKED status.
    """
    return not any(
        r.status == AuthenticatorStatus.REVOKED for r in entry.status_reports
    )


def filter_attestation_key_compromised(
    entry: MetadataBlobPayloadEntry, certificate_chain: Sequence[bytes]
) -> bool:
    """Denies any attestation that has a compromised attestation key.

    This filter checks the status reports of a metadata entry and ensures the
    attestation isn't signed by a key which is marked as compromised.
    """
    for r in entry.status_reports:
        if r.status == AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE:
            if r.certificate in certificate_chain:
                return False
    return True


_last_entry: ContextVar[MetadataBlobPayloadEntry | None] = ContextVar("_last_entry")


@dataclass(frozen=True)
class _PublishedVersion:
    """An immutable, completely published MDS3 version.

    A query always pins one of these for its whole duration, so a publish that
    lands while a (potentially blocking) attestation callback is running can
    never make a single lookup/verification mix two different versions.
    """

    number: int | None
    raw_blob: bytes
    payload: MetadataBlobPayload
    aaguid_table: Mapping[Aaguid, MetadataBlobPayloadEntry]
    ski_table: Mapping[bytes, MetadataBlobPayloadEntry]

    def find_by_aaguid(self, aaguid: Aaguid) -> MetadataBlobPayloadEntry | None:
        return self.aaguid_table.get(aaguid)

    def find_by_chain(
        self, certificate_chain: Sequence[bytes]
    ) -> MetadataBlobPayloadEntry | None:
        for der in certificate_chain:
            cert = x509.load_der_x509_certificate(der, default_backend())
            ski = x509.SubjectKeyIdentifier.from_public_key(
                cert.public_key()
            ).digest
            entry = self.ski_table.get(ski)
            if entry is not None:
                return entry
        return None


_active_view: ContextVar[_PublishedVersion | None] = ContextVar(
    "_active_view", default=None
)


def _fsync_directory(directory: Path) -> None:
    """Fsync a directory so renames are durable."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically via a temp file and rename."""
    tmp = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_directory(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


class _MdsStore:
    """Persistent, multi-process-safe store of published MDS3 blobs.

    The store is a directory containing:

    ``root.der``
        The DER encoded trust root fixed when the store was created. Every
        reopen must present the exact same bytes.
    ``current``
        A tiny file holding the version number (the blob's ``no``) that is
        currently published. It is replaced atomically.
    ``versions/<no>.blob``
        The exact raw bytes of the published blob with version ``no``. The
        version file is fully written and fsynced before ``current`` is moved
        into place, so a process exiting at any point leaves either the complete
        old version or the complete new version visible.
    ``lock``
        The file used with ``flock`` to serialize publishers across processes
        and instances.

    All storage errors are allowed to propagate as :class:`OSError`.
    """

    def __init__(self, path: str | os.PathLike[str], root: bytes):
        self.path = Path(path)
        self.root = root
        self.root_file = self.path / "root.der"
        self.pointer_file = self.path / "current"
        self.versions_dir = self.path / "versions"
        self.lock_file = self.path / "lock"

    @classmethod
    def create_or_open(
        cls, path: str | os.PathLike[str], root: bytes
    ) -> _MdsStore:
        store = cls(path, root)
        store.path.mkdir(parents=True, exist_ok=True)
        store.versions_dir.mkdir(parents=True, exist_ok=True)
        with store.file_lock():
            if store.root_file.exists():
                stored_root = store.root_file.read_bytes()
                if stored_root != root:
                    raise ValueError(
                        "The supplied trust_root does not match the root "
                        "certificate used when this MDS store was created"
                    )
            else:
                _atomic_write(store.root_file, root)
        return store

    @contextmanager
    def file_lock(self) -> Iterator[None]:
        """Exclusive advisory lock held for the duration of a publish."""
        fd = os.open(self.lock_file, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)

    def read_current_number(self) -> int | None:
        try:
            text = self.pointer_file.read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return None
        return int(text)

    def read_version(self, number: int) -> bytes:
        return (self.versions_dir / f"{number}.blob").read_bytes()

    def read_current(self) -> tuple[int, bytes] | None:
        number = self.read_current_number()
        if number is None:
            return None
        return number, self.read_version(number)

    def commit(self, number: int, blob: bytes) -> None:
        """Atomically make ``blob`` version ``number`` the current version."""
        _atomic_write(self.versions_dir / f"{number}.blob", blob)
        _atomic_write(self.pointer_file, str(number).encode("ascii"))


def _strict_blob_number(blob: bytes) -> int:
    """Return the raw ``no`` JSON value of a MDS3 blob as a positive int.

    Unlike the dataclass parsing this does not coerce ``"1"`` or ``1.5`` and
    rejects ``bool`` (which is an ``int`` subclass).
    """
    try:
        message = blob.rsplit(b".", 1)[0]
        payload_segment = message.split(b".")[1]
        payload = json.loads(websafe_decode(payload_segment))
    except Exception as e:
        raise ValueError(f"Invalid MDS3 blob: {e}") from e

    number = payload.get("no") if isinstance(payload, Mapping) else None
    if type(number) is not int or number <= 0:
        raise ValueError(
            f"MDS3 blob 'no' must be a positive integer, got {number!r}"
        )
    return number


class MdsAttestationVerifier(AttestationVerifier):
    """MDS3 implementation of an AttestationVerifier.

    There are two ways to construct one:

    * Pass a parsed :class:`MetadataBlobPayload` to the constructor directly
      (the original, in-memory behavior).
    * Use :meth:`from_store` to open (or create) a persistent local store. The
      store can be updated at runtime with :meth:`publish_blob` and survives
      restarts; several processes/instances may share the same store without
      ever regressing to an older version.

    The entry_filter is an optional predicate used to filter which metadata entries to
    include in the lookup for verification. By default, a filter that removes any
    entries that have a status report indicating the authenticator is REVOKED is used.
    See: filter_revoked

    The attestation_filter is an optional predicate used to filter metadata entries
    while performing attestation validation, and may take into account the
    Authenticators attestation trust_chain. By default, a filter that will fail any
    verification that has a trust_chain where one of the certificates is marked as
    compromised by the metadata statement is used.
    See: filter_attestation_key_compromised

    NOTE: The attestation_filter is not used when calling find_entry_by_aaguid nor
    find_entry_by_chain as no attestation is being verified!

    Setting either filter (including setting it to None) will replace it, removing
    the default behavior. The store-backed :meth:`from_store` always uses the
    default filters.

    Example (publishing and verifying with a persistent store)::

        from fido2.mds3 import MdsAttestationVerifier

        # root_der is the DER bytes of the FIDO MDS3 signing root certificate.
        mds = MdsAttestationVerifier.from_store("/var/lib/fido2/mds3", root_der)

        # Called whenever a new MDS3 blob is downloaded:
        try:
            updated = mds.publish_blob(raw_blob)  # True if a new version
            print("Published" if updated else "Already current")
        except ValueError as e:
            print("Rejected blob:", e)

        # Pass the verifier straight to the server:
        server = Fido2Server(
            {"id": "example.com", "name": "Example RP"},
            attestation="direct",
            verify_attestation=mds,
        )

        # Or query metadata / verify explicitly:
        entry = mds.find_entry_by_aaguid(aaguid)
        entry = mds.find_entry(attestation_object, client_data_hash)

    :param blob: The MetadataBlobPayload to query for device metadata.
    :param entry_filter: An optional filter to exclude entries from lookup.
    :param attestation_filter: An optional filter to fail verification for a given
        attestation.
    :param attestation_types: A list of Attestation types to support.
    """

    def __init__(
        self,
        blob: MetadataBlobPayload,
        entry_filter: EntryFilter | None = filter_revoked,
        attestation_filter: LookupFilter | None = filter_attestation_key_compromised,
        attestation_types: Sequence[Attestation] | None = None,
    ):
        super().__init__(attestation_types)
        self._entry_filter = entry_filter
        self._attestation_filter = attestation_filter or (
            lambda a, b: True
        )  # No-op for None
        self._store: _MdsStore | None = None
        self._publish_lock = threading.RLock()
        view = self._build_view(blob, number=None, raw_blob=b"")
        self._view: _PublishedVersion | None = view
        # Backwards-compatible tables for code accessing these internals.
        self._aaguid_table = view.aaguid_table
        self._ski_table = view.ski_table

    @classmethod
    def from_store(
        cls,
        path: str | os.PathLike[str],
        trust_root: bytes | bytearray | memoryview | None,
        *,
        attestation_types: Sequence[Attestation] | None = None,
    ) -> MdsAttestationVerifier:
        """Open or create the persistent MDS3 store at ``path``.

        ``trust_root`` is the DER encoded bytes of the root certificate used to
        sign MDS3 blobs (the same root passed to :func:`parse_blob`). It is
        stored with the new store and must be supplied identically on every
        reopen; passing ``None`` or a different root raises :class:`ValueError`.

        A newly created store is empty (``blob_number`` is ``None``) until the
        first call to :meth:`publish_blob`. An existing store is opened at its
        latest complete published version.
        """
        if trust_root is None:
            raise ValueError(
                "trust_root must be the DER encoded MDS3 signing root certificate"
            )
        root = bytes(trust_root)
        # Make sure the supplied root is actually a DER certificate.
        x509.load_der_x509_certificate(root, default_backend())

        store = _MdsStore.create_or_open(path, root)

        self = cls.__new__(cls)
        AttestationVerifier.__init__(self, attestation_types)
        self._entry_filter = filter_revoked
        self._attestation_filter = filter_attestation_key_compromised
        self._store = store
        self._publish_lock = threading.RLock()

        current = store.read_current()
        if current is None:
            self._view = None
        else:
            number, raw_blob = current
            # Re-verify the stored blob against the pinned root on open.
            payload = parse_blob(raw_blob, root)
            self._view = self._build_view(
                payload, number=number, raw_blob=raw_blob
            )
        self._aaguid_table = (
            self._view.aaguid_table if self._view is not None else {}
        )
        self._ski_table = self._view.ski_table if self._view is not None else {}
        return self

    @property
    def blob_number(self) -> int | None:
        """The version number (MDS3 ``no``) of the current published blob.

        Returns ``None`` for an empty store.
        """
        view = self._current_view()
        return view.number if view is not None else None

    def publish_blob(self, blob: bytes) -> bool:
        """Validate and publish a raw MDS3 signed blob.

        The blob's signature and certificate chain are verified against the
        store's trust root using the same rules as :func:`parse_blob`, and the
        payload's ``no`` is used as the version number. ``no`` must be a
        positive integer (``bool`` is rejected even though it is an ``int``
        subclass). Any parsing or verification failure, or an invalid ``no``,
        raises :class:`ValueError` and leaves the current version untouched.

        Version handling against the current published version:

        * Empty store, or a ``no`` greater than the current one: the whole
          trust list is replaced and ``True`` is returned.
        * The current version's exact bytes are published again: ``False`` is
          returned (no change).
        * An older ``no``, or the same ``no`` with different bytes, raises
          :class:`ValueError`.

        Commits are atomic and coordinated across processes via a file lock;
        disk errors propagate as :class:`OSError`.
        """
        store = self._store
        if store is None:
            raise RuntimeError(
                "publish_blob is only supported by a verifier created with "
                "MdsAttestationVerifier.from_store()"
            )
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise ValueError("blob must be the raw MDS3 blob as bytes")
        raw_blob = bytes(blob)

        # Parse and verify before touching the store, so a rejected publish
        # never modifies the committed state.
        try:
            payload = parse_blob(raw_blob, store.root)
        except ValueError:
            raise
        except Exception as e:
            raise ValueError(f"Invalid MDS3 blob: {e}") from e

        # Validate the version from the raw JSON so bool/str/float values are
        # not silently coerced by the dataclass.
        number = _strict_blob_number(raw_blob)

        with self._publish_lock, store.file_lock():
            current = store.read_current()
            if current is not None:
                current_number, current_bytes = current
                if number == current_number:
                    if raw_blob == current_bytes:
                        return False
                    raise ValueError(
                        f"MDS3 version {number} is already published with "
                        "different bytes"
                    )
                if number < current_number:
                    raise ValueError(
                        f"Refusing to publish MDS3 version {number}: the store "
                        f"is already at version {current_number}"
                    )

            # Atomic on-disk commit (version file then version pointer).
            store.commit(number, raw_blob)

            view = self._build_view(
                payload, number=number, raw_blob=raw_blob
            )
            self._view = view
            self._aaguid_table = view.aaguid_table
            self._ski_table = view.ski_table
            return True

    def _build_view(
        self,
        blob: MetadataBlobPayload,
        *,
        number: int | None,
        raw_blob: bytes,
    ) -> _PublishedVersion:
        entries = (
            [e for e in blob.entries if self._entry_filter(e)]
            if self._entry_filter
            else list(blob.entries)
        )
        return _PublishedVersion(
            number=number,
            raw_blob=raw_blob,
            payload=blob,
            aaguid_table={e.aaguid: e for e in entries if e.aaguid},
            ski_table={
                ski: e
                for e in entries
                for ski in e.attestation_certificate_key_identifiers or []
            },
        )

    def _current_view(self) -> _PublishedVersion | None:
        """Pin and return one complete published version for a query.

        For the in-memory constructor the single immutable view is returned.
        For a store-backed verifier the on-disk version pointer is consulted so
        versions published by other instances/processes are observed; if it
        changed, the new complete version is loaded (and verified) once and
        cached. The returned snapshot is immutable and is used for the whole
        query/verification.
        """
        if self._store is None:
            return self._view

        cached = self._view
        pointer_number = self._store.read_current_number()
        if pointer_number is None:
            return None
        if cached is not None and cached.number == pointer_number:
            return cached

        with self._publish_lock:
            cached = self._view
            if cached is not None and cached.number == pointer_number:
                return cached
            raw_blob = self._store.read_version(pointer_number)
            payload = parse_blob(raw_blob, self._store.root)
            view = self._build_view(
                payload, number=pointer_number, raw_blob=raw_blob
            )
            self._view = view
            self._aaguid_table = view.aaguid_table
            self._ski_table = view.ski_table
            return view

    def find_entry_by_aaguid(self, aaguid: Aaguid) -> MetadataBlobPayloadEntry | None:
        """Find an entry by AAGUID.

        Returns a MetadataBlobPayloadEntry with a matching aaguid field, if found.
        This method does not take the attestation_filter into account.

        The lookup is performed against a single complete published version
        pinned for the duration of the call; revoked entries are filtered out
        using the configured entry filter (by default :func:`filter_revoked`).
        """
        view = self._current_view()
        if view is None:
            return None
        return view.find_by_aaguid(aaguid)

    def find_entry_by_chain(
        self, certificate_chain: Sequence[bytes]
    ) -> MetadataBlobPayloadEntry | None:
        """Find an entry by trust chain.

        Returns a MetadataBlobPayloadEntry containing an
        attestationCertificateKeyIdentifier which matches one of the certificates in the
        given chain, if found.
        This method does not take the attestation_filter into account.

        The lookup is performed against a single complete published version
        pinned for the duration of the call; revoked entries are filtered out
        using the configured entry filter (by default :func:`filter_revoked`).
        """
        view = self._current_view()
        if view is None:
            return None
        return view.find_by_chain(certificate_chain)

    def ca_lookup(self, attestation_result, auth_data):
        # During verify_attestation the view pinned after the Attestation.verify
        # callback returns is used. Direct calls fall back to the current view.
        view = _active_view.get()
        if view is None:
            view = self._view
        if view is None:
            return None

        assert auth_data.credential_data is not None  # noqa: S101
        aaguid = auth_data.credential_data.aaguid
        if aaguid:
            logging.debug(f"Using AAGUID: {aaguid} to look up metadata")
            entry = view.find_by_aaguid(aaguid)
        else:
            logging.debug("Using trust_path chain to look up metadata")
            entry = view.find_by_chain(attestation_result.trust_path)

        if entry:
            logging.debug(f"Found entry: {entry}")

            # Check attestation filter
            if not self._attestation_filter(entry, attestation_result.trust_path):
                logging.debug("Matched entry did not pass attestation filter")
                return None

            # Figure out which root to use
            if not entry.metadata_statement:
                logging.warning(
                    "Matched entry has no metadata_statement, can't validate!"
                )
                return None

            issuer = x509.load_der_x509_certificate(
                attestation_result.trust_path[-1], default_backend()
            ).issuer

            for root in entry.metadata_statement.attestation_root_certificates:
                subject = x509.load_der_x509_certificate(
                    root, default_backend()
                ).subject
                if subject == issuer:
                    _last_entry.set(entry)
                    return root
            logger.info(f"No attestation root matching subject: {issuer}")
        return None

    def verify_attestation(
        self,
        attestation_object: AttestationObject,
        client_data_hash: bytes,
    ) -> None:
        """Verify an attestation against the current published MDS3 version.

        The format-specific ``Attestation.verify`` callback is invoked exactly
        once (and may block, e.g. while waiting on external I/O); publishing is
        not blocked while it runs. After it returns, one complete published
        version is pinned and used for the metadata lookup, the compromised-key
        filter, root selection and the attestation chain verification.
        """
        att_verifier: Attestation = UnsupportedAttestation(attestation_object.fmt)
        for at in self._attestation_types:
            if getattr(at, "FORMAT", None) == attestation_object.fmt:
                att_verifier = at
                break

        # Exactly one call to the format-specific verification callback.
        result = att_verifier.verify(
            attestation_object.att_stmt,
            attestation_object.auth_data,
            client_data_hash,
        )

        # Pin the version that is current once the callback has returned.
        view = self._current_view()
        token = _active_view.set(view)
        try:
            ca = self.ca_lookup(result, attestation_object.auth_data)
            if not ca:
                raise UntrustedAttestation("No root found for Authenticator")

            # Validate the trust chain against the selected MDS root.
            try:
                verify_x509_chain(result.trust_path + [ca])
            except InvalidSignature as e:
                raise UntrustedAttestation(e)
        finally:
            _active_view.reset(token)

    def find_entry(
        self, attestation_object: AttestationObject, client_data_hash: bytes
    ) -> MetadataBlobPayloadEntry | None:
        """Lookup a Metadata entry based on an Attestation.

        Returns the first Metadata entry matching the given attestation and verifies it,
        including checking it against the attestation_filter.
        """
        token = _last_entry.set(None)
        try:
            self.verify_attestation(attestation_object, client_data_hash)
            return _last_entry.get()
        except UntrustedAttestation:
            return None
        finally:
            _last_entry.reset(token)


def parse_blob(blob: bytes, trust_root: bytes | None) -> MetadataBlobPayload:
    """Parse a FIDO MDS3 blob and verifies its signature.

    See https://fidoalliance.org/metadata/ for details on obtaining the blob, as well as
    the CA certificate used to sign it.

    The resulting MetadataBlobPayload can be used to lookup metadata entries for
    specific Authenticators, or used with the MdsAttestationVerifier to verify that the
    attestation from a WebAuthn registration is valid and included in the metadata blob.

    NOTE: If trust_root is None, the signature of the blob will NOT be verified!
    """
    message, signature_b64 = blob.rsplit(b".", 1)
    signature = websafe_decode(signature_b64)
    header, payload = (json.loads(websafe_decode(x)) for x in message.split(b"."))

    if trust_root is not None:
        # Verify trust chain
        chain = [b64decode(c) for c in header.get("x5c", [])]
        chain += [trust_root]
        verify_x509_chain(chain)

        # Verify blob signature using leaf
        leaf = x509.load_der_x509_certificate(chain[0], default_backend())
        public_key = CoseKey.for_name(header["alg"]).from_cryptography_key(
            leaf.public_key()
        )
        public_key.verify(message, signature)
    else:
        logger.warning(
            "Parsing MDS blob without trust anchor, CONTENT IS NOT VERIFIED!"
        )

    return MetadataBlobPayload.from_dict(payload)
