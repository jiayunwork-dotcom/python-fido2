# Copyright (c) 2020 Yubico AB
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

import os
import struct
import threading
import weakref
import zlib
from typing import Any, Mapping, Sequence, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import cbor
from ..utils import sha256
from .base import Ctap2, Info
from .pin import PinProtocol, _PinUv

# Per-device locks used to serialize all Large Blobs operations targeting the
# same device object within this process. The lock is shared between different
# Ctap2 (and thus LargeBlobs) instances wrapping the same CtapDevice, so that
# read-modify-write sequences such as compare_and_set can never interleave.
_blob_locks: "weakref.WeakKeyDictionary[Any, threading.RLock]" = (
    weakref.WeakKeyDictionary()
)
_blob_locks_guard = threading.Lock()


def _get_blob_lock(device: Any) -> threading.RLock:
    lock = _blob_locks.get(device)
    if lock is None:
        with _blob_locks_guard:
            lock = _blob_locks.get(device)
            if lock is None:
                lock = threading.RLock()
                _blob_locks[device] = lock
    return lock


def _compress(data):
    o = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return o.compress(data) + o.flush()


def _decompress(data):
    o = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
    return o.decompress(data) + o.flush()


def _lb_ad(orig_size):
    return b"blob" + struct.pack("<Q", orig_size)


def _lb_pack(key, data):
    orig_size = len(data)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(nonce, _compress(data), _lb_ad(orig_size))

    return {
        1: ciphertext,
        2: nonce,
        3: orig_size,
    }


def _lb_unpack(key, entry):
    try:
        ciphertext = entry[1]
        nonce = entry[2]
        orig_size = entry[3]
        aesgcm = AESGCM(key)
        compressed = aesgcm.decrypt(nonce, ciphertext, _lb_ad(orig_size))
        return compressed, orig_size
    except (TypeError, IndexError, KeyError):
        raise ValueError("Invalid entry")
    except InvalidTag:
        raise ValueError("Wrong key")


class LargeBlobs:
    """Implementation of the CTAP2.1 Large Blobs API.

    Getting a largeBlobKey for a credential is done via the LargeBlobKey extension.

    :param ctap: An instance of a CTAP2 object.
    :param pin_uv_protocol: An instance of a PinUvAuthProtocol.
    :param pin_uv_token: A valid PIN/UV Auth Token for the current CTAP session.
    """

    @staticmethod
    def is_supported(info: Info) -> bool:
        return info.options.get("largeBlobs") is True

    def __init__(
        self,
        ctap: Ctap2,
        pin_uv_protocol: PinProtocol | None = None,
        pin_uv_token: bytes | None = None,
    ):
        if not self.is_supported(ctap.info):
            raise ValueError("Authenticator does not support LargeBlobs")

        self.ctap = ctap
        self.max_fragment_length = self.ctap.info.max_msg_size - 64
        self.pin_uv = (
            _PinUv(pin_uv_protocol, pin_uv_token)
            if pin_uv_protocol and pin_uv_token
            else None
        )

    def read_blob_array(self) -> Sequence[Mapping[int, Any]]:
        """Gets the entire contents of the Large Blobs array.

        :return: The CBOR decoded list of Large Blobs.
        """
        with _get_blob_lock(self.ctap.device):
            return self._read_blob_array()

    def _read_blob_array(self) -> Sequence[Mapping[int, Any]]:
        # Reads the full array and verifies its checksum. A checksum mismatch
        # results in an empty list, as the authenticator is expected to reject
        # writes of invalid arrays itself.
        offset = 0
        buf = b""
        while True:
            fragment = self.ctap.large_blobs(offset, get=self.max_fragment_length)[1]
            buf += fragment
            if len(fragment) < self.max_fragment_length:
                break
            offset += self.max_fragment_length

        data, check = buf[:-16], buf[-16:]
        if check != sha256(data)[:-16]:
            return []
        return cast(Sequence[Mapping[int, Any]], cbor.decode(data))

    def _read_valid_blob_array(self) -> list[Mapping[int, Any]]:
        """Reads the entire array and raises ValueError if it is corrupt.

        Unlike :meth:`read_blob_array`, a failed checksum or CBOR decode is
        treated as a validation error instead of an empty array, so callers
        performing conditional updates never overwrite a table they could not
        fully read.
        """
        offset = 0
        buf = b""
        while True:
            fragment = self.ctap.large_blobs(offset, get=self.max_fragment_length)[1]
            buf += fragment
            if len(fragment) < self.max_fragment_length:
                break
            offset += self.max_fragment_length

        if len(buf) < 16:
            raise ValueError("Invalid large blob array: truncated checksum")

        data, check = buf[:-16], buf[-16:]
        if check != sha256(data)[:16]:
            raise ValueError("Invalid large blob array: checksum mismatch")

        try:
            blob_array = cbor.decode(data)
        except Exception as e:
            raise ValueError("Invalid large blob array: CBOR decode failed") from e

        if not isinstance(blob_array, list):
            raise ValueError("Invalid large blob array: expected a list")
        return cast(list[Mapping[int, Any]], blob_array)

    def write_blob_array(self, blob_array: Sequence[Mapping[int, Any]]) -> None:
        """Writes the entire Large Blobs array.

        :param blob_array: A list to write to the Authenticator.
        """
        with _get_blob_lock(self.ctap.device):
            self._write_blob_array(blob_array)

    def _write_blob_array(self, blob_array: Sequence[Mapping[int, Any]]) -> None:
        if not isinstance(blob_array, list):
            raise TypeError("large-blob array must be a list")

        data = cbor.encode(blob_array)
        data += sha256(data)[:16]
        offset = 0
        size = len(data)

        while offset < size:
            ln = min(size - offset, self.max_fragment_length)
            _set = data[offset : offset + ln]

            if self.pin_uv:
                msg = (
                    b"\xff" * 32
                    + b"\x0c\x00"
                    + struct.pack("<I", offset)
                    + sha256(_set)
                )
                pin_uv_protocol = self.pin_uv.protocol.VERSION
                pin_uv_param = self.pin_uv.protocol.authenticate(self.pin_uv.token, msg)
            else:
                pin_uv_param = None
                pin_uv_protocol = None

            self.ctap.large_blobs(
                offset,
                set=_set,
                length=size if offset == 0 else None,
                pin_uv_protocol=pin_uv_protocol,
                pin_uv_param=pin_uv_param,
            )

            offset += ln

    def get_blob(self, large_blob_key: bytes) -> bytes | None:
        """Gets the Large Blob stored for a single credential.

        :param large_blob_key: The largeBlobKey for the credential, or None.
        :returns: The decrypted and deflated value stored for the credential.
        """
        with _get_blob_lock(self.ctap.device):
            for entry in self._read_blob_array():
                try:
                    compressed, orig_size = _lb_unpack(large_blob_key, entry)
                    decompressed = _decompress(compressed)
                    if len(decompressed) == orig_size:
                        return decompressed
                except (ValueError, zlib.error):
                    continue
            return None

    def put_blob(self, large_blob_key: bytes, data: bytes | None) -> None:
        """Stores a Large Blob for a single credential.

        Any existing entries for the same credential will be replaced.

        :param large_blob_key: The largeBlobKey for the credential.
        :param data: The data to compress, encrypt and store.
        """
        with _get_blob_lock(self.ctap.device):
            modified = data is not None
            entries = []

            for entry in self._read_blob_array():
                try:
                    _lb_unpack(large_blob_key, entry)
                    modified = True
                except ValueError:
                    entries.append(entry)

            if data is not None:
                entries.append(_lb_pack(large_blob_key, data))

            if modified:
                self._write_blob_array(entries)

    def delete_blob(self, large_blob_key: bytes) -> None:
        """Deletes any Large Blob(s) stored for a single credential.

        :param large_blob_key: The largeBlobKey for the credential.
        """
        self.put_blob(large_blob_key, None)

    def compare_and_set(
        self,
        key: bytes,
        expected: bytes | None,
        value: bytes | None,
    ) -> bool:
        """Conditionally updates the blob for a single credential.

        Reads the current plaintext value for ``key`` from the latest Large
        Blobs array and compares it with ``expected``:

        * ``expected`` being ``None`` means the key must currently be absent.
        * Any ``bytes`` value, including ``b""`` (empty data), must equal the
          current plaintext exactly.

        If the comparison fails, this returns ``False`` and no write command is
        sent to the Authenticator. If it succeeds, only the entry (or entries)
        belonging to ``key`` are replaced: ``value`` of ``None`` deletes the
        key, while any ``bytes`` value (including ``b""``) is stored. All
        other entries are preserved unchanged and the complete array is
        committed before this returns ``True``.

        The read-compare-write sequence is atomic with respect to the other
        :class:`LargeBlobs` operations targeting the same device object in
        this process. Write errors are propagated to the caller and are not
        retried; the next call observes the Authenticator's actual contents.

        :param key: The 32-byte largeBlobKey for the credential.
        :param expected: The expected current plaintext, or ``None`` if the
            key is expected to be missing.
        :param value: The new plaintext to store, or ``None`` to delete the
            key. Empty ``bytes`` is stored as empty data.
        :return: ``True`` if the condition matched and the update was
            committed, ``False`` if the current value did not match.
        :raises ValueError: If any argument is invalid or the stored blob
            array fails validation (bad checksum or CBOR).
        """
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("large_blob_key must be exactly 32 bytes")
        if expected is not None and not isinstance(expected, bytes):
            raise ValueError("expected must be bytes or None")
        if value is not None and not isinstance(value, bytes):
            raise ValueError("value must be bytes or None")

        with _get_blob_lock(self.ctap.device):
            blob_array = self._read_valid_blob_array()

            current: bytes | None = None
            found = False
            for entry in blob_array:
                try:
                    compressed, orig_size = _lb_unpack(key, entry)
                    decompressed = _decompress(compressed)
                except (ValueError, zlib.error):
                    continue
                if len(decompressed) == orig_size:
                    current = decompressed
                    found = True
                    break

            if expected is None:
                matches = not found
            else:
                matches = found and current == expected

            if not matches:
                return False

            # Replace every entry encrypted with this key, mirroring
            # put_blob(), while keeping all other entries as-is.
            entries = []
            key_present = False
            for entry in blob_array:
                try:
                    _lb_unpack(key, entry)
                    key_present = True
                except ValueError:
                    entries.append(entry)

            if value is not None:
                entries.append(_lb_pack(key, value))
            elif not key_present:
                # Expected absence was confirmed and deletion was requested for
                # an already absent key: there is nothing to commit.
                return True

            self._write_blob_array(entries)
            return True
