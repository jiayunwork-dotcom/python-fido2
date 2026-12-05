# Copyright (c) 2026 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or without
#   modification, are permitted provided that the following conditions
#   are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above copyright
#       notice, this list of conditions and the following disclaimer in
#       the documentation and/or other materials provided with the
#       distribution.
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

import threading
from collections.abc import Mapping
from typing import Any, cast

import pytest

from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import LargeBlobs, _get_blob_lock
from fido2.hid import CAPABILITY
from fido2.utils import sha256

KEY1 = bytes(range(32))
KEY2 = bytes(range(32, 64))
AAGUID = b"\xf8\xa0\x11\xf3\x8c\x0a\x4d\x15\x80\x06\x17\x11\xf9\xed\xc7\xd0"


def _empty_array_payload() -> bytes:
    data = cbor.encode([])
    return data + sha256(data)[:16]


class FakeLargeBlobDevice(CtapDevice):
    """In-memory CTAP2 device implementing getInfo and largeBlobs.

    The stored blob array is the raw CBOR array plus its 16 byte checksum,
    exactly as written by LargeBlobs.write_blob_array.
    """

    def __init__(self, *, supported: bool = True, max_msg_size: int = 1200):
        self.capabilities_value = CAPABILITY.CBOR
        self.max_msg_size = max_msg_size
        self.supported = supported
        self.payload = _empty_array_payload()

        self.get_calls = 0
        self.set_calls = 0
        self.fail_next_set = 0

        self._assembly: bytearray | None = None
        self._assembly_length = 0

    @property
    def capabilities(self) -> int:
        return self.capabilities_value

    @classmethod
    def list_devices(cls):
        return iter(())

    def info_map(self) -> dict[int, object]:
        options = {"rk": True, "up": True}
        extensions: list[str] = []
        if self.supported:
            options["largeBlobs"] = True
            extensions.append("largeBlobKey")
        return {
            1: ["FIDO_2_1"],
            2: extensions,
            3: AAGUID,
            4: options,
            5: self.max_msg_size,
            6: [1],
            11: 1024,  # maxLargeBlob
        }

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == 0x10  # CTAPHID.CBOR
        ctap_cmd = data[0]
        payload = cast(
            Mapping[int, Any], cbor.decode(data[1:]) if len(data) > 1 else {}
        )

        response: dict[int, Any]
        if ctap_cmd == 0x04:  # getInfo
            response = self.info_map()
        elif ctap_cmd == 0x0C:  # largeBlobs
            response = self._large_blobs(payload)
        else:
            raise CtapError(CtapError.ERR.INVALID_COMMAND)

        return b"\x00" + cbor.encode(response)

    def _large_blobs(self, payload: Mapping[int, Any]) -> dict[int, bytes]:
        get_length = payload.get(1)
        chunk = payload.get(2)
        offset = payload.get(3, 0)
        length = payload.get(4)

        if get_length is not None:
            self.get_calls += 1
            return {1: self.payload[offset : offset + get_length]}

        if chunk is not None:
            self.set_calls += 1
            if self.fail_next_set:
                self.fail_next_set -= 1
                raise CtapError(CtapError.ERR.OTHER)

            if length is not None and offset == 0:
                self._assembly = bytearray(length)
                self._assembly_length = length

            assert self._assembly is not None
            self._assembly[offset : offset + len(chunk)] = chunk

            if offset + len(chunk) >= self._assembly_length:
                self.payload = bytes(self._assembly[: self._assembly_length])
                self._assembly = None
            return {}

        return {}


@pytest.fixture
def device() -> FakeLargeBlobDevice:
    return FakeLargeBlobDevice()


@pytest.fixture
def ctap(device: FakeLargeBlobDevice) -> Ctap2:
    return Ctap2(device)


@pytest.fixture
def lb(ctap: Ctap2) -> LargeBlobs:
    return LargeBlobs(ctap)


def test_compare_and_set_requires_valid_arguments(lb: LargeBlobs):
    with pytest.raises(ValueError):
        lb.compare_and_set(b"too-short", None, b"x")
    with pytest.raises(ValueError):
        lb.compare_and_set("x" * 32, None, b"x")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        lb.compare_and_set(None, None, b"x")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        lb.compare_and_set(KEY1, "not-bytes", None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        lb.compare_and_set(KEY1, 123, None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        lb.compare_and_set(KEY1, None, ["x"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        lb.compare_and_set(KEY1, None, 123)  # type: ignore[arg-type]


def test_compare_and_set_create_update_and_delete(lb: LargeBlobs):
    assert lb.get_blob(KEY1) is None

    # expected=None requires absence: creates the entry
    assert lb.compare_and_set(KEY1, None, b"original") is True
    assert lb.get_blob(KEY1) == b"original"
    assert len(lb.read_blob_array()) == 1

    # Matching expected updates only this key
    assert lb.compare_and_set(KEY1, b"original", b"restored") is True
    assert lb.get_blob(KEY1) == b"restored"

    # Matching expected=None fails once the key exists
    assert lb.compare_and_set(KEY1, None, b"again") is False
    assert lb.get_blob(KEY1) == b"restored"

    # expected=None + value=None on an absent key is a successful no-op
    assert lb.compare_and_set(KEY2, None, None) is True
    assert lb.get_blob(KEY2) is None

    # expected=current + value=None deletes the key
    assert lb.compare_and_set(KEY1, b"restored", None) is True
    assert lb.get_blob(KEY1) is None
    assert lb.read_blob_array() == []


def test_compare_and_set_mismatch_sends_no_write(
    lb: LargeBlobs, device: FakeLargeBlobDevice
):
    lb.put_blob(KEY1, b"on-device")
    sets_before = device.set_calls

    assert lb.compare_and_set(KEY1, b"not-the-value", b"new") is False

    assert device.set_calls == sets_before
    assert lb.get_blob(KEY1) == b"on-device"


def test_compare_and_set_preserves_other_entries(lb: LargeBlobs):
    lb.put_blob(KEY1, b"first")
    lb.put_blob(KEY2, b"second")

    assert lb.compare_and_set(KEY1, b"first", b"first-updated") is True

    assert lb.get_blob(KEY1) == b"first-updated"
    assert lb.get_blob(KEY2) == b"second"
    assert len(lb.read_blob_array()) == 2

    # Deleting KEY1 leaves KEY2 untouched
    assert lb.compare_and_set(KEY1, b"first-updated", None) is True
    assert lb.get_blob(KEY1) is None
    assert lb.get_blob(KEY2) == b"second"
    assert len(lb.read_blob_array()) == 1


def test_compare_and_set_empty_bytes_are_data(lb: LargeBlobs):
    # Empty bytes are a real stored value, distinct from a missing key.
    assert lb.compare_and_set(KEY1, None, b"") is True
    assert lb.get_blob(KEY1) == b""

    assert lb.compare_and_set(KEY1, None, b"x") is False
    assert lb.get_blob(KEY1) == b""

    assert lb.compare_and_set(KEY1, b"", b"non-empty") is True
    assert lb.get_blob(KEY1) == b"non-empty"

    assert lb.compare_and_set(KEY1, b"non-empty", b"") is True
    assert lb.get_blob(KEY1) == b""

    assert lb.compare_and_set(KEY1, b"", None) is True
    assert lb.get_blob(KEY1) is None


def test_compare_and_set_rejects_corrupt_table(
    lb: LargeBlobs, device: FakeLargeBlobDevice
):
    lb.put_blob(KEY1, b"data")

    # Corrupt the checksum byte of the stored array
    device.payload = device.payload[:-1] + bytes([device.payload[-1] ^ 0xFF])

    with pytest.raises(ValueError, match="checksum"):
        lb.compare_and_set(KEY1, b"data", b"new")


def test_compare_and_set_propagates_write_error_without_retry(
    lb: LargeBlobs, device: FakeLargeBlobDevice
):
    lb.put_blob(KEY1, b"original")

    device.fail_next_set = 1
    with pytest.raises(CtapError):
        lb.compare_and_set(KEY1, b"original", b"updated")

    # The single failing write was attempted exactly once (no automatic retry)
    assert device.fail_next_set == 0
    # The device still holds the previous committed value
    assert lb.get_blob(KEY1) == b"original"

    # A subsequent call reads the actual device state and can succeed
    assert lb.compare_and_set(KEY1, b"original", b"updated") is True
    assert lb.get_blob(KEY1) == b"updated"


def test_lock_is_shared_by_ctap2_instances_for_same_device(device: FakeLargeBlobDevice):
    ctap_a = Ctap2(device)
    ctap_b = Ctap2(device)

    assert _get_blob_lock(ctap_a.device) is _get_blob_lock(ctap_b.device)
    assert _get_blob_lock(LargeBlobs(ctap_a).ctap.device) is _get_blob_lock(
        LargeBlobs(ctap_b).ctap.device
    )

    # Different device objects get different locks
    other = FakeLargeBlobDevice()
    assert _get_blob_lock(Ctap2(other).device) is not _get_blob_lock(device)


def test_concurrent_compare_and_set_is_serialized(device: FakeLargeBlobDevice):
    lb_a = LargeBlobs(Ctap2(device))
    lb_b = LargeBlobs(Ctap2(device))

    results: list[tuple[int, bool]] = []
    barrier = threading.Barrier(8)

    def create(i: int) -> None:
        barrier.wait()
        results.append((i, lb_a.compare_and_set(KEY1, None, f"v{i}".encode())))

    threads = [threading.Thread(target=create, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    wins = [i for i, ok in results if ok]
    assert len(wins) == 1
    assert lb_b.get_blob(KEY1) in [f"v{i}".encode() for i in range(8)]
    assert len(lb_a.read_blob_array()) == 1


def test_concurrent_mixed_operations_keep_all_entries(device: FakeLargeBlobDevice):
    def worker(i: int) -> None:
        worker_lb = LargeBlobs(Ctap2(device))
        worker_lb.put_blob(bytes([i]) * 32, f"worker-{i}".encode())
        worker_lb.put_blob(KEY2, f"shared-{i}".encode())

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    lb = LargeBlobs(Ctap2(device))
    for i in range(12):
        assert lb.get_blob(bytes([i]) * 32) == f"worker-{i}".encode()
    assert lb.get_blob(KEY2) in [f"shared-{i}".encode() for i in range(12)]

    # The committed table must still be a valid checksummed CBOR array
    array = lb.read_blob_array()
    assert isinstance(array, list)
    assert len(array) == 13  # 12 per-worker keys plus the shared key
