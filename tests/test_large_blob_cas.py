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
import time
from collections.abc import Mapping
from typing import Any, cast

import pytest

from fido2 import cbor
from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import LargeBlobs
from fido2.hid import CAPABILITY
from fido2.utils import sha256, websafe_encode
from fido2.webauthn import PublicKeyCredentialRequestOptions

RP_ID = "example.com"
ORIGIN = "https://example.com"
KEY1 = bytes(range(32))
KEY2 = bytes(range(32, 64))
CRED_ID = b"\x01" * 32
OTHER_CRED_ID = b"\x02" * 32
AAGUID = b"\xf8\xa0\x11\xf3\x8c\x0a\x4d\x15\x80\x06\x17\x11\xf9\xed\xc7\xd0"
# Minimal valid authenticator data: rpIdHash, flags=UP, counter.
AUTH_DATA = bytes.fromhex(
    "0021F5FC0B85CD22E60623BCD7D1CA48948909249B4776EB515154E57B66AE12010000001d"
)
SIGNATURE = b"\x30\x44" + b"\x00" * 70

COLLECTOR = DefaultClientDataCollector(ORIGIN)


def _empty_array_payload() -> bytes:
    data = cbor.encode([])
    return data + sha256(data)[:16]


class FakeCtapDevice(CtapDevice):
    """Stateful CTAP2 fake covering getInfo, getAssertion and largeBlobs."""

    def __init__(
        self,
        *,
        large_blobs_supported: bool = True,
        lb_key: bytes | None = KEY1,
        two_assertions: bool = False,
        delay: float = 0.0,
    ):
        self.capabilities_value = CAPABILITY.CBOR
        self.large_blobs_supported = large_blobs_supported
        self.lb_key = lb_key
        self.two_assertions = two_assertions
        self.delay = delay

        self.payload = _empty_array_payload()
        self.set_calls = 0
        self.get_assertion_extensions: list[Mapping[str, Any]] = []

        self._assembly: bytearray | None = None
        self._assembly_length = 0

    @property
    def capabilities(self) -> int:
        return self.capabilities_value

    @classmethod
    def list_devices(cls):
        return iter(())

    def _info(self) -> dict[int, Any]:
        options = {"rk": True, "up": True}
        extensions: list[str] = []
        if self.large_blobs_supported:
            options["largeBlobs"] = True
            extensions.append("largeBlobKey")
        return {
            1: ["FIDO_2_1"],
            2: extensions,
            3: AAGUID,
            4: options,
            5: 1200,
            6: [1],
            11: 1024,
        }

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == 0x10  # CTAPHID.CBOR
        ctap_cmd = data[0]
        payload = cast(
            Mapping[int, Any], cbor.decode(data[1:]) if len(data) > 1 else {}
        )

        if ctap_cmd == 0x04:  # getInfo
            response: dict[int, Any] = self._info()
        elif ctap_cmd == 0x02:  # getAssertion
            self.get_assertion_extensions.append(payload.get(4) or {})
            response = self._assertion_response(self.lb_key, CRED_ID, with_count=False)
            if self.two_assertions:
                response[5] = 2  # numberOfCredentials
        elif ctap_cmd == 0x08:  # getNextAssertion
            response = self._assertion_response(KEY2, OTHER_CRED_ID, with_count=False)
        elif ctap_cmd == 0x0C:  # largeBlobs
            if self.delay:
                time.sleep(self.delay)
            response = self._large_blobs(payload)
        else:
            raise CtapError(CtapError.ERR.INVALID_COMMAND)

        return b"\x00" + cbor.encode(response)

    def _assertion_response(
        self, lb_key: bytes | None, cred_id: bytes, *, with_count: bool
    ) -> dict[int, Any]:
        response: dict[int, Any] = {
            1: {"type": "public-key", "id": cred_id},
            2: AUTH_DATA,
            3: SIGNATURE,
        }
        if lb_key is not None:
            response[7] = lb_key
        if with_count:
            response[5] = 1
        return response

    def _large_blobs(self, payload: Mapping[int, Any]) -> dict[int, Any]:
        get_length = payload.get(1)
        chunk = payload.get(2)
        offset = payload.get(3, 0)
        length = payload.get(4)

        if get_length is not None:
            return {1: self.payload[offset : offset + get_length]}

        if chunk is not None:
            self.set_calls += 1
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


def make_client(device: FakeCtapDevice) -> Fido2Client:
    return Fido2Client(device, COLLECTOR)


def request_options(
    extensions: Mapping[str, Any],
) -> PublicKeyCredentialRequestOptions:
    return PublicKeyCredentialRequestOptions.from_dict(
        {
            "challenge": b"challenge-value",
            "rpId": RP_ID,
            "allowCredentials": [{"type": "public-key", "id": CRED_ID}],
            "userVerification": "discouraged",
            "extensions": dict(extensions),
        }
    )


def cas_extension(expected: bytes | None, value: bytes | None) -> dict[str, Any]:
    return {
        "compareAndSet": {
            "expected": None if expected is None else websafe_encode(expected),
            "value": None if value is None else websafe_encode(value),
        }
    }


def seed_blob(device: FakeCtapDevice, key: bytes, data: bytes) -> None:
    LargeBlobs(Ctap2(device)).put_blob(key, data)


def test_client_compare_and_set_success():
    device = FakeCtapDevice()
    seed_blob(device, KEY1, b"original-recovery")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"original-recovery", b"restored")})
    )
    result = selection.get_response(0)

    outputs = result.client_extension_results
    assert outputs["largeBlob"]["written"] is True
    assert outputs.large_blob.written is True
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"restored"

    # The largeBlobKey extension input was requested from the authenticator
    assert device.get_assertion_extensions[-1].get("largeBlobKey") is True


def test_client_compare_and_set_mismatch_returns_false_without_write():
    device = FakeCtapDevice()
    seed_blob(device, KEY1, b"on-device")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"unexpected", b"new")})
    )
    sets_before = device.set_calls
    result = selection.get_response(0)

    assert result.client_extension_results["largeBlob"]["written"] is False
    assert device.set_calls == sets_before
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"on-device"


@pytest.mark.parametrize(
    "large_blob",
    [
        {"compareAndSet": {}},
        {"compareAndSet": {"value": websafe_encode(b"x")}},  # missing expected
        {"compareAndSet": {"expected": websafe_encode(b"x")}},  # missing value
        {"compareAndSet": {"expected": "!!!", "value": None}},
        {"compareAndSet": {"expected": "AA==", "value": None}},  # padded
        {"compareAndSet": {"expected": "A", "value": None}},  # bad length
        {"compareAndSet": {"expected": 123, "value": None}},
        {"compareAndSet": {"expected": None, "value": [1]}},
        {"compareAndSet": "not-an-object"},
        {
            "compareAndSet": {"expected": None, "value": None},
            "read": True,
        },
        {
            "compareAndSet": {"expected": None, "value": None},
            "write": websafe_encode(b"x"),
        },
        {
            "compareAndSet": {"expected": None, "value": None},
            "support": "required",
        },
    ],
)
def test_client_compare_and_set_invalid_parameters_bad_request(large_blob):
    client = make_client(FakeCtapDevice())
    with pytest.raises(ClientError) as exc_info:
        client.get_assertion(request_options({"largeBlob": large_blob}))
    assert exc_info.value.code == ClientError.ERR.BAD_REQUEST


def test_client_large_blob_not_mapping_bad_request():
    client = make_client(FakeCtapDevice())
    with pytest.raises(ClientError) as exc_info:
        client.get_assertion(request_options({"largeBlob": "not-an-object"}))
    assert exc_info.value.code == ClientError.ERR.BAD_REQUEST


def test_client_compare_and_set_empty_base64_is_empty_bytes():
    device = FakeCtapDevice()
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(None, b"")})
    )
    result = selection.get_response(0)

    assert result.client_extension_results["largeBlob"]["written"] is True
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b""


def test_client_compare_and_set_unsupported_device_raises_value_error():
    device = FakeCtapDevice(large_blobs_supported=False)
    client = make_client(device)

    # The existing support check keeps raising ValueError, not ClientError
    with pytest.raises(ValueError, match="large blob"):
        client.get_assertion(request_options({"largeBlob": cas_extension(None, b"x")}))

    # Legacy read on an unsupported device behaves the same
    with pytest.raises(ValueError, match="large blob"):
        client.get_assertion(request_options({"largeBlob": {"read": True}}))


def test_client_compare_and_set_missing_key_configuration_unsupported():
    device = FakeCtapDevice(lb_key=None)
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(None, b"x")})
    )
    with pytest.raises(ClientError) as exc_info:
        selection.get_response(0)
    assert exc_info.value.code == ClientError.ERR.CONFIGURATION_UNSUPPORTED


def test_selection_allows_only_one_index():
    device = FakeCtapDevice(two_assertions=True)
    seed_blob(device, KEY1, b"orig")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"orig", b"new")})
    )

    result0 = selection.get_response(0)
    assert result0.client_extension_results["largeBlob"]["written"] is True

    # Selecting another index after the selection has started is rejected
    with pytest.raises(ValueError):
        selection.get_response(1)

    # Repeated calls for the selected index share the first result
    assert selection.get_response(0) is result0


def test_selection_repeated_get_response_runs_cas_once():
    device = FakeCtapDevice()
    seed_blob(device, KEY1, b"orig")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"orig", b"new")})
    )
    first = selection.get_response(0)
    sets_after_first = device.set_calls

    second = selection.get_response(0)
    third = selection.get_response(0)

    assert second is first
    assert third is first
    assert device.set_calls == sets_after_first


def test_selection_repeat_does_not_rewrite_after_external_restore():
    device = FakeCtapDevice()
    seed_blob(device, KEY1, b"orig")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"orig", b"new")})
    )
    result = selection.get_response(0)
    assert result.client_extension_results["largeBlob"]["written"] is True
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"new"

    # Another actor restores the original value on the device
    seed_blob(device, KEY1, b"orig")
    sets_after_restore = device.set_calls

    # The cached selection must not execute the CAS (and its write) again
    assert selection.get_response(0) is result
    assert device.set_calls == sets_after_restore
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"orig"


def test_selection_concurrent_same_index_shares_first_result():
    device = FakeCtapDevice(delay=0.02)
    seed_blob(device, KEY1, b"conc-orig")
    client = make_client(device)

    selection = client.get_assertion(
        request_options({"largeBlob": cas_extension(b"conc-orig", b"conc-new")})
    )

    results: list[Any] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(6)
    sets_before = device.set_calls

    def worker() -> None:
        barrier.wait()
        try:
            results.append(selection.get_response(0))
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert len(results) == 6
    assert all(r is results[0] for r in results)
    # The CAS write happens exactly once despite six concurrent callers
    assert device.set_calls - sets_before == 1
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"conc-new"


def test_legacy_large_blob_read_and_write_still_work():
    device = FakeCtapDevice()
    seed_blob(device, KEY1, b"legacy-blob")
    client = make_client(device)

    read_selection = client.get_assertion(
        request_options({"largeBlob": {"read": True}})
    )
    read_result = read_selection.get_response(0)
    assert read_result.client_extension_results["largeBlob"]["blob"] == websafe_encode(
        b"legacy-blob"
    )

    write_selection = client.get_assertion(
        request_options({"largeBlob": {"write": websafe_encode(b"legacy-write")}})
    )
    write_result = write_selection.get_response(0)
    assert write_result.client_extension_results["largeBlob"]["written"] is True
    assert LargeBlobs(Ctap2(device)).get_blob(KEY1) == b"legacy-write"

    # The legacy mutually-exclusive parameter check keeps raising ValueError
    with pytest.raises(ValueError):
        client.get_assertion(
            request_options(
                {"largeBlob": {"read": True, "write": websafe_encode(b"x")}}
            )
        )
