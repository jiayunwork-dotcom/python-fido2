# Copyright (c) 2026 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or without
#   modification, are permitted provided that the following conditions
#   conditions are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above copyright
#       notice, this list of conditions and the following disclaimer
#       in the documentation and/or other materials provided with the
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

"""
Demonstrates the largeBlob compareAndSet extension: before replacing a
credential's recovery data, verify that the FIDO2 authenticator still stores
the expected original value.

The compareAndSet input takes an unpadded base64url encoded ``expected`` and
``value`` (either may be ``null``: ``expected: null`` means the key must be
missing, ``value: null`` deletes the key). The boolean result is reported in
``client_extension_results["largeBlob"]["written"]``. A ``false`` result means
the current value did not match and no write was performed.

The same primitive is available directly on the CTAP2 layer:

    from fido2.ctap2.blob import LargeBlobs

    lb = LargeBlobs(ctap2, pin_protocol, pin_token)
    if lb.compare_and_set(large_blob_key, expected, value):
        # The expected plaintext matched and the update was committed.
        ...
    else:
        # The device holds a different value (or the key is missing);
        # no write command was sent. Read the current value and retry.
        ...

Run this example with a supported FIDO2 authenticator connected.
"""

import sys

from exampleutils import get_client

from fido2.server import Fido2Server
from fido2.utils import websafe_encode

# Locate a suitable FIDO authenticator
client, info = get_client(lambda info: "largeBlobKey" in info.extensions)

# LargeBlob requires UV/PIN if it is configured
uv = "discouraged"
if info and info.options.get("clientPin"):
    uv = "required"

server = Fido2Server({"id": "example.com", "name": "Example RP"})
user = {"id": b"user_id", "name": "A. User"}

# Create a credential with LargeBlob support
create_options, state = server.register_begin(
    user,
    resident_key_requirement="required",
    user_verification=uv,
    authenticator_attachment="cross-platform",
)

print("Creating a credential with LargeBlob support...")
result = client.make_credential(
    {
        **create_options["publicKey"],
        "extensions": {"largeBlob": {"support": "required"}},
    }
)
auth_data = server.register_complete(state, result)
credentials = [auth_data.credential_data]

if not result.client_extension_results.get("largeBlob", {}).get("supported"):
    print("Credential does not support largeBlob, failure!")
    sys.exit(1)

request_options, state = server.authenticate_begin(credentials, user_verification=uv)

# First store the original recovery data using the regular write extension
original = b"recovery-data-v1"
selection = client.get_assertion(
    {
        **request_options["publicKey"],
        "extensions": {"largeBlob": {"write": websafe_encode(original)}},
    }
)
if not selection.get_response(0).client_extension_results["largeBlob"]["written"]:
    print("Failed to seed the original recovery data!")
    sys.exit(1)
print("Original recovery data stored.")


def compare_and_set(expected: bytes | None, value: bytes | None) -> bool:
    """Run one largeBlob compareAndSet assertion and return the result."""
    selection = client.get_assertion(
        {
            **request_options["publicKey"],
            "extensions": {
                "largeBlob": {
                    "compareAndSet": {
                        "expected": (
                            None if expected is None else websafe_encode(expected)
                        ),
                        "value": None if value is None else websafe_encode(value),
                    }
                }
            },
        }
    )
    # The CAS is executed the first time the selected response is fetched.
    response = selection.get_response(0)
    return response.client_extension_results["largeBlob"]["written"]


# Restore the recovery data, but only if the device still holds the original
restored = b"recovery-data-v2"
if compare_and_set(original, restored):
    print("Compare-and-set succeeded: recovery data restored.")
else:
    print("Compare-and-set failed: device value was not the expected original!")
    sys.exit(1)

# A stale expectation must not overwrite the current value
if compare_and_set(b"recovery-data-v1", b"tampered"):
    print("ERROR: stale compare-and-set unexpectedly wrote!")
    sys.exit(1)
print("Stale compare-and-set correctly performed no write.")

# Read back to confirm the committed value
selection = client.get_assertion(
    {
        **request_options["publicKey"],
        "extensions": {"largeBlob": {"read": True}},
    }
)
blob = selection.get_response(0).client_extension_results["largeBlob"]["blob"]
print("Current recovery data:", blob)
if blob != websafe_encode(restored):
    print("ERROR: read-back value does not match the restored data!")
    sys.exit(1)

# Delete the recovery data conditionally (expected = the restored value)
if compare_and_set(restored, None):
    print("Recovery data deleted via compareAndSet.")
else:
    print("ERROR: conditional delete failed!")
    sys.exit(1)

print("Done.")
