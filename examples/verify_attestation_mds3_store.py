# Copyright (c) 2026 Yubico AB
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

"""
This example shows how to run a service that keeps an up-to-date FIDO MDS3
trust list in a persistent local store.

The store is opened with ``MdsAttestationVerifier.from_store`` and survives
restarts. A separate update loop (or an on-demand call) publishes freshly
downloaded MDS3 blobs with ``publish_blob``; the same verifier instance is
passed to ``Fido2Server`` and picks up new versions without restarting.

Usage:

    python verify_attestation_mds3_store.py <store-dir> <blob.jwt> [blob2.jwt ...]

Each blob file is published in turn. Blobs that are older than the current
version, reuse the current version number with different bytes, or fail
signature/chain validation are rejected with ValueError and do not affect the
current trust list.
"""

import sys
from base64 import b64decode

from exampleutils import get_client

from fido2.attestation import UntrustedAttestation
from fido2.mds3 import MdsAttestationVerifier
from fido2.server import Fido2Server

# Root CA used to sign the MDS3 blob (GlobalSign Root CA - R3).
TRUST_ROOT = b64decode(
    """
MIIDXzCCAkegAwIBAgILBAAAAAABIVhTCKIwDQYJKoZIhvcNAQELBQAwTDEgMB4G
A1UECxMXR2xvYmFsU2lnbiBSb290IENBIC0gUjMxEzARBgNVBAoTCkdsb2JhbFNp
Z24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMDkwMzE4MTAwMDAwWhcNMjkwMzE4
MTAwMDAwWjBMMSAwHgYDVQQLExdHbG9iYWxTaWduIFJvb3QgQ0EgLSBSMzETMBEG
A1UEChMKR2xvYmFsU2lnbjETMBEGA1UEAxMKR2xvYmFsU2lnbjCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBAMwldpB5BngiFvXAg7aEyiie/QV2EcWtiHL8
RgJDx7KKnQRfJMsuS+FggkbhUqsMgUdwbN1k0ev1LKMPgj0MK66X17YUhhB5uzsT
gHeMCOFJ0mpiLx9e+pZo34knlTifBtc+ycsmWQ1z3rDI6SYOgxXG71uL0gRgykmm
KPZpO/bLyCiR5Z2KYVc3rHQU3HTgOu5yLy6c+9C7v/U9AOEGM+iCK65TpjoWc4zd
QQ4gOsC0p6Hpsk+QLjJg6VfLuQSSaGjlOCZgdbKfd/+RFO+uIEn8rUAVSNECMWEZ
XriX7613t2Saer9fwRPvm2L7DWzgVGkWqQPabumDk3F2xmmFghcCAwEAAaNCMEAw
DgYDVR0PAQH/BAQDAgEGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFI/wS3+o
LkUkrk1Q+mOai97i3Ru8MA0GCSqGSIb3DQEBCwUAA4IBAQBLQNvAUKr+yAzv95ZU
RUm7lgAJQayzE4aGKAczymvmdLm6AC2upArT9fHxD4q/c2dKg8dEe3jgr25sbwMp
jjM5RcOO5LlXbKr8EpbsU8Yt5CRsuZRj+9xTaGdWPoO4zzUhw8lo/s7awlOqzJCK
6fBdRoyV3XpYKBovHd7NADdBj+1EbddTKJd+82cEHhXXipa0095MJ6RMG3NzdvQX
mcIfeg7jLQitChws/zyrVQ4PkX4268NXSb7hLi18YIvDQVETI53O9zJrlAGomecs
Mx86OyXShkDOOyyGeMlhLxS67ttVb9+E7gUJTb0o2HLO02JQZR7rkpeDMdmztcpH
WD9f"""
)


def publish_blobs(mds: MdsAttestationVerifier, blob_paths: list[str]) -> None:
    """Publish downloaded MDS3 blobs, reporting the version transitions."""
    for path in blob_paths:
        with open(path, "rb") as f:
            blob = f.read()
        try:
            updated = mds.publish_blob(blob)
        except ValueError as e:
            # Bad signature/chain, invalid 'no', older version, or same version
            # with different bytes: the current list is left untouched.
            print(f"Rejected {path}: {e}")
            continue
        if updated:
            print(f"Published {path} as MDS3 version {mds.blob_number}")
        else:
            print(f"{path} is already the current version ({mds.blob_number})")


def main() -> None:
    if len(sys.argv) < 3:
        print(
            "USAGE: python verify_attestation_mds3_store.py "
            "<store-dir> <blob.jwt> [blob2.jwt ...]"
        )
        print(
            "Download MDS3 blobs from https://fidoalliance.org/metadata/ "
            "and pass them as arguments. The store directory is created on "
            "first use and reused on subsequent runs."
        )
        sys.exit(1)

    store_path = sys.argv[1]
    blob_paths = sys.argv[2:]

    # Create or reopen the local trust-list store. The root must be the exact
    # same DER bytes on every run; None or a different root raises ValueError.
    mds = MdsAttestationVerifier.from_store(store_path, TRUST_ROOT)
    print(f"Opened store {store_path} at version {mds.blob_number}")

    # In a service this function is called by a periodic updater (or right
    # after downloading a blob). It is safe to call from another thread or
    # process: publishing is locked and never regresses the stored version.
    publish_blobs(mds, blob_paths)
    print(f"Current MDS3 version: {mds.blob_number}")

    # The same verifier is used as the server callback. Registration checks
    # attestation against the newest complete published version; a publish
    # happening during verification never mixes versions.
    server = Fido2Server(
        {"id": "example.com", "name": "Example RP"},
        attestation="direct",
        verify_attestation=mds,
    )

    # Locate a suitable FIDO authenticator and register a credential.
    client, _ = get_client()
    user = {"id": b"user_id", "name": "A. User"}
    create_options, state = server.register_begin(
        user, user_verification="discouraged", authenticator_attachment="cross-platform"
    )
    result = client.make_credential(create_options["publicKey"])

    try:
        server.register_complete(state, result)
        print("Registration completed")
    except UntrustedAttestation:
        print("Authenticator metadata not found / attestation not trusted")
        return

    # Retrieve the metadata entry that was used for the verification.
    response = result.response
    entry = mds.find_entry(
        response.attestation_object, response.client_data.hash
    )
    if entry is not None and entry.metadata_statement is not None:
        print("Authenticator description:", entry.metadata_statement.description)


if __name__ == "__main__":
    main()
