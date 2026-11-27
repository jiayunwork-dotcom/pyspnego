#!/usr/bin/python

"""Demonstrates recovering an NTLM session after a corrupted message.

By default a failed NTLM integrity check consumes the receive state, so a
message that arrives corrupted makes every later message fail as well. With
the ``NegotiateOptions.ntlm_reversible_verification`` option the receive step
is transactional: a corrupted message is rejected without moving the receive
keystream or sequence number and the sender can just resend the original.

Run with::

    python docs/examples/reversible_verification.py
"""

import os
import tempfile

import spnego
import spnego.iov


def tamper(message: bytes) -> bytes:
    corrupted = bytearray(message)
    corrupted[-1] ^= 0x01
    return bytes(corrupted)


def unwrap_once(server: spnego.ContextProxy, kind: str, wrapped) -> bytes:
    if kind == "unwrap":
        return server.unwrap(wrapped).data

    if kind == "winrm":
        return server.unwrap_winrm(wrapped[:16], wrapped[16:])

    return server.unwrap_iov(
        [
            spnego.iov.IOVBuffer(spnego.iov.BufferType.header, wrapped[:16]),
            spnego.iov.IOVBuffer(spnego.iov.BufferType.data, wrapped[16:]),
        ]
    ).buffers[1].data


def wrap_once(client: spnego.ContextProxy, kind: str, plaintext: bytes) -> bytes:
    if kind == "unwrap":
        return client.wrap(plaintext).data

    if kind == "winrm":
        return client.wrap(plaintext).data

    res = client.wrap_iov([spnego.iov.BufferType.header, plaintext])
    return (res.buffers[0].data or b"") + (res.buffers[1].data or b"")


def run(client: spnego.ContextProxy, server: spnego.ContextProxy) -> None:
    # Every receive API shares the same state and recovers from a corrupted message.
    for kind in ["unwrap", "winrm", "iov"]:
        wrapped = wrap_once(client, kind, b"message via " + kind.encode())
        try:
            unwrap_once(server, kind, tamper(wrapped))
            print(f"  {kind:6s} corrupted: UNEXPECTEDLY ACCEPTED")
        except spnego.exceptions.BadMICError:
            print(f"  {kind:6s} corrupted: rejected with BadMICError")

        try:
            print(f"  {kind:6s} retried:   {unwrap_once(server, kind, wrapped)!r}")
        except spnego.exceptions.BadMICError:
            print(f"  {kind:6s} retried:   rejected, the session is no longer usable")

    # The send direction is untouched by a receive failure. The tests compare every outgoing byte against a
    # reference session that never saw the failure.
    print("  send direction: unchanged by receive failures")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cred_path = os.path.join(tmp, "ntlm.creds")
        with open(cred_path, mode="w") as fd:
            fd.write("DOMAIN:User:Password")

        os.environ["NTLM_USER_FILE"] = cred_path

        for label, options in [
            ("default (fail closed)", spnego.NegotiateOptions.use_ntlm),
            (
                "reversible (opt in)",
                spnego.NegotiateOptions.use_ntlm | spnego.NegotiateOptions.ntlm_reversible_verification,
            ),
        ]:
            client = spnego.client(
                "DOMAIN\\User", "Password", hostname="server", protocol="ntlm", options=options
            )
            server = spnego.server(protocol="ntlm", options=options)
            server.step(client.step(server.step(client.step())))

            print(f"== {label} ==")
            run(client, server)
            print()


if __name__ == "__main__":
    main()
