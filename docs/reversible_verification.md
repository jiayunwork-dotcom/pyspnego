# Reversible NTLM verification

## Summary

NTLM protects each wrapped message with a signature over the ciphertext. With
Extended Session Security (ESS) the signature is also MAC'd through the same
RC4 keystream that decrypts the message, so receiving a single corrupted
message consumes the receive keystream and sequence number. Every later
message from the peer is then rejected as well, even when it is the original
message resent unchanged.

`NegotiateOptions.ntlm_reversible_verification` makes the receive step of the
pure Python NTLM context transactional. A message that fails its integrity
check is rejected, the receive keystream and sequence number are rolled back,
and the sender can retry the original message successfully. The default
behaviour is unchanged.

```python
import spnego

options = (
    spnego.NegotiateOptions.use_ntlm
    | spnego.NegotiateOptions.ntlm_reversible_verification
)
client = spnego.client("DOMAIN\\User", "Password", protocol="ntlm", options=options)
server = spnego.server(protocol="ntlm", options=options)

server.step(client.step(server.step(client.step())))

wrapped = client.wrap(b"message")

corrupted = bytearray(wrapped.data)
corrupted[-1] ^= 0x01
try:
    server.unwrap(bytes(corrupted))  # raises BadMICError
except spnego.exceptions.BadMICError:
    pass

# The unchanged message is still accepted.
assert server.unwrap(wrapped.data).data == b"message"
```

## Requirements

* Only the pure Python NTLM context supports this. The flag forces
  `NTLMProxy` for `protocol='ntlm'` and the Python SPNEGO fallback for
  `protocol='negotiate'`. Using it with a native provider (SSPI, GSSAPI) or
  with Kerberos raises `FeatureMissingError` rather than silently degrading to
  the fail-closed behaviour.
* ESS must be negotiated. Without ESS the receive path has no per direction
  keystream to rewind, so the context stays fail-closed even when the option is
  set.
* Only the receive direction rolls back. The send keystream and sequence
  number are never touched by a receive failure, so the bytes this side sends
  are identical to a context that never saw the failure.

## How it works

The receive state is the incoming RC4 keystream position and the incoming
sequence number. The cryptography `CipherContext` used for the fast path cannot
be copied or serialized, and rebuilding an RC4 keystream from the start would
make the cost of a recovery grow with everything received so far. The
reversible mode instead uses a small pure Python RC4 handle for the incoming
direction only. Its state is the 256 byte RC4 permutation plus the two index
values, so a snapshot and a restore are both constant size and constant work
regardless of the session length. The snapshot is taken before any ciphertext
is decrypted and restored if verification fails, which makes the whole receive
step atomic across `unwrap`, `unwrap_iov`, `unwrap_winrm`, and `verify`.

The outgoing direction keeps using the faster cryptography backed handle, so
normal successful traffic is not slowed down by the rollback support.

### Trade offs

* The incoming direction is slower while the option is enabled because it uses
  the pure Python RC4 handle rather than the cryptography backend.
* Nothing from history is stored or replayed. The persistent state is a fixed
  ~258 bytes per context and the extra work for a failed message is bounded by
  the size of that one message, not the session history.
* The option is opt in. It does not change the default behaviour, the bytes
  produced for outgoing messages, or the error raised on a failed check.

A context cannot be recreated from the option to recover a session; recovery
is entirely a rollback of the existing receive state.
