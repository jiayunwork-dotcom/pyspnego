# Copyright: (c) 2020, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import re

import pytest

from spnego._ntlm_raw.crypto import (
    RC4Handle,
    compute_response_v1,
    lmowfv1,
    ntowfv1,
    rc4init,
    sealkey,
    signkey,
)
from spnego._ntlm_raw.datagram import DatagramReplayWindow
from spnego._ntlm_raw.messages import NegotiateFlags
from spnego._ntlm_raw.security import seal, seal_datagram, sign, unseal_datagram
from spnego._text import to_bytes
from spnego.exceptions import BadMICError, InvalidTokenError, OperationNotAvailableError

from .._ntlm_raw import (
    TEST_CLIENT_CHALLENGE,
    TEST_NTLMV1_CLIENT_CHALLENGE_FLAGS,
    TEST_NTLMV1_FLAGS,
    TEST_NTLMV2_FLAGS,
    TEST_PASSWD,
    TEST_RANDOM_SESSION_KEY,
    TEST_SERVER_CHALLENGE,
)


def test_seal_ntlmv1():
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/9e2b483e-d185-4feb-aa4f-db6e2c0c49d9
    seal_key = sealkey(TEST_NTLMV1_FLAGS, TEST_RANDOM_SESSION_KEY, usage="initiate")
    seal_handle = rc4init(seal_key)
    sign_key = signkey(TEST_NTLMV1_FLAGS, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    b_data = to_bytes("Plaintext", encoding="utf-16-le")
    actual_msg, actual_signature = seal(TEST_NTLMV1_FLAGS, seal_handle, sign_key, 0, b_data)

    assert actual_msg == b"\x56\xfe\x04\xd8\x61\xf9\x31\x9a\xf0\xd7\x23\x8a\x2e\x3b\x4d\x45\x7f\xb8"

    # The docs example seems to keep the random pad in the signature even though the actual function definition sets
    # that to 0x00000000. Assert the actual working implementation that has been tested against MS servers.
    assert actual_signature == b"\x01\x00\x00\x00\x00\x00\x00\x00\x09\xdc\xd1\xdf\x2e\x45\x9d\x36"


def test_seal_ntlmv1_with_ess():
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/052aef59-b55b-4800-b4a8-e93eca1600d6
    key_exchange_key = compute_response_v1(
        TEST_NTLMV1_CLIENT_CHALLENGE_FLAGS,
        ntowfv1(TEST_PASSWD),
        lmowfv1(TEST_PASSWD),
        TEST_SERVER_CHALLENGE,
        TEST_CLIENT_CHALLENGE,
    )[2]
    seal_key = sealkey(TEST_NTLMV1_CLIENT_CHALLENGE_FLAGS, key_exchange_key, usage="initiate")
    seal_handle = rc4init(seal_key)
    sign_key = signkey(TEST_NTLMV1_CLIENT_CHALLENGE_FLAGS, key_exchange_key, usage="initiate") or b""

    b_data = to_bytes("Plaintext", encoding="utf-16-le")
    actual_msg, actual_signature = seal(TEST_NTLMV1_CLIENT_CHALLENGE_FLAGS, seal_handle, sign_key, 0, b_data)

    assert actual_msg == b"\xa0\x23\x72\xf6\x53\x02\x73\xf3\xaa\x1e\xb9\x01\x90\xce\x52\x00\xc9\x9d"
    assert actual_signature == b"\x01\x00\x00\x00\xff\x2a\xeb\x52\xf6\x81\x79\x3a\x00\x00\x00\x00"


def test_seal_ntlmv2():
    # https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/54973495-20d2-49e8-9925-c399a403ed4a
    flags = (
        NegotiateFlags.seal
        | NegotiateFlags.sign
        | NegotiateFlags.extended_session_security
        | NegotiateFlags.key_exch
        | NegotiateFlags.key_128
    )

    seal_key = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    seal_handle = rc4init(seal_key)
    sign_key = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    b_data = to_bytes("Plaintext", encoding="utf-16-le")
    actual_msg, actual_signature = seal(flags, seal_handle, sign_key, 0, b_data)

    assert actual_msg == b"\x54\xe5\x01\x65\xbf\x19\x36\xdc\x99\x60\x20\xc1\x81\x1b\x0f\x06\xfb\x5f"
    assert actual_signature == b"\x01\x00\x00\x00\x7f\xb3\x8e\xc5\xc5\x5d\x49\x76\x00\x00\x00\x00"


def test_seal_ntlmv2_no_key_exch():
    flags = (
        NegotiateFlags.seal | NegotiateFlags.sign | NegotiateFlags.extended_session_security | NegotiateFlags.key_128
    )

    seal_key = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    seal_handle = rc4init(seal_key)
    sign_key = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    b_data = to_bytes("Plaintext", encoding="utf-16-le")
    actual_msg, actual_signature = seal(flags, seal_handle, sign_key, 0, b_data)

    assert actual_msg == b"\x54\xe5\x01\x65\xbf\x19\x36\xdc\x99\x60\x20\xc1\x81\x1b\x0f\x06\xfb\x5f"
    assert actual_signature == b"\x01\x00\x00\x00\x70\x35\x28\x51\xf2\x56\x43\x09\x00\x00\x00\x00"


def test_sign_with_always_sign():
    actual = sign(NegotiateFlags.always_sign, RC4Handle(b"\x00" * 16), b"", 0, b"data")

    assert actual == b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"


def test_sign_no_integrity():
    expected = "SpnegoError (16): Operation not supported or available, Context: Signing without integrity."

    with pytest.raises(OperationNotAvailableError, match=re.escape(expected)):
        sign(0, RC4Handle(b"\x00" * 16), b"", 0, b"data")


def test_seal_datagram_ntlmv2_matches_fresh_stream_seal():
    # The first datagram with seq 0 must produce the exact same ciphertext and checksum as the MS-NLMP connection
    # oriented test vector, because both start a fresh RC4 stream from the same direction sealing key.
    flags = TEST_NTLMV2_FLAGS
    seal_key = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    sign_key = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    b_data = to_bytes("Plaintext", encoding="utf-16-le")
    actual_msg, actual_signature = seal_datagram(flags, seal_key, sign_key, 0, b_data)

    assert actual_msg == b"\x54\xe5\x01\x65\xbf\x19\x36\xdc\x99\x60\x20\xc1\x81\x1b\x0f\x06\xfb\x5f"
    assert actual_signature == b"\x01\x00\x00\x00\x7f\xb3\x8e\xc5\xc5\x5d\x49\x76\x00\x00\x00\x00"


def test_seal_datagram_independent_streams_and_seq_numbers():
    flags = TEST_NTLMV2_FLAGS
    seal_key = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    sign_key = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    data_a = b"first datagram"
    data_b = b"second datagram"

    msg_a0, sig_a0 = seal_datagram(flags, seal_key, sign_key, 0, data_a)
    # Re-sealing the same data with the same sequence number must be byte identical, proving no state is carried
    # between calls: each datagram gets a fresh keystream.
    msg_a0_again, sig_a0_again = seal_datagram(flags, seal_key, sign_key, 0, data_a)
    assert (msg_a0, sig_a0) == (msg_a0_again, sig_a0_again)

    msg_b1, sig_b1 = seal_datagram(flags, seal_key, sign_key, 1, data_b)

    # Out of order delivery: datagram 1 can be opened before datagram 0.
    plain_b, seq_b = unseal_datagram(flags, seal_key, sign_key, sig_b1, msg_b1)
    assert (plain_b, seq_b) == (data_b, 1)

    plain_a, seq_a = unseal_datagram(flags, seal_key, sign_key, sig_a0, msg_a0)
    assert (plain_a, seq_a) == (data_a, 0)


def test_seal_datagram_direction_keys_are_distinct():
    flags = TEST_NTLMV2_FLAGS
    client_seal = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    server_seal = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="accept")
    client_sign = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""
    server_sign = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="accept") or b""

    assert client_seal != server_seal
    assert client_sign != server_sign

    token, signature = seal_datagram(flags, client_seal, client_sign, 0, b"direction check")

    # The server can open a client sealed datagram with its own incoming (client-to-server) keys.
    plain, seq = unseal_datagram(flags, client_seal, client_sign, signature, token)
    assert plain == b"direction check" and seq == 0

    # Feeding it the opposite direction's keys must fail rather than silently decrypt.
    with pytest.raises(BadMICError):
        unseal_datagram(flags, server_seal, server_sign, signature, token)


def test_unseal_datagram_tamper_and_truncation_do_not_leak_plaintext():
    flags = TEST_NTLMV2_FLAGS
    seal_key = sealkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate")
    sign_key = signkey(flags, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""
    token, signature = seal_datagram(flags, seal_key, sign_key, 7, b"secret payload")

    tampered = bytearray(token)
    tampered[0] ^= 0xFF
    with pytest.raises(BadMICError):
        unseal_datagram(flags, seal_key, sign_key, signature, bytes(tampered))

    tampered_sig = bytearray(signature)
    tampered_sig[4] ^= 0x01
    with pytest.raises(BadMICError):
        unseal_datagram(flags, seal_key, sign_key, bytes(tampered_sig), token)

    # A forged (but well formed) high sequence number still has to pass the checksum, which it cannot without the
    # signing key.
    forged_sig = signature[:12] + b"\xff\xff\xff\xff"
    with pytest.raises(BadMICError):
        unseal_datagram(flags, seal_key, sign_key, forged_sig, token)

    with pytest.raises(InvalidTokenError, match="exactly 16 bytes"):
        unseal_datagram(flags, seal_key, sign_key, signature[:15], token)

    with pytest.raises(InvalidTokenError, match="unsupported version"):
        unseal_datagram(flags, seal_key, sign_key, b"\x02" + signature[1:], token)

    # The original, untouched datagram is still verifiable after every failed attempt.
    plain, seq = unseal_datagram(flags, seal_key, sign_key, signature, token)
    assert plain == b"secret payload" and seq == 7


def test_datagram_requires_ess_and_key_exch():
    seal_key = sealkey(TEST_NTLMV2_FLAGS, TEST_RANDOM_SESSION_KEY, usage="initiate")
    sign_key = signkey(TEST_NTLMV2_FLAGS, TEST_RANDOM_SESSION_KEY, usage="initiate") or b""

    no_ess = TEST_NTLMV2_FLAGS & ~NegotiateFlags.extended_session_security
    with pytest.raises(OperationNotAvailableError, match="EXTENDED_SESSION_SECURITY"):
        seal_datagram(no_ess, seal_key, sign_key, 0, b"data")

    no_kx = TEST_NTLMV2_FLAGS & ~NegotiateFlags.key_exch
    with pytest.raises(OperationNotAvailableError, match="KEY_EXCH"):
        seal_datagram(no_kx, seal_key, sign_key, 0, b"data")


@pytest.mark.parametrize("window", [1, 2, 4096, 65536])
def test_replay_window_basic_bounds(window):
    rw = DatagramReplayWindow(window)
    assert rw.max_seq == -1

    assert rw.check(0)
    rw.commit(0)
    assert rw.max_seq == 0
    assert not rw.check(0)

    # Numbers beyond the 32 bit range are never acceptable.
    assert not rw.check(0x100000000)
    assert not rw.check(-1)


def test_replay_window_reorder_inside_window():
    rw = DatagramReplayWindow(4)

    # 1 is deliberately left undelivered so it can fill in later out of order.
    for seq in [0, 3, 2]:
        assert rw.check(seq)
        rw.commit(seq)

    assert rw.max_seq == 3
    for seq in [0, 2, 3]:
        assert not rw.check(seq)

    # 4 advances the window so [1, 4] is the live range; 0 is now stale but 1 is still deliverable.
    assert rw.check(4)
    rw.commit(4)
    assert not rw.check(0)
    assert rw.check(1)
    rw.commit(1)
    assert not rw.check(1)

    assert rw.check(5)


def test_replay_window_stale_after_large_jump():
    rw = DatagramReplayWindow(4)
    rw.commit(0)

    # A jump of exactly W leaves the old number strictly outside the new window.
    assert rw.check(4)
    rw.commit(4)
    assert not rw.check(0)
    assert rw.check(1)  # 1 is the lowest in-window number (4 - 4 + 1).
    rw.commit(1)

    # A jump far beyond the window discards every old mark.
    assert rw.check(100)
    rw.commit(100)
    assert rw.max_seq == 100
    assert not rw.check(4)
    assert rw.check(97)
    assert not rw.check(96)


def test_replay_window_slot_reuse_does_not_falsely_reject():
    # With W = 4, seq 0 and seq 4 share a slot. The stale mark of 0 must not make 4 look like a replay.
    rw = DatagramReplayWindow(4)
    rw.commit(0)
    assert rw.check(4)
    rw.commit(4)
    assert rw.check(5)
    rw.commit(5)
    # After advancing, slot reuse again: seq 1 and seq 5 share a slot but 5 was just committed.
    assert not rw.check(5)


def test_replay_window_large_jump_then_aliased_in_window_number():
    # Regression for the ambiguous 1 bit slot design: after a large jump the stale mark in a reused slot must not
    # cause a genuine in-window sequence number to be mistaken for a duplicate.
    rw = DatagramReplayWindow(4)
    rw.commit(0)
    rw.commit(1)
    rw.commit(100)

    assert rw.max_seq == 100
    # 97 is in window (100 - 4 + 1 = 97) and lands on slot 1, which still holds the stale number 1.
    assert rw.check(97)
    rw.commit(97)
    assert not rw.check(97)
    # The genuinely stale number 1 is still rejected by the range check even though its slot was overwritten.
    assert not rw.check(1)


def test_replay_window_failed_check_does_not_mutate():
    rw = DatagramReplayWindow(2)
    rw.commit(5)

    # Offset 2 (seq 3) is at the stale boundary, seq 5 is a delivered duplicate and the last value is out of range.
    for bad in [3, 2, 5, 0xFFFFFFFF + 1]:
        assert not rw.check(bad)

    # The state must be unchanged.
    assert rw.max_seq == 5
    assert rw.check(6)


def test_replay_window_invalid_configuration():
    with pytest.raises(ValueError):
        DatagramReplayWindow(0)

    with pytest.raises(ValueError):
        DatagramReplayWindow(65537)

    with pytest.raises(TypeError):
        DatagramReplayWindow(True)

