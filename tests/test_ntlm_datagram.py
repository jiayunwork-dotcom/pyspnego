# -*- coding: utf-8 -*-
# Copyright: (c) 2025, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

"""Tests for the connectionless NTLM datagram entry points.

These tests run the full in process NTLMv2 handshake through the public ``spnego.client``/``spnego.server`` API using
the ``ntlm_cred`` fixture and exercise the MS-NLMP connectionless sealing rules, the replay window, direction key
binding, SPNEGO dispatch, re-handshake isolation and the bounded memory guarantee.
"""

import socket
import struct
import tracemalloc
import typing

import pytest

import spnego
import spnego._ntlm as ntlm
from spnego._ntlm_raw.messages import NegotiateFlags
from spnego.exceptions import (
    BadMICError,
    InvalidTokenError,
    NoContextError,
    OperationNotAvailableError,
)

USE_NTLM = spnego.NegotiateOptions.use_ntlm
USE_NEGOTIATE = spnego.NegotiateOptions.use_negotiate


def _ntlm_datagram_pair(
    ntlm_cred: typing.Tuple[str, str],
    window: int = 4096,
    *,
    protocol: str = "ntlm",
    options: typing.Optional[spnego.NegotiateOptions] = None,
) -> typing.Tuple[spnego.ContextProxy, spnego.ContextProxy]:
    if options is None:
        options = USE_NTLM if protocol == "ntlm" else USE_NEGOTIATE

    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        protocol=protocol,
        options=options,
        datagram_window=window,
    )
    s = spnego.server(protocol=protocol, options=options, datagram_window=window)

    if protocol == "ntlm":
        s.step(c.step(s.step(c.step())))
    else:
        # SPNEGO needs the mechListMIC round trip.
        token = s.step()
        token = c.step(token)
        token = s.step(token)
        token = c.step(token)
        token = s.step(token)
        c.step(token)

    assert c.complete and s.complete
    return c, s


def test_datagram_window_validation():
    for bad in [0, 65537]:
        with pytest.raises(ValueError, match="datagram_window must be between 1 and 65536"):
            spnego.client("user", "pass", protocol="ntlm", options=USE_NTLM, datagram_window=bad)

    with pytest.raises(TypeError):
        spnego.client("user", "pass", protocol="ntlm", options=USE_NTLM, datagram_window=True)


def test_datagram_before_handshake_not_available(ntlm_cred):
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], protocol="ntlm", options=USE_NTLM)
    with pytest.raises(NoContextError, match="until the context has been established"):
        c.wrap_datagram(b"data")

    s = spnego.server(protocol="ntlm", options=USE_NTLM)
    with pytest.raises(NoContextError, match="until the context has been established"):
        s.unwrap_datagram(b"\x00" * 17)


def test_datagram_roundtrip_both_directions(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)

    c_token = c.wrap_datagram(b"client datagram")
    assert isinstance(c_token, spnego.WrapResult)
    assert c_token.encrypted
    assert len(c_token.data) == 16 + len(b"client datagram")
    # The signature version and the wire sequence number (0) are in clear.
    assert c_token.data[:4] == b"\x01\x00\x00\x00"
    assert c_token.data[12:16] == struct.pack("<I", 0)

    res = s.unwrap_datagram(c_token.data)
    assert isinstance(res, spnego.UnwrapResult)
    assert res.data == b"client datagram"
    assert res.encrypted and res.qop == 0

    # Each direction keeps an independent sequence starting at 0.
    s_token = s.wrap_datagram(b"server datagram")
    assert s_token.data[12:16] == struct.pack("<I", 0)
    assert c.unwrap_datagram(s_token.data).data == b"server datagram"

    # The second client datagram carries sequence 1.
    c_token_2 = c.wrap_datagram(b"second")
    assert c_token_2.data[12:16] == struct.pack("<I", 1)
    assert s.unwrap_datagram(c_token_2.data).data == b"second"


def test_datagram_out_of_order_and_loss(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=4)
    tokens = [c.wrap_datagram(b"msg-%d" % i).data for i in range(6)]

    # Deliver 1 before 0, skip 2 entirely, then fill the rest in arbitrary order.
    assert s.unwrap_datagram(tokens[1]).data == b"msg-1"
    assert s.unwrap_datagram(tokens[0]).data == b"msg-0"
    assert s.unwrap_datagram(tokens[4]).data == b"msg-4"
    assert s.unwrap_datagram(tokens[3]).data == b"msg-3"
    assert s.unwrap_datagram(tokens[5]).data == b"msg-5"
    assert s.unwrap_datagram(tokens[2]).data == b"msg-2"


def test_datagram_replay_rejected(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=4)
    token = c.wrap_datagram(b"once").data

    assert s.unwrap_datagram(token).data == b"once"

    with pytest.raises(InvalidTokenError, match="duplicate or outside the receive window"):
        s.unwrap_datagram(token)

    # Repeated rejections never move the window: a fresh, higher datagram still works.
    with pytest.raises(InvalidTokenError):
        s.unwrap_datagram(token)

    next_token = c.wrap_datagram(b"twice").data
    assert s.unwrap_datagram(next_token).data == b"twice"


def test_datagram_stale_sequence_rejected_but_window_keeps_working(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=3)
    tokens = [c.wrap_datagram(b"n-%d" % i).data for i in range(5)]

    # Advance the receiver anchor to seq 4.
    for i in [4]:
        assert s.unwrap_datagram(tokens[i]).data == b"n-4"

    # Window is [2, 4]; 0 and 1 are stale.
    for i in [0, 1]:
        with pytest.raises(InvalidTokenError, match="duplicate or outside the receive window"):
            s.unwrap_datagram(tokens[i])

    assert s.unwrap_datagram(tokens[2]).data == b"n-2"
    assert s.unwrap_datagram(tokens[3]).data == b"n-3"


def test_datagram_window_one_only_accepts_increasing(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=1)
    t0 = c.wrap_datagram(b"a").data
    t1 = c.wrap_datagram(b"b").data

    assert s.unwrap_datagram(t1).data == b"b"
    with pytest.raises(InvalidTokenError):
        s.unwrap_datagram(t0)

    t2 = c.wrap_datagram(b"c").data
    assert s.unwrap_datagram(t2).data == b"c"


def test_datagram_failures_never_mutate_state_or_deliver_plaintext(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)
    token = c.wrap_datagram(b"genuine").data

    # Truncated datagram.
    with pytest.raises(InvalidTokenError, match="signature followed by the ciphertext"):
        s.unwrap_datagram(token[:15])

    # Ciphertext tamper.
    tampered = bytearray(token)
    tampered[-1] ^= 0x01
    with pytest.raises(BadMICError):
        s.unwrap_datagram(bytes(tampered))

    # Forged large sequence number with an invalid checksum must fail and must not move the window.
    forged = bytearray(token)
    forged[12:16] = struct.pack("<I", 0xFFFFFFFF)
    with pytest.raises(BadMICError):
        s.unwrap_datagram(bytes(forged))

    receive_window = s._get_datagram_state("in").replay_window
    assert receive_window.max_seq == -1

    # Signature version tamper is rejected structurally.
    bad_version = bytearray(token)
    bad_version[0] = 0x02
    with pytest.raises(InvalidTokenError, match="unsupported version"):
        s.unwrap_datagram(bytes(bad_version))

    # The original legal datagram is accepted after all the failed attempts.
    assert s.unwrap_datagram(token).data == b"genuine"
    assert receive_window.max_seq == 0


def test_datagram_and_stream_use_independent_counters_and_keystreams(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)

    stream_token = c.wrap(b"stream message")
    assert s.unwrap(stream_token.data).data == b"stream message"

    # The datagram counter is untouched by the stream wrap and still starts at zero.
    dgram_token = c.wrap_datagram(b"datagram message")
    assert dgram_token.data[12:16] == struct.pack("<I", 0)
    assert s.unwrap_datagram(dgram_token.data).data == b"datagram message"

    # The stream counter kept advancing independently.
    stream_token_2 = c.wrap(b"stream again")
    assert s.unwrap(stream_token_2.data).data == b"stream again"

    dgram_token_2 = c.wrap_datagram(b"datagram again")
    assert dgram_token_2.data[12:16] == struct.pack("<I", 1)
    assert s.unwrap_datagram(dgram_token_2.data).data == b"datagram again"


def test_datagram_sequence_space_exhaustion(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)
    state = c._get_datagram_state("out")
    state.seq_num = 0xFFFFFFFF

    token = c.wrap_datagram(b"last legal number")
    assert token.data[12:16] == struct.pack("<I", 0xFFFFFFFF)
    assert s.unwrap_datagram(token.data).data == b"last legal number"

    with pytest.raises(spnego.exceptions.SpnegoError, match="sequence number space exhausted"):
        c.wrap_datagram(b"would wrap")


def test_datagram_no_key_exch_unsupported(ntlm_cred):
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="ntlm", options=USE_NTLM)
    s = spnego.server(protocol="ntlm", options=USE_NTLM)
    c._context_req &= ~NegotiateFlags.key_exch

    s.step(c.step(s.step(c.step())))
    assert c.complete and s.complete

    with pytest.raises(OperationNotAvailableError, match="KEY_EXCH"):
        c.wrap_datagram(b"data")


def test_datagram_ntlmv1_unsupported(ntlm_cred, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="ntlm", options=USE_NTLM)

    monkeypatch.setenv("LM_COMPAT_LEVEL", "4")
    s = spnego.server(protocol="ntlm", options=USE_NTLM)

    auth = c.step(s.step(c.step()))
    s.step(auth)
    assert c.complete and s.complete
    assert c._ntlmv2_authenticated is False

    with pytest.raises(OperationNotAvailableError, match="NTLMv2"):
        c.wrap_datagram(b"data")


def test_datagram_repeated_calls_keep_counters(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)

    for i in range(5):
        token = c.wrap_datagram(b"x-%d" % i).data
        assert token[12:16] == struct.pack("<I", i)
        assert s.unwrap_datagram(token).data == b"x-%d" % i

    # Re-entering the entry points must not rebuild the state or reset the counters/window.
    assert c._get_datagram_state("out").seq_num == 5
    assert s._get_datagram_state("in").replay_window.max_seq == 4


def test_datagram_new_context_isolated(ntlm_cred):
    c1, s1 = _ntlm_datagram_pair(ntlm_cred)
    token = c1.wrap_datagram(b"old session").data
    assert s1.unwrap_datagram(token).data == b"old session"

    c2 = c1.new_context()
    s2 = s1.new_context()
    s2.step(c2.step(s2.step(c2.step())))
    assert c2.complete and s2.complete

    # The new handshake derives a fresh random session key so old datagrams must fail the checksum.
    assert c2.session_key != c1.session_key
    with pytest.raises(BadMICError):
        s2.unwrap_datagram(token)

    # The new contexts start their own sequence spaces and windows at zero.
    new_token = c2.wrap_datagram(b"new session").data
    assert new_token[12:16] == struct.pack("<I", 0)
    assert s2.unwrap_datagram(new_token).data == b"new session"

    # The old context is untouched and still rejects replays against its own window.
    with pytest.raises(InvalidTokenError):
        s1.unwrap_datagram(token)


def test_datagram_via_negotiate_dispatch(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=8, protocol="negotiate", options=USE_NEGOTIATE)

    assert c.negotiated_protocol == "ntlm"
    assert s.negotiated_protocol == "ntlm"
    assert isinstance(c._context, ntlm.NTLMProxy)
    assert c._context._datagram_window_size == 8

    tokens = [c.wrap_datagram(b"nego-%d" % i).data for i in range(5)]
    order = [3, 0, 4, 1, 2]
    for i in order:
        assert s.unwrap_datagram(tokens[i]).data == b"nego-%d" % i

    with pytest.raises(InvalidTokenError):
        s.unwrap_datagram(tokens[0])

    # Server to client direction works through the same dispatch.
    reply = s.wrap_datagram(b"nego reply")
    assert c.unwrap_datagram(reply.data).data == b"nego reply"


def test_datagram_negotiate_new_context_isolation(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred, window=5, protocol="negotiate", options=USE_NEGOTIATE)
    assert c._context._datagram_window_size == s._context._datagram_window_size == 5

    token = c.wrap_datagram(b"first nego session").data
    assert s.unwrap_datagram(token).data == b"first nego session"

    c2, s2 = c.new_context(), s.new_context()

    t = s2.step()
    t = c2.step(t)
    t = s2.step(t)
    t = c2.step(t)
    t = s2.step(t)
    c2.step(t)
    assert c2.complete and s2.complete and c2.negotiated_protocol == "ntlm"

    # The window configuration survives the SPNEGO re-handshake on both nested contexts.
    assert c2._context._datagram_window_size == 5
    assert s2._context._datagram_window_size == 5

    with pytest.raises(BadMICError):
        s2.unwrap_datagram(token)

    fresh = c2.wrap_datagram(b"second nego session").data
    assert fresh[12:16] == struct.pack("<I", 0)
    assert s2.unwrap_datagram(fresh).data == b"second nego session"


def test_datagram_empty_payload_and_bytearray_input(ntlm_cred):
    c, s = _ntlm_datagram_pair(ntlm_cred)

    empty = c.wrap_datagram(b"")
    assert len(empty.data) == 16
    assert s.unwrap_datagram(bytearray(empty.data)).data == b""

    payload = bytes(range(256))
    token = c.wrap_datagram(payload)
    assert s.unwrap_datagram(bytearray(token.data)).data == payload


def test_datagram_receive_state_memory_is_bounded(ntlm_cred):
    # Requirement: with W=4096, 65536 one byte datagrams must not make the receive state grow with the cumulative
    # packet count. A single tracemalloc session measures the retained delta after the steady state is reached.
    c, s = _ntlm_datagram_pair(ntlm_cred, window=4096)

    # Warm the lazily created state and allocator up first so the measured delta is pure steady state retention.
    warm = c.wrap_datagram(b"w").data
    s.unwrap_datagram(warm)

    tracemalloc.start()
    snapshot_before = tracemalloc.take_snapshot()

    for i in range(65536):
        token = c.wrap_datagram(b"\x00").data
        result = s.unwrap_datagram(token)
        assert result.data == b"\x00"
        # Nothing retains the inputs or outputs.
        del token
        del result

    snapshot_after = tracemalloc.take_snapshot()
    tracemalloc.stop()

    stats = snapshot_after.compare_to(snapshot_before, "filename")
    retained = sum(stat.size_diff for stat in stats if "spnego" in stat.traceback[0].filename and stat.size_diff > 0)

    # The ring window is a 4096 byte bytearray plus a handful of fixed objects; 512 KiB leaves headroom while still
    # failing loudly if the implementation ever started keeping one record per datagram (which would be multiple MiB).
    assert retained <= 512 * 1024, f"receive state retained {retained} bytes across 65536 datagrams"

    receive_window = s._get_datagram_state("in").replay_window
    assert receive_window.max_seq == 65536  # seq 0 was the warmup datagram.
    assert len(receive_window._slots) == 4096
