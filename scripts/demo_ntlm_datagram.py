#!/usr/bin/env python3
"""End to end terminal demonstration of the connectionless NTLM datagram protection.

Run with an isolated interpreter::

    python3 -I scripts/demo_ntlm_datagram.py

The script performs the full NTLMv2 handshake in process using the same credential file mechanism as the
``ntlm_cred`` pytest fixture, then walks through every requirement:

1. wrap_datagram/unwrap_datagram availability gating and result types
2. MS-NLMP connectionless framing, independent per direction sequence numbers and 32 bit exhaustion
3. Sliding window replay/stale rules with out of order delivery
4. Tamper, truncation and forged sequence numbers never move the window or leak plaintext
5. Direction key binding and SPNEGO (Negotiate) dispatch onto the same NTLM rules
6. Repeated calls keep counters; new_context re-handshakes with a new key and independent window
7. tracemalloc proof that receive state stays bounded across 65536 datagrams at W = 4096
8. Narrative on the replay record representation and its trade-offs
"""

import os
import socket
import struct
import sys
import tempfile
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, "/workspace/.deps/lib/python3.11/site-packages")

import spnego  # noqa: E402
from spnego._ntlm_raw.messages import NegotiateFlags  # noqa: E402
from spnego.exceptions import (  # noqa: E402
    BadMICError,
    InvalidTokenError,
    NoContextError,
    OperationNotAvailableError,
    SpnegoError,
)

USE_NTLM = spnego.NegotiateOptions.use_ntlm
USE_NEGOTIATE = spnego.NegotiateOptions.use_negotiate
GREEN = "\033[32m"
RED = "\033[31m"
RESET = "\033[0m"


def check(label: str, condition: bool, detail: str = "") -> None:
    status = f"{GREEN}PASS{RESET}" if condition else f"{RED}FAIL{RESET}"
    print(f"  [{status}] {label}" + (f" -- {detail}" if detail else ""))
    if not condition:
        raise SystemExit(f"demonstration failed at: {label}")


def make_pair(user, password, *, window=4096, protocol="ntlm", options=None):
    if options is None:
        options = USE_NTLM if protocol == "ntlm" else USE_NEGOTIATE

    c = spnego.client(user, password, hostname=socket.gethostname(), protocol=protocol,
                      options=options, datagram_window=window)
    s = spnego.server(protocol=protocol, options=options, datagram_window=window)

    if protocol == "ntlm":
        s.step(c.step(s.step(c.step())))
    else:
        # SPNEGO needs the explicit mechListMIC round trip before either side is complete.
        token = s.step()
        token = c.step(token)
        token = s.step(token)
        token = c.step(token)
        token = s.step(token)
        c.step(token)

    assert c.complete and s.complete
    return c, s


def main() -> None:
    tmpdir = tempfile.mkdtemp(prefix="ntlm-datagram-")
    domain, user, password = "DOMAIN", "demo-user", "P@ssw0rd!"
    creds = os.path.join(tmpdir, "creds")
    with open(creds, "wb") as fd:
        fd.write(f"{domain}:{user}:{password}".encode())
    os.environ["NTLM_USER_FILE"] = creds
    principal = f"{domain}\\{user}"

    print("== 1. entry points, gating and result types ==")
    pre = spnego.client(principal, password, protocol="ntlm", options=USE_NTLM)
    try:
        pre.wrap_datagram(b"x")
    except NoContextError:
        check("wrap before handshake rejected", True)
    try:
        spnego.client(principal, password, protocol="ntlm", options=USE_NTLM, datagram_window=65537)
        check("window range validated", False)
    except ValueError:
        check("window range validated", True, "1..65536 enforced")

    c, s = make_pair(principal, password)
    wrapped = c.wrap_datagram(b"hello datagram")
    check("wrap returns WrapResult", isinstance(wrapped, spnego.WrapResult) and wrapped.encrypted)
    check("wire format is 16 byte signature + ciphertext",
          wrapped.data[:4] == b"\x01\x00\x00\x00" and len(wrapped.data) == 16 + len(b"hello datagram"))
    unwrapped = s.unwrap_datagram(wrapped.data)
    check("unwrap returns UnwrapResult",
          isinstance(unwrapped, spnego.UnwrapResult) and unwrapped.data == b"hello datagram"
          and unwrapped.encrypted and unwrapped.qop == 0)

    print("== 2. per direction sequence numbers from 0, no wrap at 2^32 ==")
    t0 = c.wrap_datagram(b"a").data
    t1 = c.wrap_datagram(b"b").data
    check("client send numbers increment 0,1",
          t0[12:16] == struct.pack("<I", 1) and t1[12:16] == struct.pack("<I", 2),
          "first call above consumed seq 0")
    reply = s.wrap_datagram(b"server").data
    check("server direction starts independently at 0", reply[12:16] == struct.pack("<I", 0))
    check("cross direction decrypt", c.unwrap_datagram(reply).data == b"server")
    state = c._get_datagram_state("out")
    state.seq_num = 0xFFFFFFFF
    last = c.wrap_datagram(b"final").data
    check("0xFFFFFFFF is the last legal number", last[12:16] == struct.pack("<I", 0xFFFFFFFF))
    try:
        c.wrap_datagram(b"overflow")
        check("exhaustion rejected", False)
    except SpnegoError as e:
        check("exhaustion rejected without wraparound", "exhausted" in str(e))

    print("== 3. window rules: reorder, loss, duplicate, stale ==")
    c2, s2 = make_pair(principal, password, window=3)
    tokens = [c2.wrap_datagram(f"m{i}".encode()).data for i in range(6)]
    check("out of order accepted", s2.unwrap_datagram(tokens[1]).data == b"m1")
    check("earlier number still fills in", s2.unwrap_datagram(tokens[0]).data == b"m0")
    check("large forward jump accepted", s2.unwrap_datagram(tokens[5]).data == b"m5")
    try:
        s2.unwrap_datagram(tokens[0])
        check("duplicate rejected", False)
    except InvalidTokenError:
        check("duplicate rejected", True)
    try:
        s2.unwrap_datagram(tokens[2])
        check("stale datagram rejected (window [3,5])", False)
    except InvalidTokenError:
        check("stale datagram rejected (window [3,5])", True)
    check("in-window gap still deliverable", s2.unwrap_datagram(tokens[3]).data == b"m3")
    check("loss never blocks later traffic", s2.unwrap_datagram(tokens[4]).data == b"m4")

    print("== 4. failures are atomic: no window move, no plaintext ==")
    c3, s3 = make_pair(principal, password)
    good = c3.wrap_datagram(b"genuine").data
    window = s3._get_datagram_state("in").replay_window
    try:
        s3.unwrap_datagram(good[:10])
        check("truncation rejected", False)
    except InvalidTokenError:
        check("truncation rejected", True)
    tampered = bytearray(good)
    tampered[-1] ^= 0xFF
    try:
        s3.unwrap_datagram(bytes(tampered))
        check("ciphertext tamper rejected", False)
    except BadMICError:
        check("ciphertext tamper rejected", True)
    forged = bytearray(good)
    forged[12:16] = struct.pack("<I", 0xFFFFFFFF)
    try:
        s3.unwrap_datagram(bytes(forged))
        check("forged large sequence rejected", False)
    except BadMICError:
        check("forged large sequence rejected", True)
    check("window untouched by failures", window.max_seq == -1)
    check("original datagram still accepted", s3.unwrap_datagram(good).data == b"genuine")
    check("window only moves on success", window.max_seq == 0)

    print("== 5. direction key binding and Negotiate dispatch ==")
    nc, ns = make_pair(principal, password, window=8, protocol="negotiate", options=USE_NEGOTIATE)
    check("SPNEGO selected NTLM", nc.negotiated_protocol == "ntlm")
    check("window propagated to inner NTLM context", nc._context._datagram_window_size == 8)
    nego_tokens = [nc.wrap_datagram(f"n{i}".encode()).data for i in range(5)]
    order = [4, 0, 2, 3, 1]
    ok = all(ns.unwrap_datagram(nego_tokens[i]).data == f"n{i}".encode() for i in order)
    check("both ends interop under the same window rules", ok)
    try:
        ns.unwrap_datagram(nego_tokens[1])
        check("replay rejected through Negotiate", False)
    except InvalidTokenError:
        check("replay rejected through Negotiate", True)

    print("== 6. stable counters per session; new_context isolation ==")
    c4, s4 = make_pair(principal, password)
    first = c4.wrap_datagram(b"old").data
    check("old session delivery", s4.unwrap_datagram(first).data == b"old")
    c5, s5 = c4.new_context(), s4.new_context()
    s5.step(c5.step(s5.step(c5.step())))
    check("re-handshake produced a new session key", c5.session_key != c4.session_key and len(c5.session_key) == 16)
    try:
        s5.unwrap_datagram(first)
        check("old session datagram rejected by new session", False)
    except BadMICError:
        check("old session datagram rejected by new session", True)
    fresh = c5.wrap_datagram(b"new").data
    check("new session numbering restarts at 0", fresh[12:16] == struct.pack("<I", 0))
    check("new session accepts its own datagram", s5.unwrap_datagram(fresh).data == b"new")
    try:
        s4.unwrap_datagram(first)
        check("old session window still rejects its own replay", False)
    except InvalidTokenError:
        check("old session window still rejects its own replay", True)

    print("== 7. bounded memory: 65536 datagrams at W=4096, one tracemalloc session ==")
    c6, s6 = make_pair(principal, password, window=4096)
    s6.unwrap_datagram(c6.wrap_datagram(b"warm").data)  # materialize lazy state first
    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()
    for _ in range(65536):
        token = c6.wrap_datagram(b"\x00").data
        result = s6.unwrap_datagram(token)
        assert result.data == b"\x00"
        del token, result
    snap_after = tracemalloc.take_snapshot()
    tracemalloc.stop()
    retained = sum(st.size_diff for st in snap_after.compare_to(snap_before, "filename")
                   if "spnego" in st.traceback[0].filename and st.size_diff > 0)
    check("retained growth <= 512 KiB", retained <= 512 * 1024, f"{retained} bytes retained by spnego frames")
    rw = s6._get_datagram_state("in").replay_window
    check("state size independent of packet count", rw.window == 4096 and rw.max_seq == 65536,
          f"{len(rw._slots)} fixed slots x {rw._slots.itemsize} bytes")

    print("== unsupported combinations fail explicitly ==")
    ck = spnego.client(principal, password, hostname=socket.gethostname(), protocol="ntlm", options=USE_NTLM)
    sk = spnego.server(protocol="ntlm", options=USE_NTLM)
    ck._context_req &= ~NegotiateFlags.key_exch
    sk.step(ck.step(sk.step(ck.step())))
    try:
        ck.wrap_datagram(b"x")
        check("no KEY_EXCH rejected", False)
    except OperationNotAvailableError as e:
        check("no KEY_EXCH rejected", "KEY_EXCH" in str(e))

    print()
    print("== 8. replay record design and trade-offs ==")
    print("  Representation: one int anchor N plus an array('I') of W sequence-number slots indexed by seq % W.")
    print("  * Large jumps: O(1), no scan or shift; a reused slot simply overwrites its stale occupant, which is at")
    print("    least W numbers older and therefore already out of window. Storing the number (not one bit) avoids")
    print("    alias ambiguity when a new in-window number reuses a slot touched before the jump.")
    print("  * Dense reordering: check/commit are both O(1) array accesses, independent of how many gaps are open,")
    print("    and the accepted interval (N-W+1, N] bounds false rejects to genuinely stale traffic.")
    print("  * Verification failures: check() never mutates state and commit() runs only after the HMAC verifies, so")
    print("    tampering or forged sequence numbers cannot slide the window and cannot consume a slot; memory stays")
    print("    fixed at 4*W bytes (max 256 KiB) regardless of the cumulative datagram count.")
    print()
    print(f"{GREEN}all demonstrations passed{RESET}")


if __name__ == "__main__":
    main()
