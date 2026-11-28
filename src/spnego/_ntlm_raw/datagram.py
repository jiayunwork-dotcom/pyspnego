# Copyright: (c) 2025, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

"""Connectionless (datagram) anti-replay state.

NTLM's normal :class:`~spnego._ntlm.NTLMProxy.wrap`/`unwrap` entry points protect a byte stream: every message
consumes the shared RC4 keystream in order so one lost or corrupted message makes every later message undecryptable.
The MS-NLMP connectionless variant instead protects independent datagrams with an explicit 32 bit sequence number in
each signature. This module holds the per direction receive state that turns those sequence numbers into replay and
reorder protection.

The window is deliberately a fixed size structure whose size depends only on the configured window ``W``, never on
the cumulative number of datagrams received:

* One Python ``int`` for the highest verified sequence number ``N``.
* One unsigned 32 bit :class:`array.array` of exactly ``W`` entries indexed by ``seq_num % W``, each storing the
  most recent sequence number that occupied that slot (4 bytes per entry, 256 KiB at most for W = 65536).

A single marker bit would be ambiguous here: after a large jump a stale mark in a reused slot can alias a brand new
in-window sequence number (for example seq 1 and seq 97 share slot 1 with W = 4). Storing the number itself makes
that distinction exact while keeping both :meth:`check` and :meth:`commit` O(1) with no shifting or compaction.
"""

from array import array


class DatagramReplayWindow:
    """A fixed size sliding anti-replay window for datagram sequence numbers.

    The window is anchored on ``N`` (``max_seq``), the highest sequence number whose cryptographic verification has
    succeeded. A datagram is acceptable when its sequence number is greater than ``N`` or when it falls inside the
    interval ``(N - W, N]`` and its slot does not already hold that exact number. Numbers at or below ``N - W`` are
    stale and rejected; with ``W == 1`` only strictly increasing numbers are accepted.

    Verification and state mutation are split into two steps. :meth:`check` only inspects the state so a datagram that
    later fails its integrity check cannot move the window or occupy a slot; :meth:`commit` records the number only
    after the caller has verified the signature.

    Args:
        window: The number of distinct sequence numbers the window covers, between 1 and 65536.
    """

    # Slot value meaning "no sequence number has ever occupied this slot". The only legal sequence that equals this
    # sentinel, 0xFFFFFFFF, can only be compared against a slot after max_seq has reached it, at which point the slot
    # holds the genuinely committed number rather than the sentinel.
    _EMPTY = 0xFFFFFFFF

    def __init__(self, window: int) -> None:
        if not isinstance(window, int) or isinstance(window, bool):
            raise TypeError("datagram window must be an int")

        if not 1 <= window <= 65536:
            raise ValueError("datagram window must be between 1 and 65536, got %d" % window)

        self._window = window
        # -1 marks "no verified message yet"; every unsigned 32 bit sequence number is then acceptable.
        self._max_seq: int = -1
        # Slot (seq_num % W) stores the last sequence number that landed on it while inside the window.
        self._slots = array("I", [self._EMPTY]) * window

    @property
    def window(self) -> int:
        """The configured window size W."""
        return self._window

    @property
    def max_seq(self) -> int:
        """The highest verified sequence number, or -1 when nothing has been verified yet."""
        return self._max_seq

    def check(self, seq_num: int) -> bool:
        """Whether ``seq_num`` may be verified and delivered.

        This never mutates the state. A ``False`` result means the number is out of range, stale or a duplicate and
        the caller must reject the datagram before spending any work on decryption.
        """
        if not isinstance(seq_num, int) or isinstance(seq_num, bool) or not 0 <= seq_num <= 0xFFFFFFFF:
            return False

        highest = self._max_seq
        if highest == -1 or seq_num > highest:
            return True

        # The smallest still acceptable number is highest - window + 1; an offset of window or more is permanently
        # stale. The slot lookup below would alias an out of window number so this bound has to come first.
        if highest - seq_num >= self._window:
            return False

        return self._slots[seq_num % self._window] != seq_num

    def commit(self, seq_num: int) -> None:
        """Record a successfully verified sequence number and slide the window anchor.

        The caller must only call this after the datagram's signature has been verified. Otherwise an attacker could
        move the window with a forged large sequence number and wedge genuine in-window traffic out of acceptance.
        Any previous occupant of the reused slot is at least W sequence numbers older and is already stale, so the
        overwrite needs no extra bookkeeping.
        """
        if not isinstance(seq_num, int) or isinstance(seq_num, bool) or not 0 <= seq_num <= 0xFFFFFFFF:
            raise ValueError("datagram sequence number must be an unsigned 32 bit integer")

        # The anchor is the highest verified number even when commits arrive out of order: an in-window duplicate fill
        # must never drag the window backwards.
        if seq_num > self._max_seq:
            self._max_seq = seq_num

        self._slots[seq_num % self._window] = seq_num

    def is_replay(self, seq_num: int) -> bool:
        """The inverse of :meth:`check` for callers that want an explicit rejection predicate."""
        return not self.check(seq_num)

    def __repr__(self) -> str:
        return f"DatagramReplayWindow(window={self._window}, max_seq={self._max_seq})"
