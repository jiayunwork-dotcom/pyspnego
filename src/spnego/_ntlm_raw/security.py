# Copyright: (c) 2020, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import hmac
import struct
import typing

from spnego._ntlm_raw.crypto import RC4Handle, crc32, hmac_md5, rc4, rc4init
from spnego._ntlm_raw.messages import NegotiateFlags
from spnego.exceptions import BadMICError, InvalidTokenError, OperationNotAvailableError

#: Length of the NTLMSSP_MESSAGE_SIGNATURE used with Extended Session Security (Version 1).
SIGNATURE_SIZE = 16


def seal(
    flags: int,
    handle: RC4Handle,
    signing_key: bytes,
    seq_num: int,
    b_data: bytes,
    *,
    to_sign: typing.Optional[bytes] = None,
) -> typing.Tuple[bytes, bytes]:
    """Create a sealed NTLM message.

    Creates a sealed NTLM message as documented at `NTLM Message Confidentiality`_.

    Args:
        flags: The negotiated flags between the initiator and acceptor.
        handle: The RC4 handle for the negotiated context.
        signing_key: The key used to sign the message.
        seq_num: The sequence number for the message.
        b_data: The data/message bytes to seal.

    Returns:
        Tuple[bytes, bytes]: The sealed message bytes and the message signature.

    .. _NTLM Message Confidentiality:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/115f9c7d-bc30-4262-ae96-254555c14ea6
    """
    seal_msg = rc4(handle, b_data)
    signature = sign(flags, handle, signing_key, seq_num, to_sign if to_sign else b_data)
    return seal_msg, signature


def sign(
    flags: int,
    handle: RC4Handle,
    signing_key: bytes,
    seq_num: int,
    b_data: bytes,
) -> bytes:
    """Create a NTLM signature.

    Creates a NTLM signature as documented at `NTLM Message Integrity`_ and appends it to the end of the message.

    Args:
        flags: The negotiated flags between the initiator and acceptor.
        handle: The RC4 handle for the negotiated context.
        signing_key: The key used to sign the message.
        seq_num: The sequence number for the signature.
        b_data: The data/message bytes to sign.

    Returns:
        bytes: The data with the signature appended.

    .. _NTLM Message Integrity:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/131b0062-7958-460e-bca5-c7a9f9086652
    """
    if flags & NegotiateFlags.sign == 0:
        if flags & NegotiateFlags.always_sign == 0:
            raise OperationNotAvailableError(context_msg="Signing without integrity.")

        # This is the behaviour seen with SSPI when signing data with NTLMSSP_NEGOTIATE_ALWAYS_SIGN.
        return b"\x01" + b"\x00" * 15

    elif flags & NegotiateFlags.extended_session_security:
        return _mac_with_ess(flags, handle, signing_key, seq_num, b_data)

    else:
        return _mac_without_ess(handle, seq_num, b_data)


def _mac_without_ess(
    handle: RC4Handle,
    seq_num: int,
    b_data: bytes,
) -> bytes:
    """NTLM MAC without Extended Session Security

    Generates the NTLM signature when Extended Session Security has not been negotiated. The structure of the signature
    is documented at `NTLM signature without ESS`_.

    The algorithm as documented by `MAC without ESS`_ is::

        Define MAC(Handle, SigningKey, SeqNum, Message) as
            Set NTLMSSP_MESSAGE_SIGNATURE.Version to 0x00000001
            Set NTLMSSP_MESSAGE_SIGNATURE.Checksum to CRC32(Message)
            Set NTLMSSP_MESSAGE_SIGNATURE.RandomPad RC4(Handle, RandomPad)
            Set NTLMSSP_MESSAGE_SIGNATURE.Checksum to RC4(Handle, NTLMSSP_MESSAGE_SIGNATURE.Checksum)
            Set NTLMSSP_MESSAGE_SIGNATURE.SeqNum to RC4(Handle, 0x00000000)

            If (connection oriented)
                Set NTLMSSP_MESSAGE_SIGNATURE.SeqNum to NTLMSSP_MESSAGE_SIGNATURE.SeqNum XOR SeqNum
                Set SeqNum to SeqNum + 1

            Else
                Set NTLMSSP_MESSAGE_SIGNATURE.SeqNum to NTLMSSP_MESSAGE_SIGNATURE.SeqNum XOR (app supplied SeqNum)

            Endif

            Set NTLMSSP_MESSAGE_SIGNATURE.RandomPad to 0

        EndDefine

    Args:
        handle: The RC4 handle for the negotiated context.
        seq_num: The sequence number for the signature.
        b_data: The data/message bytes to sign.

    Returns:
        bytes: The NTLM signature.

    .. _NTLM signature without ESS:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/83fbd0e7-8ab0-4873-8cbe-795249b46b8a

    .. _MAC without ESS:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/0b1fb6a6-7224-4d5b-af35-fdd45c0791e5
    """
    checksum = crc32(b_data)
    rc4(handle, b"\x00\x00\x00\x00")  # NTLMSSP_MESSAGE_SIGNATURE.RandomPad RC4(Handle, RandomPad)
    checksum = rc4(handle, checksum)

    temp_seq_num = struct.unpack("<I", rc4(handle, b"\x00\x00\x00\x00"))[0]
    b_seq_num = struct.pack("<I", temp_seq_num ^ seq_num)

    return b"\x01\x00\x00\x00" + b"\x00\x00\x00\x00" + checksum + b_seq_num


def _mac_with_ess(flags: int, handle: RC4Handle, signing_key: bytes, seq_num: int, b_data: bytes) -> bytes:
    """NTLM MAC with Extended Session Security

    Generates the NTLM signature when Extended Session Security has been negotiated. The structure of the signature is
    documented at `NTLM signature with ESS`_.

    The algorithm as documented by `MAC with ESS`_ is::

        Define MAC(Handle, SigningKey, SeqNum, Message) as
            Set NTLMSSP_MESSAGE_SIGNATURE.Version to 0x00000001
            Set NTLMSSP_MESSAGE_SIGNATURE.Checksum to HMAC_MD5(SigningKey, ConcatenationOf(SeqNum, Message))[0..7]
            Set NTLMSSP_MESSAGE_SIGNATURE.SeqNum to SeqNum
            Set SeqNum to SeqNum + 1
        EndDefine

        # When NegotiateFlags.key_exch

        Define MAC(Handle, SigningKey, SeqNum, Message) as
            Set NTLMSSP_MESSAGE_SIGNATURE.Version to 0x00000001
            Set NTLMSSP_MESSAGE_SIGNATURE.Checksum to RC4(Handle,
                HMAC_MD5(SigningKey, ConcatenationOf(SeqNum, Message))[0..7])
            Set NTLMSSP_MESSAGE_SIGNATURE.SeqNum to SeqNum
            Set SeqNum to SeqNum + 1
        EndDefine

    Args:
        flags: The negotiated flags between the initiator and acceptor.
        handle: The RC4 handle for the negotiated context.
        signing_key: The key used to sign the message.
        seq_num: The sequence number for the signature.
        b_data: The data/message bytes to sign.

    Returns:
        bytes: The NTLM with ESS signature.

    .. _NTLM signature with ESS:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/2c3b4689-d6f1-4dc6-85c9-0bf01ea34d9f

    .. _MAC with ESS:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/a92716d5-d164-4960-9e15-300f4eef44a8
    """
    b_seq_num = struct.pack("<I", seq_num)

    checksum = hmac_md5(signing_key, b_seq_num + b_data)[:8]
    if flags & NegotiateFlags.key_exch:
        checksum = handle.update(checksum)

    return b"\x01\x00\x00\x00" + checksum + b_seq_num


def seal_datagram(
    flags: int,
    seal_key: bytes,
    signing_key: bytes,
    seq_num: int,
    b_data: bytes,
) -> typing.Tuple[bytes, bytes]:
    """Create a sealed connectionless NTLM datagram.

    Implements the connectionless rules in `MS-NLMP Connection-Oriented versus Connectionless`_. Unlike the
    connection oriented variant there is no shared keystream: every datagram starts a fresh RC4 stream from the
    direction's sealing key so datagrams are independently decryptable in any order. The message sequence number is
    supplied by the caller, carried in clear in the signature and binds the checksum to a specific datagram.

    The datagram must use Extended Session Security and key exchange, which means the signature is the 16 byte
    Version 1 form::

        Version   (4):  0x00000001
        Checksum  (8):  RC4(Handle, HMAC_MD5(SigningKey, SeqNum || Message)[0..7])
        SeqNum    (4):  the application supplied sequence number

    Args:
        flags: The negotiated flags between the initiator and acceptor.
        seal_key: The direction specific sealing key from :meth:`sealkey`.
        signing_key: The direction specific signing key from :meth:`signkey`.
        seq_num: The application supplied 32 bit sequence number for the datagram.
        b_data: The data/message bytes to seal.

    Returns:
        Tuple[bytes, bytes]: The sealed message bytes and the 16 byte message signature.

    .. _MS-NLMP Connection-Oriented versus Connectionless:
        https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/2150298e-d644-4afc-b3ff-18ba41d3007e
    """
    _check_datagram_flags(flags)

    handle = rc4init(seal_key)
    seal_msg = handle.update(b_data)

    checksum = hmac_md5(signing_key, struct.pack("<I", seq_num) + b_data)[:8]
    # The same fresh keystream that encrypted the body continues into the checksum, exactly like the connection
    # oriented path but without any state carried between datagrams.
    checksum = handle.update(checksum)
    signature = b"\x01\x00\x00\x00" + checksum + struct.pack("<I", seq_num)

    return seal_msg, signature


def unseal_datagram(
    flags: int,
    seal_key: bytes,
    signing_key: bytes,
    signature: bytes,
    b_data: bytes,
) -> typing.Tuple[bytes, int]:
    """Decrypt and verify a connectionless NTLM datagram.

    The inverse of :meth:`seal_datagram`. A fresh RC4 stream is derived from the sealing key for every call so the
    order in which datagrams are presented is irrelevant. The sequence number is read from the signature itself and
    the HMAC checksum is compared in constant time; on any failure the plaintext that was tentatively decrypted is
    not returned and no receive state in the caller is touched.

    Args:
        flags: The negotiated flags between the initiator and acceptor.
        seal_key: The direction specific sealing key from :meth:`sealkey`.
        signing_key: The direction specific signing key from :meth:`signkey`.
        signature: The 16 byte NTLM message signature from the received datagram.
        b_data: The encrypted portion of the received datagram.

    Returns:
        Tuple[bytes, int]: The decrypted message bytes and the sequence number carried in the signature.

    Raises:
        InvalidTokenError: The signature is truncated or is not a Version 1 NTLM signature.
        BadMICError: The recomputed checksum does not match the signature.
    """
    _check_datagram_flags(flags)

    if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_SIZE:
        raise InvalidTokenError(
            context_msg="NTLM datagram signature must be exactly %d bytes" % SIGNATURE_SIZE
        )

    if signature[:4] != b"\x01\x00\x00\x00":
        raise InvalidTokenError(context_msg="NTLM datagram signature has an unsupported version")

    received_checksum = bytes(signature[4:12])
    seq_num = struct.unpack("<I", signature[12:16])[0]

    handle = rc4init(seal_key)
    msg = handle.update(b_data)

    expected_checksum = handle.update(hmac_md5(signing_key, struct.pack("<I", seq_num) + msg)[:8])
    if not hmac.compare_digest(expected_checksum, received_checksum):
        raise BadMICError(context_msg="Invalid Message integrity Check (MIC) detected for NTLM datagram")

    return msg, seq_num


def _check_datagram_flags(flags: int) -> None:
    """Validate the negotiated flags support the connectionless ESS + key exchange path."""
    if flags & NegotiateFlags.extended_session_security == 0:
        raise OperationNotAvailableError(
            context_msg="NTLM datagram protection requires NTLMSSP_NEGOTIATE_EXTENDED_SESSION_SECURITY"
        )

    if flags & NegotiateFlags.key_exch == 0:
        raise OperationNotAvailableError(
            context_msg="NTLM datagram protection requires NTLMSSP_NEGOTIATE_KEY_EXCH"
        )
