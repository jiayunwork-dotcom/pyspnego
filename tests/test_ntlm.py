# -*- coding: utf-8 -*-
# Copyright: (c) 2020, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import base64
import os
import pathlib
import re
import socket
import typing

import pytest

import spnego
import spnego._ntlm as ntlm
import spnego.channel_bindings
import spnego.iov
from spnego._credential import CredentialCache
from spnego._ntlm_raw.crypto import RC4Handle, md4, rc4init, sealkey, signkey
from spnego._ntlm_raw.messages import (
    Authenticate,
    AvId,
    Challenge,
    FileTime,
    Negotiate,
    NegotiateFlags,
    TargetInfo,
    Version,
)
from spnego._text import to_bytes, to_text
from spnego.exceptions import (
    BadBindingsError,
    BadMICError,
    FeatureMissingError,
    InvalidTokenError,
    NoContextError,
    OperationNotAvailableError,
    SpnegoError,
    UnsupportedQop,
)

from .conftest import get_data


def test_get_credential_file_no_env_var():
    actual = ntlm._get_credential_file()
    assert actual is None


def test_get_credential_file_env_var_missing_file(tmpdir, monkeypatch):
    tmp_creds = os.path.join(to_text(tmpdir), "pÿspᴞӛgӫ TÈ$.creds")

    monkeypatch.setenv("NTLM_USER_FILE", tmp_creds)

    actual = ntlm._get_credential_file()
    assert actual is None


def test_get_credential_file(tmpdir, monkeypatch):
    tmp_creds = os.path.join(to_text(tmpdir), "pÿspᴞӛgӫ TÈ$.creds")
    with open(tmp_creds, mode="wb") as fd:
        fd.write(b"data")

    monkeypatch.setenv("NTLM_USER_FILE", tmp_creds)

    actual = ntlm._get_credential_file()
    assert actual == to_text(tmp_creds)


@pytest.mark.parametrize(
    "line, username, domain, lm_hash, nt_hash, input",
    [
        (
            "domain:Username:password",
            "username",
            "domain",
            "E52CAC67419A9A224A3B108F3FA6CB6D",
            "8846F7EAEE8FB117AD06BDD830B7586C",
            CredentialCache(username="domain\\username"),
        ),
        (
            "domain:Username:password\ndomain:other:pass2",
            "Username",
            "domain",
            "E52CAC67419A9A224A3B108F3FA6CB6D",
            "8846F7EAEE8FB117AD06BDD830B7586C",
            None,
        ),
        (
            "fake\ndomain:username:password",
            "username",
            "domain",  # newline or garbage data  in file won't fail
            "E52CAC67419A9A224A3B108F3FA6CB6D",
            "8846F7EAEE8FB117AD06BDD830B7586C",
            CredentialCache("domain\\username"),
        ),
        (
            ":username@DOMAIN.COM:password",
            "username@DOMAIN.COM",
            None,
            "E52CAC67419A9A224A3B108F3FA6CB6D",
            "8846F7EAEE8FB117AD06BDD830B7586C",
            CredentialCache("username@DOMAIN.COM"),
        ),
        (
            "testuser:1000:278623D830DABE161104594F8C2EF12B:C3C6F4FD8A02A6C1268F1A8074B6E7E0:[U]:LCT-1589398321",
            "testuser",
            None,
            "278623D830DABE161104594F8C2EF12B",
            "C3C6F4FD8A02A6C1268F1A8074B6E7E0",
            CredentialCache("testuser"),
        ),
        (
            "TESTDOM\\testuser:1000:4588C64B89437893AAD3B435B51404EE:65202355FA01AEF26B89B19E00F52679:[U]:LCT-1589398321",
            "testuser",
            "testdom",
            "4588C64B89437893AAD3B435B51404EE",
            "65202355FA01AEF26B89B19E00F52679",
            CredentialCache("testdom\\testuser"),
        ),
        (
            "TESTDOM\\testuser:1000:4588C64B89437893AAD3B435B51404EE:65202355FA01AEF26B89B19E00F52679:[U]:LCT-1589398321",
            "testuser",
            "testdom",
            "4588C64B89437893AAD3B435B51404EE",
            "65202355FA01AEF26B89B19E00F52679",
            CredentialCache("testdom\\testuser"),
        ),
        (
            "testuser@TESTDOM.COM:1000:00000000000000000000000000000000:8ADB9B997580D69E69CAA2BBB68F4697:[U]:LCT-1589398321",
            "testuser@testdom.com",
            None,
            "00000000000000000000000000000000",
            "8ADB9B997580D69E69CAA2BBB68F4697",
            CredentialCache("testuser@testdom.com"),
        ),
    ],
)
def test_get_credential_from_file(line, username, domain, lm_hash, nt_hash, input, tmpdir, monkeypatch):
    tmp_creds = os.path.join(to_text(tmpdir), "pÿspᴞӛgӫ TÈ$.creds")
    monkeypatch.setenv("NTLM_USER_FILE", tmp_creds)
    with open(tmp_creds, mode="wb") as fd:
        fd.write(to_bytes(line))

    actual = ntlm._NTLMCredential(input)
    assert actual.username == username
    assert actual.domain == domain
    assert actual.lm_hash == base64.b16decode(lm_hash)
    assert actual.nt_hash == base64.b16decode(nt_hash)


def test_get_credential_from_file_no_matches(tmpdir, monkeypatch):
    tmp_creds = os.path.join(to_text(tmpdir), "pÿspᴞӛgӫ TÈ$.creds")
    monkeypatch.setenv("NTLM_USER_FILE", tmp_creds)
    with open(tmp_creds, mode="wb") as fd:
        fd.write(b"domain:username:password")

    with pytest.raises(SpnegoError, match="Failed to find any matching credential in NTLM_USER_FILE credential store."):
        ntlm._NTLMCredential(CredentialCache("fake\\username"))


@pytest.mark.parametrize("level", [-1, 6])
def test_invalid_lm_compat_level(level, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", str(level))

    expected = "Invalid LM_COMPAT_LEVEL %s, must be between 0 and 5" % level
    with pytest.raises(SpnegoError, match=re.escape(expected)):
        ntlm.NTLMProxy("user", "pass")


def test_context_no_store_initiate():
    with pytest.raises(
        OperationNotAvailableError,
        match="No username or password was specified and the credential cache did not exist or contained no credentials",
    ):
        ntlm.NTLMProxy(CredentialCache(), usage="initiate")


def test_context_no_store_accept():
    with pytest.raises(
        OperationNotAvailableError,
        match="NTLM acceptor requires NTLM credential cache to be provided through the env var NTLM_USER_FILE set to a filepath",
    ):
        ntlm.NTLMProxy(CredentialCache(), usage="accept")


def test_iov_available():
    assert ntlm.NTLMProxy.iov_available() is True


def test_ntlm_invalid_usage():
    with pytest.raises(ValueError, match="Invalid usage 'test', must be initiate or accept"):
        ntlm.NTLMProxy("user", "pass", usage="test")


def test_ntlm_invalid_protocol():
    with pytest.raises(ValueError, match="Invalid protocol 'fake', must be ntlm, kerberos, negotiate, or credssp"):
        ntlm.NTLMProxy("user", "pass", protocol="fake")


def test_ntlm_query_message_sizes_fail():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(NoContextError, match="Cannot get message sizes until context has been established"):
        n.query_message_sizes()


def test_ntlm_wrap_qop_invalid():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(UnsupportedQop, match="Unsupported QoP value 1 specified for NTLM"):
        n.wrap(b"data", qop=1)


def test_ntlm_wrap_no_sign_or_seal():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(OperationNotAvailableError, match="NTLM wrap without integrity or confidentiality"):
        n.wrap(b"data")


def test_ntlm_wrap_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        n.wrap(b"data")


def test_ntlm_wrap_winrm_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        n.wrap_winrm(b"data")


def test_ntlm_unwrap_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        n.unwrap(b"data")


def test_ntlm_unwrap_winrm_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        n.unwrap_winrm(b"header", b"data")


def test_ntlm_wrap_iov_with_qop_fail():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(UnsupportedQop, match="Unsupported QoP value 1 specified for NTLM"):
        n.wrap_iov([], qop=1)


def test_ntlm_wrap_iov_no_sign_or_seal():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(OperationNotAvailableError, match="NTLM wrap without integrity or confidentiality"):
        n.wrap_iov([])


def test_ntlm_wrap_iov_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    with pytest.raises(NoContextError, match="Cannot wrap until context has been established"):
        n.wrap_iov([])


def test_ntlm_wrap_iov_no_header():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov no IOV header buffer present"):
        n.wrap_iov([b""])


def test_ntlm_wrap_iov_no_data():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov no IOV data buffer present"):
        n.wrap_iov([spnego.iov.BufferType.header])


def test_ntlm_wrap_iov_multiple_header():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov must only be used with 1 header IOV buffer"):
        n.wrap_iov([spnego.iov.BufferType.header, b"", spnego.iov.BufferType.header])


def test_ntlm_wrap_iov_multiple_data():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov must only be used with 1 data IOV buffer"):
        n.wrap_iov([spnego.iov.BufferType.header, b"", b""])


def test_ntlm_wrap_iov_invalid_type():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov unsupported IOV buffer type padding"):
        n.wrap_iov([spnego.iov.BufferType.header, b"", spnego.iov.BufferType.padding])


def test_ntlm_wrap_iov_data_not_bytes():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov IOV data buffer at \\[1\\] must be bytes"):
        n.wrap_iov([spnego.iov.BufferType.header, (spnego.iov.BufferType.data, 1)])


def test_ntlm_wrap_iov_signonly_not_bytes():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_out = n._handle_out = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="wrap_iov IOV sign_only buffer at \\[1\\] must be bytes"):
        n.wrap_iov([spnego.iov.BufferType.header, (spnego.iov.BufferType.sign_only, 1)])


def test_ntlm_unwrap_iov_no_sign_or_seal():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(OperationNotAvailableError, match="NTLM unwrap without integrity or confidentiality"):
        n.unwrap_iov([])


def test_ntlm_unwrap_iov_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    with pytest.raises(NoContextError, match="Cannot unwrap until context has been established"):
        n.unwrap_iov([])


def test_ntlm_unwrap_iov_no_header():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov no IOV header buffer present"):
        n.unwrap_iov([b""])


def test_ntlm_unwrap_iov_no_data():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov no IOV data buffer present"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b"")])


def test_ntlm_unwrap_iov_multiple_header():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov must only be used with 1 header IOV buffer"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b""), b"", (spnego.iov.BufferType.header, b"")])


def test_ntlm_unwrap_iov_multiple_data():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov must only be used with 1 data IOV buffer"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b""), b"", b""])


def test_ntlm_unwrap_iov_invalid_type():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov unsupported IOV buffer type padding"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b""), b"", (spnego.iov.BufferType.padding, b"")])


def test_ntlm_unwrap_iov_data_not_bytes():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov IOV data buffer at \\[1\\] must be bytes"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b""), (spnego.iov.BufferType.data, 1)])


def test_ntlm_unwrap_iov_data_readonly_not_bytes():
    n = ntlm.NTLMProxy("user", "pass")
    n._context_attr = spnego.ContextReq.confidentiality | spnego.ContextReq.integrity
    n._sign_key_in = n._handle_in = 1  # type: ignore

    with pytest.raises(InvalidTokenError, match="unwrap_iov IOV data_readonly buffer at \\[1\\] must be bytes"):
        n.unwrap_iov([(spnego.iov.BufferType.header, b""), (spnego.iov.BufferType.data_readonly, 1)])


def test_ntlm_sign_qop_invalid():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(UnsupportedQop, match="Unsupported QoP value 1 specified for NTLM"):
        n.sign(b"data", qop=1)


def test_ntlm_sign_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(NoContextError, match="Cannot sign until context has been established"):
        n.sign(b"data")


def test_ntlm_verify_no_context():
    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(NoContextError, match="Cannot verify until context has been established"):
        n.verify(b"data", b"mic")


def test_ntlm_no_encoding_flags():
    negotiate = memoryview(bytearray(get_data("ntlm_negotiate")))
    negotiate[12:16] = b"\x00\x00\x00\x00"

    n = ntlm.NTLMProxy("user", "pass")
    with pytest.raises(
        SpnegoError,
        match="Neither NEGOTIATE_OEM or NEGOTIATE_UNICODE flags were set, cannot derive encoding for text fields",
    ):
        n._step_accept_negotiate(negotiate.tobytes())


@pytest.mark.parametrize("version", [True, False])
def test_ntlm_accept_challenge_version(version):
    flags = NegotiateFlags.unicode | NegotiateFlags.ntlm | NegotiateFlags.extended_session_security
    if version:
        flags |= NegotiateFlags.version
    negotiate = Negotiate(flags)
    assert bool(negotiate.flags & NegotiateFlags.version) == version

    n = ntlm.NTLMProxy("user", "pass")
    challenge = Challenge.unpack(n._step_accept_negotiate(negotiate.pack()))

    # The payload must start after the Version field when the flag is set.
    if version:
        assert challenge.flags & NegotiateFlags.version
        assert challenge.version == Version.get_current()
        assert challenge._payload_offset == 56
    else:
        assert challenge.flags & NegotiateFlags.version == 0
        assert challenge.version is None
        assert challenge._payload_offset == 48


@pytest.mark.parametrize(
    "client_opt, present",
    [
        (spnego.NegotiateOptions.use_ntlm, False),
        (spnego.NegotiateOptions.use_ntlm, True),
        (spnego.NegotiateOptions.use_gssapi, True),
        (spnego.NegotiateOptions.use_sspi, True),
    ],
)
def test_ntlm_bad_bindings(client_opt, present, ntlm_cred):
    if client_opt & spnego.NegotiateOptions.use_gssapi:
        if "ntlm" not in spnego._gss.GSSAPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through GSSAPI")

    elif client_opt & spnego.NegotiateOptions.use_sspi:
        if "ntlm" not in spnego._sspi.SSPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through SSPI")

    initiator_cbt = None
    if present:
        initiator_cbt = spnego.channel_bindings.GssChannelBindings(application_data=b"tls-host-data:bad")

    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=client_opt,
        protocol="ntlm",
        channel_bindings=initiator_cbt,
    )

    acceptor_cbt = spnego.channel_bindings.GssChannelBindings(application_data=b"tls-host-data:test")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm", channel_bindings=acceptor_cbt)

    auth = c.step(s.step(c.step()))

    if present:
        expected = "Acceptor bindings do not match initiator bindings"

    else:
        expected = "Acceptor bindings specified but not present in initiator response"

    with pytest.raises(BadBindingsError, match=expected):
        s.step(auth)


def test_ntlm_bad_mic(ntlm_cred):
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = memoryview(bytearray(c.step(s.step(c.step())) or b""))
    auth[64:80] = b"\x01" * 16

    with pytest.raises(InvalidTokenError, match="Invalid MIC in NTLM authentication message"):
        s.step(auth.tobytes())


@pytest.mark.parametrize(
    "env_var, expected",
    [
        (None, to_text(socket.gethostname()).upper()),
        ("", None),
        ("custom", "custom"),
    ],
)
def test_ntlm_workstation_override(env_var, expected, ntlm_cred, monkeypatch):
    if env_var is not None:
        monkeypatch.setenv("NETBIOS_COMPUTER_NAME", env_var)

    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )

    b_negotiate = c.step()
    assert b_negotiate is not None
    negotiate = Negotiate.unpack(b_negotiate)

    flags = (
        negotiate.flags
        | NegotiateFlags.request_target
        | NegotiateFlags.ntlm
        | NegotiateFlags.always_sign
        | NegotiateFlags.target_info
        | NegotiateFlags.target_type_server
    )

    server_challenge = os.urandom(8)
    target_name = to_text(socket.gethostname()).upper()

    target_info = TargetInfo()
    target_info[AvId.nb_computer_name] = target_name
    target_info[AvId.nb_domain_name] = "WORKSTATION"
    target_info[AvId.dns_computer_name] = to_text(socket.gethostname())
    target_info[AvId.timestamp] = FileTime.now()

    version = Version(10, 0, 0, 1)
    challenge = Challenge(flags, server_challenge, target_name=target_name, target_info=target_info, version=version)

    b_auth = c.step(challenge.pack())
    assert b_auth is not None
    auth = Authenticate.unpack(b_auth)

    assert auth.workstation == expected


@pytest.mark.parametrize(
    "include_time, expected",
    [
        # If the challenge didn't contain the time then the client should generate it's own otherwise it uses the challenge
        # time.
        (True, 0),
        (False, 1),
    ],
)
def test_ntlm_custom_time(include_time, expected, ntlm_cred, mocker, monkeypatch):
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )

    b_negotiate = c.step()
    assert b_negotiate is not None
    negotiate = Negotiate.unpack(b_negotiate)

    flags = (
        negotiate.flags
        | NegotiateFlags.request_target
        | NegotiateFlags.ntlm
        | NegotiateFlags.always_sign
        | NegotiateFlags.target_info
        | NegotiateFlags.target_type_server
    )

    server_challenge = os.urandom(8)
    target_name = to_text(socket.gethostname()).upper()

    target_info = TargetInfo()
    target_info[AvId.nb_computer_name] = target_name
    target_info[AvId.nb_domain_name] = "WORKSTATION"
    target_info[AvId.dns_computer_name] = to_text(socket.gethostname())

    if include_time:
        target_info[AvId.timestamp] = FileTime.now()

    challenge = Challenge(flags, server_challenge, target_name=target_name, target_info=target_info)

    mock_now = mocker.MagicMock()
    mock_now.side_effect = FileTime.now
    monkeypatch.setattr(FileTime, "now", mock_now)

    c.step(challenge.pack())
    assert c.complete
    assert mock_now.call_count == expected


def test_ntlm_no_key_exch(ntlm_cred):
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    c._context_req &= ~0x40000000  # NTLMSSP_NEGOTIATE_KEY_EXCH

    auth = c.step(s.step(c.step()))
    s.step(auth)

    # Make sure EncryptedRandomSessionKeyFields was set to 0 (no KEY_EXCH).
    assert auth is not None
    assert auth[52:54] == b"\x00\x00"

    plaintext = os.urandom(32)

    c_wrap_result = c.wrap(plaintext)
    assert c_wrap_result.encrypted
    assert c_wrap_result.data != plaintext

    s_unwrap_result = s.unwrap(c_wrap_result.data)
    assert s_unwrap_result.data == plaintext
    assert s_unwrap_result.encrypted

    plaintext = os.urandom(17)

    s_wrap_result = s.wrap(plaintext)
    assert s_wrap_result.encrypted
    assert s_wrap_result.data != plaintext

    c_unwrap_result = c.unwrap(s_wrap_result.data)
    assert c_unwrap_result.data == plaintext
    assert c_unwrap_result.encrypted

    plaintext = os.urandom(3)
    c_sig = c.sign(plaintext)
    s.verify(plaintext, c_sig)

    plaintext = os.urandom(9)
    s_sig = s.sign(plaintext)
    c.verify(plaintext, s_sig)


def test_ntlm_lm_request(ntlm_cred, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = memoryview(bytearray(c.step(s.step(c.step())) or b""))
    auth[20:28] = b"\x00" * 8

    s.step(auth.tobytes())

    assert c.complete
    assert s.complete


def test_ntlm_no_lm_allowed(ntlm_cred, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )

    monkeypatch.setenv("LM_COMPAT_LEVEL", "4")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = memoryview(bytearray(c.step(s.step(c.step())) or b""))
    auth[20:28] = b"\x00" * 8

    with pytest.raises(InvalidTokenError, match="Acceptor settings are set to reject LM responses"):
        s.step(auth)


def test_ntlm_nt_v1_request(ntlm_cred, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )

    monkeypatch.setenv("LM_COMPAT_LEVEL", "4")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = c.step(s.step(c.step()))

    s.step(auth)

    assert c.complete
    assert s.complete


def test_ntlm_no_nt_v1_allowed(ntlm_cred, monkeypatch):
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )

    monkeypatch.setenv("LM_COMPAT_LEVEL", "5")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = c.step(s.step(c.step()))

    with pytest.raises(InvalidTokenError, match="Acceptor settings are set to reject NTv1 responses"):
        s.step(auth)


def test_ntlm_with_invalid_surrogate_pair_pass(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    username = "user"

    # This is a password for a gMSA account used as a test. It is technically
    # a UTF-16-LE string value but contains invalid surrogate pairs which is
    # important for testing.
    b_gmsa_password = (
        b"\x91\x45\xc9\xd1\x1d\x74\xa9\xe2"
        b"\x27\x5a\x4c\xbe\x13\xc1\xe2\xf4"
        b"\x89\x94\x49\x5e\x01\x60\xdd\xba"
        b"\xe2\xd9\x12\x53\xf0\xeb\x96\x38"
        b"\xb3\x8b\xd2\x17\xc9\xcc\x9b\xb6"
        b"\xc7\xf0\xcc\x8f\xeb\x75\x03\x77"
        b"\x30\xd3\xe2\x6c\xe6\x00\x04\x39"
        b"\xf5\x5f\xd9\xa5\xd8\xef\xb3\x9f"
        b"\xde\x4a\xb5\xc1\x51\xc0\x44\x3b"
        b"\x66\xc6\xf4\x68\x8d\xe1\x78\xbe"
        b"\x3d\x35\x34\xc7\x4a\x91\x6d\x7b"
        b"\x3c\xe0\x6e\x1c\xe9\xa9\x96\x6e"
        b"\xda\x09\x6a\x39\x1a\x2e\x5f\xd2"
        b"\x92\x86\x46\x3b\x8b\x9a\xd3\xce"
        b"\xed\x83\x03\x2a\x33\x0d\xbc\x06"
        b"\x91\xc6\x0c\xb1\x69\x5d\x2d\x59"
        b"\xe0\x66\x18\x99\x00\xd1\x5a\x55"
        b"\x85\xa3\xa8\x23\x0e\xcc\x16\x08"
        b"\xf9\xe1\x9d\xf7\x09\x24\x66\xb3"
        b"\x56\x6d\xc8\x2b\x4d\x33\x7f\x1a"
        b"\xed\x69\x24\x09\xb1\x0c\xd6\x51"
        b"\xbb\x62\xd9\x82\xd4\xa6\x1d\x91"
        b"\x6f\xc4\xb2\xb0\x45\x9a\x40\x5a"
        b"\xec\x81\x71\xa1\x48\xb3\x52\x37"
        b"\x26\x72\x98\x01\x22\x31\xf2\xd8"
        b"\xd4\x83\x7b\xf3\xca\xd5\x81\x24"
        b"\xdc\xa9\xc2\xbf\x6d\x8e\x87\x7d"
        b"\x24\x87\x49\x6c\x46\xe6\x67\x8b"
        b"\x10\x69\x00\x04\xca\x17\x4b\xc8"
        b"\x04\x33\x69\x06\x61\x57\xb9\xc7"
        b"\x3b\xfc\x0a\xcd\x35\xce\x61\xb9"
        b"\x87\x3b\xff\x3a\x2d\x55\x67\xf6"
    )

    tmp_creds = tmp_path / "ntlm.cred"
    with open(tmp_creds, mode="w") as fd:
        nt_hash = base64.b16encode(md4(b_gmsa_password)).decode()
        fd.write(f"{username}:1:00000000000000000000000000000000:{nt_hash}:[U]:LCT-1589398321")

    monkeypatch.setenv("NTLM_USER_FILE", str(tmp_creds.absolute()))

    c = spnego.client(
        username,
        b_gmsa_password.decode("utf-16-le", errors="surrogatepass"),
        hostname=socket.gethostname(),
        options=spnego.NegotiateOptions.use_ntlm,
        protocol="ntlm",
    )
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    s.step(c.step(s.step(c.step())))

    assert c.complete
    assert s.complete


@pytest.mark.parametrize(
    "client_opt",
    [
        spnego.NegotiateOptions.use_ntlm,
        spnego.NegotiateOptions.use_gssapi,
        spnego.NegotiateOptions.use_sspi,
    ],
)
def test_ntlm_invalid_password(client_opt, ntlm_cred):
    if client_opt & spnego.NegotiateOptions.use_gssapi:
        if "ntlm" not in spnego._gss.GSSAPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through GSSAPI")

    elif client_opt & spnego.NegotiateOptions.use_sspi:
        if "ntlm" not in spnego._sspi.SSPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through SSPI")

    c = spnego.client(ntlm_cred[0], "Invalid", hostname=socket.gethostname(), options=client_opt, protocol="ntlm")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = c.step(s.step(c.step()))

    with pytest.raises(InvalidTokenError, match="Invalid NTLM response from initiator"):
        s.step(auth)


@pytest.mark.parametrize(
    "client_opt",
    [
        spnego.NegotiateOptions.use_ntlm,
        spnego.NegotiateOptions.use_gssapi,
        spnego.NegotiateOptions.use_sspi,
    ],
)
def test_ntlm_verify_fail(client_opt, ntlm_cred):
    if client_opt & spnego.NegotiateOptions.use_gssapi:
        if "ntlm" not in spnego._gss.GSSAPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through GSSAPI")

    elif client_opt & spnego.NegotiateOptions.use_sspi:
        if "ntlm" not in spnego._sspi.SSPIProxy.available_protocols():
            pytest.skip("Test requires NTLM to be available through SSPI")

    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), options=client_opt, protocol="ntlm")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    s.step(c.step(s.step(c.step())))

    c.sign(b"data")
    sig = c.sign(b"data 2")

    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.verify(b"data", sig)


def test_ntlm_anon_response(ntlm_cred):
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")
    s = spnego.server(options=spnego.NegotiateOptions.use_ntlm, protocol="ntlm")

    auth = Authenticate.unpack(c.step(s.step(c.step())) or b"")
    anon_auth = Authenticate(flags=auth.flags, lm_challenge_response=b"\x00", nt_challenge_response=b"").pack()

    with pytest.raises(OperationNotAvailableError, match="Anonymous user authentication not implemented"):
        s.step(anon_auth)


def test_ntlm_iov_wrapping(ntlm_cred):
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        protocol="ntlm",
        options=spnego.NegotiateOptions.use_ntlm,
    )
    s = spnego.server(protocol="ntlm")

    s.step(c.step(s.step(c.step())))

    res1 = c.wrap_iov(
        [
            (spnego.iov.BufferType.sign_only, b"sign 1"),
            b"data",
            (spnego.iov.BufferType.data_readonly, b"sign 2"),
            spnego.iov.BufferType.header,
        ]
    )
    assert isinstance(res1, spnego.IOVWrapResult)
    assert res1.encrypted
    assert len(res1.buffers) == 4
    assert res1.buffers[0].data == b"sign 1"
    assert res1.buffers[1].data != b"data"
    assert res1.buffers[2].data == b"sign 2"
    assert len(res1.buffers[3].data or b"") == 16

    res2 = s.unwrap_iov(res1.buffers)
    assert isinstance(res2, spnego.IOVUnwrapResult)
    assert res2.encrypted
    assert res2.qop == 0
    assert len(res2.buffers) == 4
    assert res2.buffers[0].data == b"sign 1"
    assert res2.buffers[1].data == b"data"
    assert res2.buffers[2].data == b"sign 2"
    assert res2.buffers[3].data == res1.buffers[3].data

    res3 = s.wrap_iov(
        [
            (spnego.iov.BufferType.sign_only, b"sign 1"),
            b"data",
            (spnego.iov.BufferType.data_readonly, b"sign 2"),
            spnego.iov.BufferType.header,
        ]
    )
    assert isinstance(res3, spnego.IOVWrapResult)
    assert res3.encrypted
    assert len(res3.buffers) == 4
    assert res3.buffers[0].data == b"sign 1"
    assert res3.buffers[1].data != b"data"
    assert res3.buffers[2].data == b"sign 2"
    assert len(res3.buffers[3].data or b"") == 16

    res4 = c.unwrap_iov(res3.buffers)
    assert isinstance(res4, spnego.IOVUnwrapResult)
    assert res4.encrypted
    assert res4.qop == 0
    assert len(res4.buffers) == 4
    assert res4.buffers[0].data == b"sign 1"
    assert res4.buffers[1].data == b"data"
    assert res4.buffers[2].data == b"sign 2"
    assert res4.buffers[3].data == res3.buffers[3].data


def test_ntlm_iov_unwrapping_as_stream(ntlm_cred):
    c = spnego.client(
        ntlm_cred[0],
        ntlm_cred[1],
        hostname=socket.gethostname(),
        protocol="ntlm",
        options=spnego.NegotiateOptions.use_ntlm,
    )
    s = spnego.server(protocol="ntlm")

    s.step(c.step(s.step(c.step())))

    res1 = c.wrap_iov(
        [
            b"data",
            spnego.iov.BufferType.header,
        ]
    )
    assert isinstance(res1, spnego.IOVWrapResult)
    assert res1.encrypted
    assert len(res1.buffers) == 2
    assert res1.buffers[0].data != b"data"
    assert len(res1.buffers[1].data or b"") == 16

    msg = (res1.buffers[1].data or b"") + (res1.buffers[0].data or b"")
    res2 = s.unwrap_iov(
        [
            (spnego.iov.BufferType.stream, msg),
            spnego.iov.BufferType.data,
        ]
    )
    assert isinstance(res2, spnego.IOVUnwrapResult)
    assert res2.encrypted
    assert res2.qop == 0
    assert len(res2.buffers) == 2
    assert res2.buffers[1].data == b"data"

    res3 = s.wrap_iov(
        [
            spnego.iov.BufferType.header,
            b"data",
        ]
    )
    assert isinstance(res3, spnego.IOVWrapResult)
    assert res3.encrypted
    assert len(res3.buffers) == 2
    assert len(res3.buffers[0].data or b"") == 16
    assert res3.buffers[1].data != b"data"

    msg = (res3.buffers[0].data or b"") + (res3.buffers[1].data or b"")
    res4 = c.unwrap_iov(
        [
            (spnego.iov.BufferType.stream, msg),
            spnego.iov.BufferType.data,
        ]
    )
    assert isinstance(res4, spnego.IOVUnwrapResult)
    assert res4.encrypted
    assert res4.qop == 0
    assert len(res4.buffers) == 2
    assert res4.buffers[1].data == b"data"


REVERSIBLE = spnego.NegotiateOptions.ntlm_reversible_verification


def _ntlm_pair(
    ntlm_cred: typing.Tuple[str, str],
    options: spnego.NegotiateOptions = spnego.NegotiateOptions.use_ntlm,
    session_key: typing.Optional[bytes] = None,
) -> typing.Tuple[ntlm.NTLMProxy, ntlm.NTLMProxy]:
    """Creates a completed client/server NTLM pair with the options specified."""
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="ntlm", options=options)
    s = spnego.server(protocol="ntlm", options=options)

    s.step(c.step(s.step(c.step())))

    assert isinstance(c, ntlm.NTLMProxy)
    assert isinstance(s, ntlm.NTLMProxy)

    if session_key is not None:
        # Pin both sides to a known key so two independent exchanges can be compared byte for byte.
        for ctx, usage in [(c, "initiate"), (s, "accept")]:
            in_usage = "accept" if usage == "initiate" else "initiate"
            ctx._session_key = session_key
            ctx._sign_key_out = signkey(ctx._context_attr, session_key, usage)
            ctx._sign_key_in = signkey(ctx._context_attr, session_key, in_usage)
            ctx._handle_out = rc4init(sealkey(ctx._context_attr, session_key, usage))
            ctx._handle_in = rc4init(
                sealkey(ctx._context_attr, session_key, in_usage),
                reversible=ctx._receive_can_rollback,
            )
            ctx._NTLMProxy__seq_num_in = 0  # type: ignore[attr-defined]
            ctx._NTLMProxy__seq_num_out = 0  # type: ignore[attr-defined]

    return c, s


def _reversible_pair(
    ntlm_cred: typing.Tuple[str, str],
    session_key: typing.Optional[bytes] = None,
) -> typing.Tuple[ntlm.NTLMProxy, ntlm.NTLMProxy]:
    return _ntlm_pair(ntlm_cred, options=spnego.NegotiateOptions.use_ntlm | REVERSIBLE, session_key=session_key)


def _wrap_iov_message(
    context: spnego.ContextProxy, plaintext: bytes
) -> typing.Tuple[typing.List[spnego.iov.IOVResBuffer], bytes]:
    """Wraps the plaintext into IOV buffers of (header + data) ordered for unwrap."""
    res = context.wrap_iov([spnego.iov.BufferType.header, plaintext])
    return [res.buffers[0], res.buffers[1]], plaintext


def _wrap_winrm_message(context: spnego.ContextProxy, plaintext: bytes) -> typing.Tuple[bytes, bytes]:
    """Wraps the plaintext into a raw (signature + ciphertext) message as unwrap expects."""
    wrapped = context.wrap(plaintext)
    return wrapped.data, plaintext


def test_ntlm_reversible_option_selects_python_provider(ntlm_cred):
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="ntlm", options=REVERSIBLE)
    s = spnego.server(protocol="ntlm", options=REVERSIBLE)

    assert isinstance(c, ntlm.NTLMProxy)
    assert isinstance(s, ntlm.NTLMProxy)
    assert c.options & REVERSIBLE


def test_ntlm_reversible_negotiate_uses_python_fallback(ntlm_cred):
    c = spnego.client(
        ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="negotiate", options=REVERSIBLE
    )
    s = spnego.server(protocol="negotiate", options=REVERSIBLE)

    assert isinstance(c, spnego._negotiate.NegotiateProxy)
    assert isinstance(s, spnego._negotiate.NegotiateProxy)


@pytest.mark.parametrize(
    "protocol, native_opt",
    [
        ("ntlm", spnego.NegotiateOptions.use_sspi),
        ("ntlm", spnego.NegotiateOptions.use_gssapi),
        ("kerberos", spnego.NegotiateOptions.none),
    ],
)
def test_ntlm_reversible_rejects_unsupported_providers(protocol, native_opt):
    with pytest.raises(FeatureMissingError, match="cannot roll back a failed integrity check"):
        spnego.client("user", "pass", protocol=protocol, options=REVERSIBLE | native_opt)


def _in_handle(context: ntlm.NTLMProxy) -> RC4Handle:
    assert context._handle_in is not None
    return context._handle_in


def test_ntlm_reversible_default_is_fail_closed(ntlm_cred):
    c, s = _ntlm_pair(ntlm_cred)

    assert not s._receive_can_rollback
    assert not _in_handle(s).supports_snapshot

    wrapped = c.wrap(b"data")
    tampered = bytearray(wrapped.data)
    tampered[-1] ^= 0xFF

    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.unwrap(bytes(tampered))

    # Without the option the old fail-closed behaviour remains and the retried original no longer verifies.
    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.unwrap(wrapped.data)


@pytest.mark.parametrize("corrupt", ["ciphertext", "signature"])
def test_ntlm_reversible_recovers_after_tamper(ntlm_cred, corrupt):
    c, s = _reversible_pair(ntlm_cred)

    assert s._receive_can_rollback

    wrapped = c.wrap(b"payload")
    tampered = bytearray(wrapped.data)
    tampered[-1 if corrupt == "ciphertext" else 1] ^= 0x01

    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.unwrap(bytes(tampered))

    assert s.unwrap(wrapped.data).data == b"payload"


def test_ntlm_reversible_verify_recovers(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    sig = c.sign(b"data")
    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.verify(b"other", sig)

    assert s.verify(b"data", sig) == 0


def test_ntlm_reversible_failure_keeps_receive_position(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    seq_before = s._NTLMProxy__seq_num_in  # type: ignore[attr-defined]
    snapshot_before = _in_handle(s).snapshot()

    sig = c.sign(b"data")
    with pytest.raises(BadMICError):
        s.verify(b"data 2", sig)

    assert s._NTLMProxy__seq_num_in == seq_before  # type: ignore[attr-defined]
    assert _in_handle(s).snapshot() == snapshot_before


def test_ntlm_reversible_all_receive_paths_share_state(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    # Interleave the different receive functions. A successful receive must only advance the shared state once.
    msg_a, expected_a = _wrap_iov_message(c, b"a")
    assert s.unwrap_iov(msg_a).buffers[1].data == expected_a

    msg_b = c.wrap(b"b")
    assert s.unwrap_winrm(msg_b.data[:16], msg_b.data[16:]) == b"b"

    msg_c, expected_c = _wrap_winrm_message(c, b"c")
    assert s.unwrap(msg_c).data == expected_c

    msg_d, expected_d = _wrap_iov_message(c, b"d")
    assert s.unwrap_iov(msg_d).buffers[1].data == expected_d

    # A corrupted message on one path does not move the position for the next path.
    for plain in (b"e", b"f", b"g", b"h"):
        msg, expected = _wrap_iov_message(c, plain)
        tampered = [spnego.iov.IOVResBuffer(b.type, bytes(b.data or b"")) for b in msg]
        data = tampered[1].data or b""
        tampered[1] = spnego.iov.IOVResBuffer(spnego.iov.BufferType.data, data[:-1] + b"\x00")

        with pytest.raises(BadMICError):
            s.unwrap_iov(tampered)

        assert s.unwrap_iov(msg).buffers[1].data == expected


def test_ntlm_reversible_iov_sign_only_retry(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    res = c.wrap_iov(
        [
            (spnego.iov.BufferType.sign_only, b"sign 1"),
            b"data",
            (spnego.iov.BufferType.data_readonly, b"sign 2"),
            spnego.iov.BufferType.header,
        ]
    )

    # Corrupt the sign only buffer, the ciphertext still decrypts but the MIC no longer matches.
    tampered = list(res.buffers)
    tampered[0] = spnego.iov.IOVResBuffer(spnego.iov.BufferType.sign_only, b"sign X")
    with pytest.raises(BadMICError):
        s.unwrap_iov(tampered)

    # The unchanged message is accepted afterwards.
    res2 = s.unwrap_iov(res.buffers)
    assert res2.buffers[1].data == b"data"


def test_ntlm_reversible_truncated_signature(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    wrapped = c.wrap(b"data")
    with pytest.raises(BadMICError, match="Invalid Message integrity Check"):
        s.unwrap(wrapped.data[:8])

    assert s.unwrap(wrapped.data).data == b"data"


def test_ntlm_reversible_invalid_iov_still_raises(ntlm_cred):
    _, s = _reversible_pair(ntlm_cred)

    with pytest.raises(InvalidTokenError, match="unwrap_iov no IOV header buffer present"):
        s.unwrap_iov([b"data"])

    with pytest.raises(InvalidTokenError, match="unwrap_iov must only be used with 1 data IOV buffer"):
        s.unwrap_iov([(spnego.iov.BufferType.header, b""), b"", b""])


def test_ntlm_reversible_wrap_bytes_match_default(ntlm_cred):
    key = os.urandom(16)
    c, _ = _ntlm_pair(ntlm_cred, session_key=key)
    c_rev, _ = _reversible_pair(ntlm_cred, session_key=key)

    # Same key and same sequence numbers mean the sealed bytes must be byte for byte identical.
    assert c.wrap(b"same bytes").data == c_rev.wrap(b"same bytes").data
    assert c.sign(b"same bytes") == c_rev.sign(b"same bytes")


def test_ntlm_reversible_send_state_unaffected_by_receive_failure(ntlm_cred):
    key = os.urandom(16)
    c, s = _reversible_pair(ntlm_cred, session_key=key)
    c_ref, s_ref = _reversible_pair(ntlm_cred, session_key=key)
    c_legacy, s_legacy = _ntlm_pair(ntlm_cred, session_key=key)

    # Server receives a bad message while also sending, its outgoing stream must not change.
    c_msg = c.wrap(b"client")
    tampered = bytearray(c.wrap(b"client2").data)
    tampered[-1] ^= 0x01

    with pytest.raises(BadMICError):
        s.unwrap(bytes(tampered))

    server_wrap = s.wrap(b"server").data
    legacy_wrap = s_legacy.wrap(b"server").data

    # All three contexts have the same send history so the sealed bytes and signatures must be identical.
    assert server_wrap == s_ref.wrap(b"server").data
    assert server_wrap == legacy_wrap
    assert s.sign(b"server") == s_ref.sign(b"server")

    # The same holds for the client after a receive failure. Mirror the send history so the sequence numbers line up.
    c_ref.wrap(b"client")
    c_ref.wrap(b"client2")
    c_legacy.wrap(b"client")
    c_legacy.wrap(b"client2")

    s_reply = s.wrap(b"reply")
    bad_reply = bytearray(s_reply.data)
    bad_reply[-1] ^= 0x01
    with pytest.raises(BadMICError):
        c.unwrap(bytes(bad_reply))

    next_wrap = c.wrap(b"next").data
    assert next_wrap == c_ref.wrap(b"next").data
    assert next_wrap == c_legacy.wrap(b"next").data


def test_ntlm_reversible_iov_bytes_match_default(ntlm_cred):
    key = os.urandom(16)
    c, _ = _ntlm_pair(ntlm_cred, session_key=key)
    c_rev, _ = _reversible_pair(ntlm_cred, session_key=key)

    iov: typing.List[typing.Any] = [
        (spnego.iov.BufferType.sign_only, b"sign 1"),
        b"data",
        (spnego.iov.BufferType.data_readonly, b"sign 2"),
        spnego.iov.BufferType.header,
    ]
    default_res = c.wrap_iov(iov)
    reversible_res = c_rev.wrap_iov(iov)

    assert [b.type for b in default_res.buffers] == [b.type for b in reversible_res.buffers]
    assert [b.data for b in default_res.buffers] == [b.data for b in reversible_res.buffers]


def test_ntlm_reversible_recovery_state_is_history_independent(ntlm_cred, monkeypatch):
    key = os.urandom(16)

    def new_pair() -> typing.Tuple[ntlm.NTLMProxy, ntlm.NTLMProxy]:
        return _reversible_pair(ntlm_cred, session_key=key)

    def exercise(history_size: int) -> int:
        c, s = new_pair()
        handle = _in_handle(s)

        # Process the bulk of the history first. The message is large enough to be split across many sends.
        chunk = 8 * 1024
        for _ in range(history_size // chunk):
            assert s.unwrap(c.wrap(b"h" * chunk).data).data == b"h" * chunk

        snapshot_before = handle.snapshot()
        state_size = len(snapshot_before[0])

        # Count how many bytes the recovery path actually pushes through the RC4 state for the failing and retried
        # message. This is the extra work a rollback costs.
        processed = []
        original_update = handle.update

        def tracked_update(data: bytes) -> bytes:
            processed.append(len(data))
            return original_update(data)

        monkeypatch.setattr(handle, "update", tracked_update)

        message = b"m" * 32
        wrapped = c.wrap(message)
        tampered = bytearray(wrapped.data)
        tampered[-1] ^= 0x01

        with pytest.raises(BadMICError):
            s.unwrap(bytes(tampered))

        assert handle.snapshot() == snapshot_before

        assert s.unwrap(wrapped.data).data == message
        assert len(handle.snapshot()[0]) == state_size

        # Only the failing message and the retried message were processed, no history was replayed. Each message costs
        # its ciphertext plus the fixed 8 byte ESS checksum update, so the extra work only grows with the message.
        assert processed == [len(message), 8, len(message), 8]

        return state_size

    small_state = exercise(64 * 1024)
    large_state = exercise(8 * 1024 * 1024)

    # The persistent recovery state is the same size regardless of how much history was processed.
    assert small_state == large_state == 256


def test_ntlm_reversible_requires_ess(ntlm_cred, monkeypatch):
    # Without ESS there is no per direction RC4 stream to rewind so the mode must stay fail-closed.
    monkeypatch.setenv("LM_COMPAT_LEVEL", "0")
    c, s = _reversible_pair(ntlm_cred)

    assert s.options & REVERSIBLE
    assert not s._receive_can_rollback
    assert not _in_handle(s).supports_snapshot

    wrapped = c.wrap(b"data")
    tampered = bytearray(wrapped.data)
    tampered[-1] ^= 0xFF

    with pytest.raises(BadMICError):
        s.unwrap(bytes(tampered))

    with pytest.raises(BadMICError):
        s.unwrap(wrapped.data)


def test_ntlm_reversible_stream_iov(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    wrapped = c.wrap(b"streamed")
    stream = wrapped.data
    tampered = bytearray(stream)
    tampered[-1] ^= 0x01

    with pytest.raises(BadMICError):
        s.unwrap_iov([(spnego.iov.BufferType.stream, bytes(tampered)), spnego.iov.BufferType.data])

    res = s.unwrap_iov([(spnego.iov.BufferType.stream, stream), spnego.iov.BufferType.data])
    assert res.buffers[1].data == b"streamed"


def test_ntlm_reversible_invalid_iov_keeps_position(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)
    handle = _in_handle(s)
    seq_before = s._NTLMProxy__seq_num_in  # type: ignore[attr-defined]
    snapshot_before = handle.snapshot()

    with pytest.raises(InvalidTokenError, match="unwrap_iov no IOV header buffer present"):
        s.unwrap_iov([b"data"])

    with pytest.raises(InvalidTokenError, match="unwrap_iov unsupported IOV buffer type padding"):
        s.unwrap_iov([(spnego.iov.BufferType.header, b""), b"", (spnego.iov.BufferType.padding, b"")])

    assert s._NTLMProxy__seq_num_in == seq_before  # type: ignore[attr-defined]
    assert handle.snapshot() == snapshot_before


def test_ntlm_reversible_success_advances_once(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    start = s._NTLMProxy__seq_num_in  # type: ignore[attr-defined]
    s.unwrap(c.wrap(b"a").data)
    assert s._NTLMProxy__seq_num_in == start + 1  # type: ignore[attr-defined]

    msg = c.wrap(b"b")
    s.unwrap_winrm(msg.data[:16], msg.data[16:])
    assert s._NTLMProxy__seq_num_in == start + 2  # type: ignore[attr-defined]

    msg_iov, _ = _wrap_iov_message(c, b"c")
    s.unwrap_iov(msg_iov)
    assert s._NTLMProxy__seq_num_in == start + 3  # type: ignore[attr-defined]

    sig = c.sign(b"d")
    s.verify(b"d", sig)
    assert s._NTLMProxy__seq_num_in == start + 4  # type: ignore[attr-defined]


def test_ntlm_reversible_negotiate_end_to_end(ntlm_cred):
    options = spnego.NegotiateOptions.use_negotiate | REVERSIBLE
    c = spnego.client(ntlm_cred[0], ntlm_cred[1], hostname=socket.gethostname(), protocol="negotiate", options=options)
    s = spnego.server(protocol="negotiate", options=options)

    token = None
    for _ in range(10):
        token = c.step(token)
        if c.complete:
            break
        token = s.step(token)

    assert c.complete
    assert s.complete

    # The NTLM fallback context has the rollback enabled.
    assert s._context._receive_can_rollback  # type: ignore[attr-defined]

    wrapped = c.wrap(b"spnego payload")
    tampered = bytearray(wrapped.data)
    tampered[-1] ^= 0x01

    with pytest.raises(BadMICError):
        s.unwrap(bytes(tampered))

    assert s.unwrap(wrapped.data).data == b"spnego payload"


def test_ntlm_reversible_verify_interleaved_with_unwrap(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    # Alternate a sign/verify MIC with wrapped messages. Every path consumes the same keystream and sequence number.
    sig = c.sign(b"mic 1")
    assert s.verify(b"mic 1", sig) == 0

    assert s.unwrap(c.wrap(b"wrapped 1").data).data == b"wrapped 1"

    # A failed verify in between does not disturb either stream. The MIC is corrupted in transit and the sender
    # retries the original message without signing anything new.
    sig2 = c.sign(b"mic 2")
    corrupted_sig = bytearray(sig2)
    corrupted_sig[4] ^= 0x01
    with pytest.raises(BadMICError):
        s.verify(b"mic 2", bytes(corrupted_sig))

    assert s.verify(b"mic 2", sig2) == 0

    msg = c.wrap(b"wrapped 2")
    tampered = bytearray(msg.data)
    tampered[-1] ^= 0x01
    with pytest.raises(BadMICError):
        s.unwrap(bytes(tampered))

    assert s.unwrap(msg.data).data == b"wrapped 2"


def test_ntlm_reversible_client_receive_rollback(ntlm_cred):
    c, s = _reversible_pair(ntlm_cred)

    # Both directions of a completed context opt in.
    assert c._receive_can_rollback and s._receive_can_rollback

    wrapped = s.wrap(b"server to client")
    tampered = bytearray(wrapped.data)
    tampered[-1] ^= 0x01

    with pytest.raises(BadMICError):
        c.unwrap(bytes(tampered))

    assert c.unwrap(wrapped.data).data == b"server to client"


def test_ntlm_reversible_multi_round_send_stability(ntlm_cred):
    key = os.urandom(16)
    c, s = _reversible_pair(ntlm_cred, session_key=key)
    c_ref, s_ref = _reversible_pair(ntlm_cred, session_key=key)

    for i in range(20):
        # Client sends, server receives a corrupted copy then the original.
        plain = b"round %d" % i
        wrapped = c.wrap(plain)
        tampered = bytearray(wrapped.data)
        tampered[-1] ^= 0x01

        with pytest.raises(BadMICError):
            s.unwrap(bytes(tampered))
        assert s.unwrap(wrapped.data).data == plain

        # The server send stream must have produced exactly what the reference session produced at the same point.
        server_msg = s.wrap(b"reply %d" % i).data
        assert server_msg == s_ref.wrap(b"reply %d" % i).data
