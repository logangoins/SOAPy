from unittest.mock import Mock, call

import pytest

from src.ms_nns import NNS


@pytest.mark.parametrize("size", [1, 63 * 1024, 63 * 1024 + 1, 130 * 1024])
def test_sendall_splits_data_into_bounded_frames(size):
    client = object.__new__(NNS)
    client._sock = Mock()
    client._auth_protocol = "kerberos"
    client._session_key = object()
    client._sequence = 7
    client._gss = Mock()
    client._gss.GSS_Wrap_LDAP.side_effect = lambda key, data, sequence: (data, b"signature")

    payload = (bytes(range(256)) * ((size + 255) // 256))[:size]
    client.sendall(payload)

    frames = [entry.args[0] for entry in client._sock.sendall.call_args_list]
    chunks = [frame[4 + len(b"signature") :] for frame in frames]
    assert b"".join(chunks) == payload
    assert all(0 < len(chunk) <= 63 * 1024 for chunk in chunks)
    assert all(int.from_bytes(frame[:4], "little") == len(frame[4:]) <= 64 * 1024 for frame in frames)
    assert client._gss.GSS_Wrap_LDAP.call_args_list == [
        call(client._session_key, chunk, sequence)
        for sequence, chunk in enumerate(chunks, start=7)
    ]
    assert client._sequence == 7 + len(frames)
