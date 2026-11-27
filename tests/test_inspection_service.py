from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from certool.core.errors import (
    FormatNotRecognizedError,
    Pkcs12PasswordError,
    Pkcs12PasswordRequiredError,
)
from certool.infrastructure.files import FileAccessError
from certool.services.inspection import inspect_bytes, inspect_file


def test_pem(self_signed_cert: x509.Certificate) -> None:
    result = inspect_bytes(self_signed_cert.public_bytes(serialization.Encoding.PEM), "a.pem")
    assert result.source_format == "PEM"
    assert len(result.certificates) == 1
    assert not result.has_private_key


def test_der_da_file(self_signed_cert: x509.Certificate, tmp_path: Path) -> None:
    path = tmp_path / "a.cer"
    path.write_bytes(self_signed_cert.public_bytes(serialization.Encoding.DER))
    result = inspect_file(path)
    assert result.source_format == "DER"
    assert result.file_name == "a.cer"


def test_p12_con_password(rsa_key: rsa.RSAPrivateKey, self_signed_cert: x509.Certificate) -> None:
    data = pkcs12.serialize_key_and_certificates(
        b"nome", rsa_key, self_signed_cert, None, serialization.BestAvailableEncryption(b"pw")
    )
    with pytest.raises(Pkcs12PasswordRequiredError):
        inspect_bytes(data, "a.p12")
    with pytest.raises(Pkcs12PasswordError):
        inspect_bytes(data, "a.p12", "sbagliata")
    result = inspect_bytes(data, "a.p12", "pw")
    assert result.source_format == "P12"
    assert result.has_private_key
    assert result.private_key_info is not None
    assert result.private_key_info.size_bits == 2048
    assert result.friendly_name == "nome"


def test_formato_sconosciuto() -> None:
    with pytest.raises(FormatNotRecognizedError):
        inspect_bytes(b"ciao", "a.txt")


def test_file_inesistente(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError, match="non esiste"):
        inspect_file(tmp_path / "manca.pem")
