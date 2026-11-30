"""Emittente mancante dal file: l'utente sceglie il file della CA."""

# ruff: noqa: F811  (le fixture importate da test_revocation_service compaiono come argomenti)

from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from certool.core.errors import FormatNotRecognizedError
from certool.core.revocation import RevocationStatus
from certool.infrastructure.files import FileAccessError
from certool.services.revocation import RevocationError, check_crl, plan_revocation_check
from test_revocation_service import (
    NOW,
    URL1,
    FakeNetwork,
    _cert,
    _crl_bytes,
    _p12,
    pki,  # noqa: F401 - fixture
)

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER


def _ca_file(tmp_path: Path, pki: dict[str, Any], name: str = "ca.cer", der: bool = True) -> Path:
    path = tmp_path / name
    path.write_bytes(pki["ca"].public_bytes(DER if der else PEM))
    return path


def test_senza_il_file_della_ca_il_piano_lo_segnala(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    plan = plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0)
    assert plan.issuer_missing
    assert plan.issuer_name == "CN=CA"
    assert not plan.can_check_crl


@pytest.mark.parametrize("der", [True, False])
def test_il_file_della_ca_risolve_l_emittente_mancante(
    pki: dict[str, Any],  # noqa: F811
    tmp_path: Path,
    der: bool,
) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    plan = plan_revocation_check(path, "pw", 0, [_ca_file(tmp_path, pki, der=der)])
    assert plan.can_check_crl
    assert plan.problem is None
    assert not plan.issuer_missing


def test_verifica_completa_con_il_file_della_ca(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    path = _p12(tmp_path, pki, with_ca=False)
    ca_file = _ca_file(tmp_path, pki)
    plan = plan_revocation_check(path, "pw", 0, [ca_file])
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"], revoked=(77,))})
    outcome = check_crl(plan, path, "pw", 0, extra_issuer_files=[ca_file], fetch=fake, now=NOW)
    assert outcome.check.status is RevocationStatus.REVOKED
    assert outcome.check.signature_valid  # firma verificata con la CA caricata
    assert [call[0] for call in fake.calls] == [URL1]


def test_file_scelto_senza_l_emittente_giusto(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    path = _p12(tmp_path, pki, with_ca=False)
    other_key = rsa.generate_private_key(65537, 2048)
    other = _cert("Altra CA", other_key, "Altra CA", other_key, 9, [])
    wrong = tmp_path / "altra.cer"
    wrong.write_bytes(other.public_bytes(DER))
    plan = plan_revocation_check(path, "pw", 0, [wrong])
    assert plan.issuer_missing  # si può riprovare con un altro file
    assert plan.problem is not None
    assert "Il file scelto non contiene il certificato dell'emittente (CN=CA)" in plan.problem
    assert not plan.can_check_crl


def test_ca_con_lo_stesso_nome_ma_chiave_diversa_non_vale(
    pki: dict[str, Any],  # noqa: F811
    tmp_path: Path,
) -> None:
    path = _p12(tmp_path, pki, with_ca=False)
    fake_key = rsa.generate_private_key(65537, 2048)
    impostor = _cert("CA", fake_key, "CA", fake_key, 1, [])  # stesso nome, altra chiave
    ca_file = tmp_path / "falsa.cer"
    ca_file.write_bytes(impostor.public_bytes(DER))
    plan = plan_revocation_check(path, "pw", 0, [ca_file])
    assert not plan.can_check_crl  # la firma non torna: non è l'emittente
    assert plan.problem is not None


def test_un_file_che_non_e_un_certificato(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    junk = tmp_path / "x.txt"
    junk.write_text("non sono un certificato")
    with pytest.raises(FormatNotRecognizedError):
        plan_revocation_check(_p12(tmp_path, pki, with_ca=False), "pw", 0, [junk])


def test_file_della_ca_inesistente(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    path = _p12(tmp_path, pki, with_ca=False)
    with pytest.raises(FileAccessError):
        plan_revocation_check(path, "pw", 0, [tmp_path / "manca.cer"])


def test_senza_url_non_si_chiede_la_ca(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    """Se il certificato non ha punti di distribuzione, chiedere la CA sarebbe inutile."""
    bare = _cert("Senza", ec.generate_private_key(ec.SECP256R1()), "CA", pki["ca_key"], 5, [])
    path = tmp_path / "b.pem"
    path.write_bytes(bare.public_bytes(PEM))
    plan = plan_revocation_check(path, None, 0)
    assert not plan.issuer_missing
    assert plan.problem is not None
    assert "nessun punto di distribuzione" in plan.problem


def test_radice_autofirmata_non_chiede_la_ca(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    path = tmp_path / "root.pem"
    path.write_bytes(pki["ca"].public_bytes(PEM))
    plan = plan_revocation_check(path, None, 0)
    assert not plan.issuer_missing
    assert plan.problem is not None
    assert "radice autofirmata" in plan.problem


def test_l_indice_resta_quello_del_file_principale(pki: dict[str, Any], tmp_path: Path) -> None:  # noqa: F811
    """I certificati del file della CA stanno in coda: non si possono scegliere come bersaglio."""
    path = _p12(tmp_path, pki, with_ca=False)
    ca_file = _ca_file(tmp_path, pki)
    with pytest.raises(RevocationError, match="non è presente"):
        plan_revocation_check(path, "pw", 1, [ca_file])  # l'indice 1 è la CA aggiuntiva
    plan = plan_revocation_check(path, "pw", 0, [ca_file])
    fake = FakeNetwork({URL1: _crl_bytes(pki["ca_key"])})
    with pytest.raises(RevocationError, match="non è presente"):
        check_crl(plan, path, "pw", 1, extra_issuer_files=[ca_file], fetch=fake, now=NOW)
    assert fake.calls == []


def test_caricare_la_ca_non_usa_la_rete(
    pki: dict[str, Any],  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("il piano non deve usare la rete")

    monkeypatch.setattr("certool.infrastructure.network.fetch", forbidden)
    path = _p12(tmp_path, pki, with_ca=False)
    plan_revocation_check(path, "pw", 0, [_ca_file(tmp_path, pki)])
