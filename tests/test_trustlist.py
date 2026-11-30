"""Liste di fiducia (ETSI TS 119 612): lettura, stato nel tempo e ricerca dell'emittente."""

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certool.core.errors import FormatNotRecognizedError
from certool.core.trustlist import Match, Verdict, find_issuer, parse_trust_list

DER = serialization.Encoding.DER
NS = "http://uri.etsi.org/02231/v2#"
SVC = "http://uri.etsi.org/TrstSvc/Svctype/"
ST = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"
GRANTED, WITHDRAWN = ST + "granted", ST + "withdrawn"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
ISSUED = datetime(2024, 3, 1, tzinfo=UTC)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@dataclass
class Ca:
    key: ec.EllipticCurvePrivateKey
    cert: x509.Certificate


def make_ca(cn: str = "CA Qualificata Prova") -> Ca:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2020, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2035, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    return Ca(key, cert)


def make_leaf(
    ca: Ca, *, aki: bool = True, issuer_name: x509.Name | None = None
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mario Rossi")]))
        .issuer_name(issuer_name or ca.cert.subject)
        .public_key(key.public_key())
        .serial_number(77)
        .not_valid_before(ISSUED)
        .not_valid_after(ISSUED + timedelta(days=700))
    )
    if aki:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()), False
        )
    return builder.sign(ca.key, hashes.SHA256())


def identity(
    ca: Ca | None = None, *, cert: bool = True, name: bool = True, ski: bool = True,
    subject: str | None = None,
) -> str:  # fmt: skip
    parts = []
    if ca is not None and cert:
        parts.append(
            f"<DigitalId><X509Certificate>{b64(ca.cert.public_bytes(DER))}</X509Certificate></DigitalId>"
        )
    if name:
        text = subject or (ca.cert.subject.rfc4514_string() if ca else "CN=Altro")
        parts.append(f"<DigitalId><X509SubjectName>{text}</X509SubjectName></DigitalId>")
    if ski and ca is not None:
        digest = x509.SubjectKeyIdentifier.from_public_key(ca.key.public_key()).digest
        parts.append(f"<DigitalId><X509SKI>{b64(digest)}</X509SKI></DigitalId>")
    return f"<ServiceDigitalIdentity>{''.join(parts)}</ServiceDigitalIdentity>"


def service(
    ident: str,
    *,
    type_code: str = "CA/QC",
    status: str = GRANTED,
    start: str = "2020-01-01T00:00:00Z",
    history: list[tuple[str, str]] | None = None,
    extensions: str = "",
    name: str = "Servizio di prova",
) -> str:
    past = "".join(
        f"<ServiceHistoryInstance><ServiceTypeIdentifier>{SVC}{type_code}</ServiceTypeIdentifier>"
        f"<ServiceName><Name xml:lang='en'>{name}</Name></ServiceName>{ident}"
        f"<ServiceStatus>{s}</ServiceStatus><StatusStartingTime>{t}</StatusStartingTime>"
        "</ServiceHistoryInstance>"
        for s, t in (history or [])
    )
    return (
        "<TSPService><ServiceInformation>"
        f"<ServiceTypeIdentifier>{SVC}{type_code}</ServiceTypeIdentifier>"
        f"<ServiceName><Name xml:lang='it'>{name} (it)</Name><Name xml:lang='en'>{name}</Name></ServiceName>"
        f"{ident}<ServiceStatus>{status}</ServiceStatus>"
        f"<StatusStartingTime>{start}</StatusStartingTime>{extensions}"
        f"</ServiceInformation><ServiceHistory>{past}</ServiceHistory></TSPService>"
    )


def provider(*services: str, name: str = "Esempio QTSP S.p.A.", trade: str = "Esempio") -> str:
    return (
        "<TrustServiceProvider><TSPInformation>"
        f"<TSPName><Name xml:lang='it'>{name} (it)</Name><Name xml:lang='en'>{name}</Name></TSPName>"
        f"<TSPTradeName><Name xml:lang='en'>{trade}</Name></TSPTradeName>"
        f"</TSPInformation><TSPServices>{''.join(services)}</TSPServices></TrustServiceProvider>"
    )


def tsl(
    *providers: str,
    territory: str = "IT",
    pointers: str = "",
    next_update: str = "2026-11-01T00:00:00Z",
    signature: bool = True,
    issued: str = "2026-05-01T00:00:00Z",
) -> bytes:
    body = (
        f"<?xml version='1.0' encoding='UTF-8'?><TrustServiceStatusList xmlns='{NS}' "
        "xmlns:ds='http://www.w3.org/2000/09/xmldsig#'>"
        "<SchemeInformation><TSLVersionIdentifier>5</TSLVersionIdentifier>"
        "<TSLSequenceNumber>12</TSLSequenceNumber>"
        "<TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>"
        "<SchemeOperatorName><Name xml:lang='it'>Agenzia (it)</Name>"
        "<Name xml:lang='en'>Agency</Name></SchemeOperatorName>"
        f"<SchemeTerritory>{territory}</SchemeTerritory>"
        f"<ListIssueDateTime>{issued}</ListIssueDateTime>"
        f"<NextUpdate><dateTime>{next_update}</dateTime></NextUpdate>{pointers}"
        "</SchemeInformation>"
        f"<TrustServiceProviderList>{''.join(providers)}</TrustServiceProviderList>"
        + ("<ds:Signature><ds:SignedInfo/></ds:Signature>" if signature else "")
        + "</TrustServiceStatusList>"
    )
    return body.encode("utf-8")


# --- lettura ---


def test_campi_della_lista_e_del_servizio() -> None:
    ca = make_ca()
    extension = (
        "<ServiceInformationExtensions><Extension Critical='true'><AdditionalServiceInformation>"
        "<URI>http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</URI>"
        "</AdditionalServiceInformation></Extension><Extension>"
        "<Qualifications xmlns='http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#'>"
        "<QualificationElement><Qualifiers><Qualifier uri='http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithSSCD'/>"
        "</Qualifiers></QualificationElement></Qualifications></Extension></ServiceInformationExtensions>"
    )
    data = tsl(provider(service(identity(ca), extensions=extension)))
    parsed = parse_trust_list(data)
    assert parsed.territory == "IT" and parsed.operator == "Agency"
    assert parsed.sequence_number == 12 and parsed.signed
    assert parsed.issued == datetime(2026, 5, 1, tzinfo=UTC)
    assert parsed.next_update == datetime(2026, 11, 1, tzinfo=UTC)
    assert not parsed.expired(NOW) and parsed.expired(datetime(2026, 12, 1, tzinfo=UTC))
    assert parsed.size == len(data) and len(parsed.sha256) == 64
    (prov,) = parsed.providers
    assert prov.name == "Esempio QTSP S.p.A." and prov.trade_names == ("Esempio",)
    (svc,) = prov.services
    assert svc.name == "Servizio di prova" and svc.type_code == "CA/QC" and svc.is_qualified_ca
    assert svc.type_label == "Emissione di certificati qualificati (CA/QC)"
    assert svc.current.code == "granted" and svc.current.label == "concesso (qualificato)"
    assert svc.current.active and svc.purposes() == ("firme elettroniche qualificate",)
    assert svc.qualifiers == ("http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithSSCD",)
    assert svc.identity.certificates == (ca.cert.public_bytes(DER),)
    assert svc.identity.subject_names == ("CN=CA Qualificata Prova",)
    assert len(svc.identity.key_identifiers) == 1


def test_lista_non_firmata_e_tipi_di_servizio_sconosciuti() -> None:
    data = tsl(provider(service(identity(), type_code="Qualcosa/Di/Nuovo")), signature=False)
    parsed = parse_trust_list(data)
    assert not parsed.signed
    svc = parsed.providers[0].services[0]
    assert svc.type_label == "Qualcosa/Di/Nuovo" and not svc.is_qualified_ca


def test_stato_nel_tempo() -> None:
    svc = (
        parse_trust_list(
            tsl(
                provider(
                    service(
                        identity(),
                        status=WITHDRAWN,
                        start="2025-06-01T00:00:00Z",
                        history=[
                            (GRANTED, "2020-01-01T00:00:00Z"),
                            (ST + "recognisedatnationallevel", "2018-01-01T00:00:00Z"),
                        ],
                    )
                )
            )
        )
        .providers[0]
        .services[0]
    )
    assert [p.code for p in svc.history] == [
        "recognisedatnationallevel",
        "granted",
    ]  # dal più antico
    assert svc.status_at(datetime(2017, 1, 1, tzinfo=UTC)) is None
    assert svc.status_at(datetime(2019, 1, 1, tzinfo=UTC)).code == "recognisedatnationallevel"  # type: ignore[union-attr]
    assert svc.status_at(datetime(2024, 3, 1, tzinfo=UTC)).code == "granted"  # type: ignore[union-attr]
    assert svc.status_at(NOW).code == "withdrawn" and not svc.status_at(NOW).active  # type: ignore[union-attr]
    assert svc.status_at(svc.current.start).code == "withdrawn"  # type: ignore[union-attr]


def test_lista_principale_con_i_puntatori() -> None:
    ca = make_ca("Firmatario della lista")
    pointers = (
        "<PointersToOtherTSL><OtherTSLPointer>"
        "<ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>"
        f"<X509Certificate>{b64(ca.cert.public_bytes(DER))}</X509Certificate>"
        "</DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>"
        "<TSLLocation>https://tsl.example.test/it.xml</TSLLocation>"
        "<AdditionalInformation><OtherInformation><TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType></OtherInformation>"
        "<OtherInformation><SchemeOperatorName><Name xml:lang='en'>Agency IT</Name></SchemeOperatorName></OtherInformation>"
        "<OtherInformation><SchemeTerritory>IT</SchemeTerritory></OtherInformation>"
        "<OtherInformation><MimeType xmlns='http://uri.etsi.org/02231/v2/additionaltypes#'>application/vnd.etsi.tsl+xml</MimeType></OtherInformation>"
        "</AdditionalInformation></OtherTSLPointer></PointersToOtherTSL>"
    )
    parsed = parse_trust_list(tsl(territory="EU", pointers=pointers))
    assert parsed.is_list_of_lists and parsed.providers == ()
    (pointer,) = parsed.pointers
    assert pointer.url == "https://tsl.example.test/it.xml"
    assert (pointer.territory, pointer.operator) == ("IT", "Agency IT")
    assert pointer.mime_type == "application/vnd.etsi.tsl+xml"
    assert pointer.certificates == (ca.cert.public_bytes(DER),)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"non e' xml",
        b"<a><b></a>",
        b"<?xml version='1.0'?><html/>",
        f"<TrustServiceStatusList xmlns='{NS}'/>".encode(),
    ],
)
def test_file_non_validi(data: bytes) -> None:
    with pytest.raises(FormatNotRecognizedError):
        parse_trust_list(data)


def test_entita_xml_non_si_espandono() -> None:
    bomb = (
        b"<?xml version='1.0'?><!DOCTYPE lolz [<!ENTITY a 'aaaaaaaaaa'>"
        b"<!ENTITY b '&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;'>]><lolz>&b;&b;&b;</lolz>"
    )
    with pytest.raises(FormatNotRecognizedError):
        parse_trust_list(bomb)
    external = (
        b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>"
        b"<TrustServiceStatusList>&e;</TrustServiceStatusList>"
    )
    with pytest.raises(FormatNotRecognizedError):
        parse_trust_list(external)


def test_servizi_incompleti_si_saltano_senza_errori() -> None:
    broken = "<TSPService><ServiceInformation><ServiceTypeIdentifier>x</ServiceTypeIdentifier></ServiceInformation></TSPService>"
    ca = make_ca()
    parsed = parse_trust_list(tsl(provider(broken, service(identity(ca)))))
    assert len(parsed.providers[0].services) == 1
    bad_cert = "<ServiceDigitalIdentity><DigitalId><X509Certificate>@@@</X509Certificate></DigitalId></ServiceDigitalIdentity>"
    ok = parse_trust_list(tsl(provider(service(bad_cert))))
    assert ok.providers[0].services[0].identity.certificates == ()


# --- ricerca dell'emittente ---


def lists_for(*providers: str, **kw: object) -> list:  # type: ignore[type-arg]
    return [parse_trust_list(tsl(*providers, **kw))]  # type: ignore[arg-type]


def test_riconosciuto_per_identificativo_della_chiave_e_per_nome() -> None:
    ca = make_ca()
    leaf = make_leaf(ca)
    by_ski = lists_for(provider(service(identity(ca, cert=False, name=False))))
    result = find_issuer(by_ski, leaf, NOW)
    assert result.verdict is Verdict.QUALIFIED
    assert result.hits[0].via is Match.KEY_IDENTIFIER and result.hits[0].qualified_now
    assert result.hits[0].list_territory == "IT" and result.lists_used == 1
    by_name = lists_for(provider(service(identity(ca, cert=False, ski=False))))
    assert find_issuer(by_name, leaf, NOW).hits[0].via is Match.SUBJECT_NAME
    # senza AKI nel certificato, il nome dell'emittente basta
    no_aki = make_leaf(ca, aki=False)
    assert find_issuer(by_name, no_aki, NOW).verdict is Verdict.QUALIFIED
    assert find_issuer(by_ski, no_aki, NOW).verdict is Verdict.NOT_FOUND  # solo SKI e niente AKI


def test_riconosciuto_dal_certificato_dell_emittente_se_si_ha() -> None:
    ca = make_ca()
    leaf = make_leaf(ca)
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Altro nome")])
    renamed = make_leaf(ca, aki=False, issuer_name=other_name)  # AKI e nome non corrispondono
    lists = lists_for(provider(service(identity(ca, name=False, ski=False))))
    assert find_issuer(lists, renamed, NOW).verdict is Verdict.NOT_FOUND
    result = find_issuer(lists, renamed, NOW, issuers=[ca.cert])
    assert result.verdict is Verdict.QUALIFIED and result.hits[0].via is Match.CERTIFICATE
    assert find_issuer(lists, leaf, NOW).hits[0].via is Match.KEY_IDENTIFIER


def test_stessa_chiave_in_un_altro_certificato_del_servizio() -> None:
    ca = make_ca()
    reissued = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Nuovo nome")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Nuovo nome")]))
        .public_key(ca.key.public_key())
        .serial_number(9)
        .not_valid_before(datetime(2022, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2040, 1, 1, tzinfo=UTC))
        .sign(ca.key, hashes.SHA256())
    )
    ident = f"<ServiceDigitalIdentity><DigitalId><X509Certificate>{b64(reissued.public_bytes(DER))}</X509Certificate></DigitalId></ServiceDigitalIdentity>"
    lists = lists_for(provider(service(ident)))
    result = find_issuer(lists, make_leaf(ca), NOW, issuers=[ca.cert])
    assert result.hits[0].via is Match.PUBLIC_KEY and result.verdict is Verdict.QUALIFIED


def test_il_certificato_cercato_puo_essere_la_ca_stessa() -> None:
    ca = make_ca()
    lists = lists_for(provider(service(identity(ca))))
    result = find_issuer(lists, ca.cert, NOW)
    assert result.hits[0].via is Match.CERTIFICATE


def test_servizio_ritirato_oggi_ma_concesso_all_emissione() -> None:
    ca = make_ca()
    lists = lists_for(
        provider(
            service(
                identity(ca),
                status=WITHDRAWN,
                start="2025-06-01T00:00:00Z",
                history=[(GRANTED, "2020-01-01T00:00:00Z")],
            )
        )
    )
    result = find_issuer(lists, make_leaf(ca), NOW)
    assert result.verdict is Verdict.QUALIFIED_STATUS_LOST
    hit = result.hits[0]
    assert not hit.qualified_now and hit.qualified_at_issuance
    assert hit.status_at_date.code == "withdrawn" and hit.status_at_issuance.code == "granted"  # type: ignore[union-attr]
    assert result.issuance == ISSUED and result.date == NOW
    earlier = find_issuer(lists, make_leaf(ca), datetime(2024, 6, 1, tzinfo=UTC))
    assert earlier.verdict is Verdict.QUALIFIED  # alla data scelta era ancora concesso


def test_servizio_non_qualificato_e_servizi_di_altro_tipo() -> None:
    ca = make_ca()
    pkc = lists_for(
        provider(service(identity(ca), type_code="CA/PKC", status=ST + "recognisedatnationallevel"))
    )
    assert find_issuer(pkc, make_leaf(ca), NOW).verdict is Verdict.NOT_QUALIFIED
    mixed = lists_for(provider(service(identity(ca), type_code="TSA/QTST"), service(identity(ca))))
    result = find_issuer(mixed, make_leaf(ca), NOW)
    assert result.verdict is Verdict.QUALIFIED and len(result.hits) == 2
    assert result.hits[0].service.is_qualified_ca  # i servizi CA/QC prima, a parità di forza


def test_non_presente_o_servizio_non_ancora_iniziato() -> None:
    ca = make_ca()
    other = make_ca("Un'altra CA")
    lists = lists_for(provider(service(identity(other))))
    assert find_issuer(lists, make_leaf(ca), NOW).verdict is Verdict.NOT_FOUND
    assert find_issuer([], make_leaf(ca), NOW).verdict is Verdict.NOT_FOUND
    late = lists_for(provider(service(identity(ca), start="2025-01-01T00:00:00Z")))
    result = find_issuer(late, make_leaf(ca), NOW)
    assert result.hits[0].status_at_issuance is None  # all'emissione il servizio non c'era
    assert result.verdict is Verdict.QUALIFIED  # oggi sì
    assert not result.hits[0].qualified_at_issuance


def test_piu_liste_e_nessun_doppione() -> None:
    ca = make_ca()
    italy = parse_trust_list(tsl(provider(service(identity(ca))), territory="IT"))
    spain = parse_trust_list(tsl(provider(service(identity(ca), name="Altro")), territory="ES"))
    result = find_issuer([italy, spain], make_leaf(ca), NOW)
    assert {h.list_territory for h in result.hits} == {"IT", "ES"} and result.lists_used == 2
    # lo stesso servizio trovato per più strade conta una volta
    assert len(find_issuer([italy], make_leaf(ca), NOW, issuers=[ca.cert]).hits) == 1


def test_confronto_dei_nomi_ignora_maiuscole_e_virgole() -> None:
    ca = make_ca("CA Prova")
    ident = "<ServiceDigitalIdentity><DigitalId><X509SubjectName>cn=ca   PROVA</X509SubjectName></DigitalId></ServiceDigitalIdentity>"
    lists = lists_for(provider(service(ident)))
    assert find_issuer(lists, make_leaf(ca), NOW).hits[0].via is Match.SUBJECT_NAME
