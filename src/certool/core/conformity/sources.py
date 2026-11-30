"""Registro delle fonti normative con le etichette leggibili (docs/controlli-etsi.md, §0.5).

Nessun messaggio, rapporto o suggerimento dell'app mostra le sigle interne del progetto
(A01, B04, D03a...): ogni fonte ha una chiave tecnica stabile e due etichette, una breve
per i messaggi e una estesa per il dettaglio e l'esportazione.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    label: str  # etichetta breve, nei messaggi
    title: str  # titolo esteso, nel dettaglio e nell'esportazione
    short_title: str = ""  # titolo breve, nelle citazioni
    latest: str = ""  # ultima edizione letta (vuoto se la fonte non ha edizioni)
    regulation: str = ""  # edizione richiamata dal Reg. di esecuzione (UE) 2025/1943


@dataclass(frozen=True)
class Citation:
    """Un riferimento normativo già pronto da mostrare."""

    source_key: str
    label: str
    title: str
    edition: str  # versione della norma, vuota se la fonte non ne ha
    requirement: str  # identificativi dei requisiti, es. «NAT-4.2.4-1»

    @property
    def short(self) -> str:
        version = f" {self.edition}" if self.edition else ""
        return f"{self.label}{version}, {self.requirement}"


SOURCES: dict[str, Source] = {
    s.key: s
    for s in (
        Source(
            "eidas",
            "Reg. (UE) n. 910/2014 (eIDAS)",
            "Regolamento (UE) n. 910/2014 del Parlamento europeo e del Consiglio, del 23 luglio "
            "2014, in materia di identificazione elettronica e servizi fiduciari per le "
            "transazioni elettroniche nel mercato interno (testo consolidato)",
        ),
        Source(
            "ri_2025_1943",
            "Reg. di esecuzione (UE) 2025/1943",
            "Regolamento di esecuzione (UE) 2025/1943 della Commissione, del 29 settembre 2025, "
            "recante modalità di applicazione del regolamento (UE) n. 910/2014 per quanto "
            "riguarda le norme di riferimento applicabili ai certificati qualificati di firme "
            "elettroniche e ai certificati qualificati di sigilli elettronici",
        ),
        Source(
            "en_319_412_1",
            "ETSI EN 319 412-1",
            "ETSI EN 319 412-1 – Electronic Signatures and Trust Infrastructures (ESI); "
            "Certificate Profiles; Part 1: Overview and common data structures",
            "Overview and common data structures",
            "V1.7.1",
            "V1.6.1",
        ),
        Source(
            "en_319_412_2",
            "ETSI EN 319 412-2",
            "ETSI EN 319 412-2 – ESI; Certificate Profiles; Part 2: Certificate profile for "
            "certificates issued to natural persons",
            "Certificate profile for natural persons",
            "V2.5.1",
            "V2.4.1",
        ),
        Source(
            "en_319_412_3",
            "ETSI EN 319 412-3",
            "ETSI EN 319 412-3 – ESI; Certificate Profiles; Part 3: Certificate profile for "
            "certificates issued to legal persons",
            "Certificate profile for legal persons",
            "V1.4.1",
            "V1.3.1",
        ),
        Source(
            "en_319_412_5",
            "ETSI EN 319 412-5",
            "ETSI EN 319 412-5 – Electronic Signatures and Trust Infrastructures (ESI); "
            "Certificate Profiles; Part 5: QCStatements",
            "QCStatements",
            "V2.6.1",
            "V2.5.1",
        ),
        Source(
            "en_319_411_1",
            "ETSI EN 319 411-1",
            "ETSI EN 319 411-1 – ESI; Policy and security requirements for Trust Service "
            "Providers issuing certificates; Part 1: General requirements",
            "General requirements",
            "V1.5.1",
            "V1.5.1",
        ),
        Source(
            "en_319_411_2",
            "ETSI EN 319 411-2",
            "ETSI EN 319 411-2 – ESI; Policy and security requirements for Trust Service "
            "Providers issuing certificates; Part 2: Requirements for trust service providers "
            "issuing EU qualified certificates",
            "Requirements for TSPs issuing EU qualified certificates",
            "V2.6.1",
            "V2.6.1",
        ),
        Source(
            "en_319_401",
            "ETSI EN 319 401",
            "ETSI EN 319 401 – ESI; General Policy Requirements for Trust Service Providers",
            "General Policy Requirements for TSPs",
        ),
        Source(
            "ts_119_312",
            "ETSI TS 119 312",
            "ETSI TS 119 312 – ESI; Cryptographic Suites",
            "Cryptographic Suites",
            "V2.1.1",
        ),
        Source(
            "rfc_5280",
            "IETF RFC 5280",
            "IETF RFC 5280 – Internet X.509 Public Key Infrastructure Certificate and "
            "Certificate Revocation List (CRL) Profile",
        ),
        Source(
            "rfc_3739",
            "IETF RFC 3739",
            "IETF RFC 3739 – Internet X.509 Public Key Infrastructure: Qualified Certificates "
            "Profile",
        ),
        Source(
            "eccg_acm",
            "ECCG Agreed Cryptographic Mechanisms",
            "ECCG Agreed Cryptographic Mechanisms, versione 2.0 (aprile 2025), European "
            "Cybersecurity Certification Group, sottogruppo sulla crittografia, pubblicato da "
            "ENISA",
            "",
            "v2.0",
            "v2.0",
        ),
        Source(
            "rfc_9608",
            "IETF RFC 9608",
            "IETF RFC 9608 – No Revocation Available for X.509 Public Key Certificates",
        ),
        Source(
            "icao_9303",
            "ICAO Doc 9303",
            "ICAO Doc 9303 – Machine Readable Travel Documents, Parte 3",
        ),
    )
}

# sigle brevi usate nel catalogo dati → chiave tecnica della fonte
ALIASES = {
    "412-1": "en_319_412_1",
    "412-2": "en_319_412_2",
    "412-3": "en_319_412_3",
    "412-5": "en_319_412_5",
    "411-1": "en_319_411_1",
    "411-2": "en_319_411_2",
}


def source_of(standard: str) -> Source:
    """La fonte per una sigla breve («412-2») o per una chiave tecnica («eccg_acm»)."""
    return SOURCES[ALIASES.get(standard, standard)]


def edition_of(source: Source, basis: str) -> str:
    """La versione da citare: `basis` è «reg» (edizione del Regolamento) o «latest»."""
    if basis == "reg":
        return source.regulation
    return source.latest


def cite(standard: str, requirement: str, basis: str) -> Citation:
    source = source_of(standard)
    return Citation(source.key, source.label, source.title, edition_of(source, basis), requirement)


def cite_text(standard: str, requirement: str, basis: str | None) -> str:
    """«ETSI EN 319 412-2 V2.4.1 – Certificate profile for natural persons, NAT-4.2.4-1».

    Con `basis` None (le due edizioni coincidono sul requisito) si mostrano entrambe le
    versioni se sono diverse.
    """
    source = source_of(standard)
    if basis is None:
        versions = [v for v in dict.fromkeys((source.regulation, source.latest)) if v]
        version = " / ".join(versions)
    else:
        version = edition_of(source, basis)
    head = f"{source.label} {version}".rstrip() if version else source.label
    if source.short_title:
        head += f" – {source.short_title}"
    return f"{head}, {requirement}"
