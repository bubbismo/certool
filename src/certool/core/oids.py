"""Nomi leggibili di OID frequenti nei certificati, in particolare in ambito QTSP/eIDAS."""

from cryptography import x509

_UNKNOWN = "Unknown OID"

OID_NAMES: dict[str, str] = {
    # Policy di certificazione
    "2.5.29.32.0": "anyPolicy",
    "0.4.0.194112.1.0": "QCP-n (ETSI EN 319 411-2)",
    "0.4.0.194112.1.1": "QCP-l (ETSI EN 319 411-2)",
    "0.4.0.194112.1.2": "QCP-n-qscd (ETSI EN 319 411-2)",
    "0.4.0.194112.1.3": "QCP-l-qscd (ETSI EN 319 411-2)",
    "0.4.0.194112.1.4": "QCP-w (ETSI EN 319 411-2)",
    "0.4.0.2042.1.1": "NCP (ETSI EN 319 411-1)",
    "0.4.0.2042.1.2": "NCP+ (ETSI EN 319 411-1)",
    "0.4.0.2042.1.3": "LCP (ETSI EN 319 411-1)",
    "0.4.0.2042.1.4": "EVCP (ETSI EN 319 411-1)",
    "0.4.0.2042.1.5": "EVCP+ (ETSI EN 319 411-1)",
    "0.4.0.2042.1.6": "DVCP (ETSI EN 319 411-1)",
    "0.4.0.2042.1.7": "OVCP (ETSI EN 319 411-1)",
    "0.4.0.2042.1.8": "PTC-BR (ETSI EN 319 411-1)",
    "2.23.140.1.1": "CA/B Forum: extended validation",
    "2.23.140.1.2.1": "CA/B Forum: domain validated",
    "2.23.140.1.2.2": "CA/B Forum: organization validated",
    "2.23.140.1.2.3": "CA/B Forum: individual validated",
    "2.23.140.1.3": "CA/B Forum: EV code signing",
    "2.23.140.1.4.1": "CA/B Forum: code signing",
    # Qualificatori di policy
    "1.3.6.1.5.5.7.2.1": "CPS",
    "1.3.6.1.5.5.7.2.2": "User Notice",
    # Dichiarazioni qualificate (QCStatements)
    "1.3.6.1.5.5.7.1.3": "qcStatements",
    "1.3.6.1.5.5.7.11.1": "id-qcs-pkixQCSyntax-v1",
    "1.3.6.1.5.5.7.11.2": "id-qcs-pkixQCSyntax-v2",
    "0.4.0.1862.1.1": "QcCompliance",
    "0.4.0.1862.1.2": "QcLimitValue",
    "0.4.0.1862.1.3": "QcRetentionPeriod",
    "0.4.0.1862.1.4": "QcSSCD",
    "0.4.0.1862.1.5": "QcPDS",
    "0.4.0.1862.1.6": "QcType",
    "0.4.0.1862.1.6.1": "eSign (firma elettronica)",
    "0.4.0.1862.1.6.2": "eSeal (sigillo elettronico)",
    "0.4.0.1862.1.6.3": "web (autenticazione di siti web)",
    "0.4.0.1862.1.7": "QcCClegislation",
    "0.4.0.19495.2": "PSD2 (ETSI TS 119 495)",
    "0.4.0.19495.1.1": "PSP_AS (gestione conti)",
    "0.4.0.19495.1.2": "PSP_PI (disposizione di pagamento)",
    "0.4.0.19495.1.3": "PSP_AI (informazioni sui conti)",
    "0.4.0.19495.1.4": "PSP_IC (emissione strumenti di pagamento basati su carta)",
    # Metodi di accesso (AIA / SIA)
    "1.3.6.1.5.5.7.48.1": "OCSP",
    "1.3.6.1.5.5.7.48.2": "CA Issuers",
    "1.3.6.1.5.5.7.48.3": "Time Stamping",
    "1.3.6.1.5.5.7.48.5": "CA Repository",
    # Estensioni poco note alla libreria
    "2.5.29.9": "subjectDirectoryAttributes",
    "2.5.29.16": "privateKeyUsagePeriod",
    "1.3.6.1.5.5.7.1.11": "subjectInfoAccess",
    "2.16.840.1.113730.1.1": "netscapeCertType",
    "1.3.6.1.4.1.311.20.2": "Microsoft: certificateTemplateName",
    "1.3.6.1.4.1.311.21.7": "Microsoft: certificateTemplate",
    "1.3.6.1.4.1.311.21.10": "Microsoft: applicationPolicies",
    "1.3.6.1.4.1.311.21.1": "Microsoft: caVersion",
    "1.2.840.113549.1.9.15": "smimeCapabilities",
    # Curve ellittiche e algoritmi a curva
    "1.2.840.10045.3.1.7": "prime256v1 / secp256r1 (NIST P-256)",
    "1.3.132.0.34": "secp384r1 (NIST P-384)",
    "1.3.132.0.35": "secp521r1 (NIST P-521)",
    "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    # Usi estesi della chiave
    "1.3.6.1.4.1.311.10.3.12": "Microsoft: documentSigning",
    "1.2.840.113583.1.1.5": "Adobe: pdfSigning",
    "1.3.6.1.4.1.311.20.2.2": "Microsoft: smartcardLogon",
}


def oid_name(dotted: str) -> str | None:
    """Nome noto di un OID (nostro elenco o della libreria), None se sconosciuto."""
    if dotted in OID_NAMES:
        return OID_NAMES[dotted]
    try:
        name = x509.ObjectIdentifier(dotted)._name
    except ValueError:
        return None
    return None if name == _UNKNOWN else name


def oid_text(dotted: str) -> str:
    """«nome (1.2.3)» se l'OID è noto, altrimenti solo il valore puntato."""
    name = oid_name(dotted)
    return f"{name} ({dotted})" if name else dotted
