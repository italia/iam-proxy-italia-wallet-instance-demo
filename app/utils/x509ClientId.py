"""Verifier keys for the OpenID4VP ``x509_hash`` client identifier prefix (OpenID4VP 1.0 §5.9.3)."""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.serialization import Encoding
from flask_babel import gettext
from pyeudiw.x509.verify import verify_x509_attestation_chain
from pymdoccbor.x509 import load_x509_certificates_from_bytes

from app.utils.utils import base64url_encode, pub_ec_key_obj_to_jwk
from app.utils.x509Utils import _jwt_header, der_from_x5c_member

_PEM_PREFIX = "-----BEGIN"


def _trusted_root_ders(trusted_roots: list[str]) -> list[bytes]:
    """Each source is a PEM string or the path of a PEM/DER file, as returned by trusted_roots."""
    ders = []
    for source in trusted_roots:
        data = source.encode() if source.startswith(_PEM_PREFIX) else Path(source).read_bytes()
        ders.extend(certificate.public_bytes(Encoding.DER) for certificate in load_x509_certificates_from_bytes(data))
    return ders


def _request_chain(request_object: str) -> list[x509.Certificate]:
    members = (_jwt_header(request_object) or {}).get("x5c")
    if not isinstance(members, list) or not members:
        raise ValueError(gettext("La richiesta del Relying Party non contiene la catena di certificati x5c."))
    try:
        return [x509.load_der_x509_certificate(der_from_x5c_member(member)) for member in members]
    except (TypeError, ValueError):
        raise ValueError(gettext("La catena di certificati x5c del Relying Party non è leggibile."))


def _is_trusted(chain: list[bytes], trusted_roots: list[str]) -> bool:
    """The chain is valid up to a trusted root, whether or not x5c already ends with that root."""
    return any(
        verify_x509_attestation_chain(chain if chain[-1] == root else [*chain, root])
        for root in _trusted_root_ders(trusted_roots)
    )


def jwks_from_x509_hash(request_object: str, certificate_hash: str, trusted_roots: list[str]) -> dict:
    """
    Return the JWKS holding the key of the x5c leaf certificate of a request object.

    Raises ValueError unless the SHA-256 of the DER leaf is ``certificate_hash`` (base64url)
    and the chain is valid up to one of ``trusted_roots``. The signature of the request object
    is not verified here: the caller does it with the returned JWKS.
    """
    chain = _request_chain(request_object)
    leaf = chain[0]
    if base64url_encode(leaf.fingerprint(hashes.SHA256())) != certificate_hash:
        raise ValueError(gettext("Il certificato del Relying Party non corrisponde al client_id x509_hash."))
    if not _is_trusted([certificate.public_bytes(Encoding.DER) for certificate in chain], trusted_roots):
        raise ValueError(gettext("Il certificato del Relying Party non è emesso da un'autorità attendibile."))
    public_key = leaf.public_key()
    if not isinstance(public_key, EllipticCurvePublicKey):
        raise ValueError(gettext("Il certificato del Relying Party non contiene una chiave EC."))
    key = pub_ec_key_obj_to_jwk(public_key)
    return {"keys": [{**key.export_public(as_dict=True), "kid": key.thumbprint()}]}
