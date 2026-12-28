"""
Utility helpers for CBOR-encoded mdoc/mDL credentials.

References:
- ISO/IEC 18013-5
- RFC 9360 (COSE): https://datatracker.ietf.org/doc/html/rfc9360
- RFC 9052 (CBOR Object Signing and Encryption): https://datatracker.ietf.org/doc/html/rfc9052
- RFC 8949 (CBOR): https://datatracker.ietf.org/doc/html/rfc8949
- RFC 9053: https://datatracker.ietf.org/doc/html/rfc9053
- IT-WALLET v1.3.3 SPECS: https://italia.github.io/eid-wallet-it-docs/releases/1.3.3/en/credential-data-model.html#mdoc-cbor-credential-format
- OpenID4VP 1.0 Appendix B.2 (SessionTranscript / DeviceAuth)
"""

import base64
import hashlib
import json
import logging
import pprint
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import TypeVar

import cbor2
import pycose.algorithms
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from pycose.headers import Algorithm
from pycose.keys import EC2Key
from pycose.keys.curves import P256, P384, P521
from pycose.messages import Sign1Message
from pymdoccbor.mdoc.verifier import MdocCbor, MobileDocument

from app.utils.utils import base64url_decode, base64url_encode, sanitize_for_logging

logger = logging.getLogger(__name__)

_CURVE_TO_COSE = {
    "secp256r1": (P256, -7),
    "secp384r1": (P384, -35),
    "secp521r1": (P521, -36),
}


def jwk_thumbprint_sha256(public_jwk: dict) -> bytes:
    """RFC 7638 SHA-256 thumbprint of an EC public JWK, as raw digest bytes."""
    required = {
        "crv": public_jwk["crv"],
        "kty": public_jwk["kty"],
        "x": public_jwk["x"],
        "y": public_jwk["y"],
    }
    canonical = json.dumps(required, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).digest()


def openid4vp_handover_info_hash(
    client_id: str,
    nonce: str,
    jwk_thumbprint: bytes | None,
    response_uri: str,
) -> bytes:
    """SHA-256 of the CBOR OpenID4VPHandoverInfo array (OpenID4VP B.2.6.1)."""
    return hashlib.sha256(cbor2.dumps([client_id, nonce, jwk_thumbprint, response_uri])).digest()


def build_openid4vp_session_transcript(
    client_id: str,
    nonce: str,
    jwk_thumbprint: bytes | None,
    response_uri: str,
) -> list:
    """Build SessionTranscript from verifier request state."""
    return [
        None,
        None,
        [
            "OpenID4VPHandover",
            openid4vp_handover_info_hash(client_id, nonce, jwk_thumbprint, response_uri),
        ],
    ]


def present_mdoc(
    issuer_signed_base64_url: str,
    doctype: str,
    client_id: str,
    nonce: str,
    response_uri: str,
    holder_private_key: EllipticCurvePrivateKey,
    jwk_thumbprint: bytes | None = None,
    claim_paths: list[list[str]] | None = None,
) -> str:
    """
    Build an OpenID4VP mdoc DeviceResponse with DeviceAuth over the verifier SessionTranscript.

    :param issuer_signed_base64_url: Stored IssuerSigned credential (base64url CBOR).
    :param doctype: Document type expected in the DeviceResponse envelope.
    :param client_id: Verifier client_id used in OpenID4VPHandoverInfo.
    :param nonce: Authorization Request nonce.
    :param response_uri: Verifier response_uri.
    :param holder_private_key: Wallet private key matching MSO deviceKey.
    :param jwk_thumbprint: Response-encryption JWK thumbprint bytes, or None if unencrypted.
    :param claim_paths: Optional DCQL claim paths ``[namespace, element]`` to disclose.
    :return: Base64url-encoded DeviceResponse CBOR.
    """
    issuer_signed = cbor2.loads(base64url_decode(issuer_signed_base64_url))
    if not isinstance(issuer_signed, dict):
        raise ValueError("IssuerSigned mdoc non valido")

    issuer_signed = _filter_issuer_signed_namespaces(issuer_signed, claim_paths)
    session_transcript = build_openid4vp_session_transcript(client_id, nonce, jwk_thumbprint, response_uri)
    device_namespaces = cbor2.CBORTag(24, cbor2.dumps({}))
    device_signature = _sign_device_auth(
        holder_private_key,
        session_transcript,
        doctype,
        device_namespaces,
    )
    device_response = {
        "version": "1.0",
        "documents": [
            {
                "docType": doctype,
                "issuerSigned": issuer_signed,
                "deviceSigned": {
                    "nameSpaces": device_namespaces,
                    "deviceAuth": {"deviceSignature": device_signature},
                },
            }
        ],
        "status": 0,
    }
    return base64url_encode(cbor2.dumps(device_response, canonical=True))


def _wanted_namespace_elements(claim_paths: list[list[str]]) -> dict[str, set[str]]:
    wanted: dict[str, set[str]] = {}
    for path in claim_paths:
        if not isinstance(path, list) or len(path) < 2:
            continue
        namespace, element = path[0], path[1]
        if isinstance(namespace, str) and isinstance(element, str):
            wanted.setdefault(namespace, set()).add(element)
    return wanted


def _keep_namespace_items(items, element_ids: set[str]) -> list:
    kept = []
    for item in items or []:
        if _issuer_signed_item_element_id(item) in element_ids:
            kept.append(item)
    return kept


def _filter_issuer_signed_namespaces(issuer_signed: dict, claim_paths: list[list[str]] | None) -> dict:
    """Keep only IssuerSignedItems matching requested ``[namespace, element]`` paths."""
    if not claim_paths:
        return issuer_signed

    wanted = _wanted_namespace_elements(claim_paths)
    if not wanted:
        return issuer_signed

    namespaces = issuer_signed.get("nameSpaces") or {}
    if not isinstance(namespaces, dict):
        raise ValueError("IssuerSigned.nameSpaces non valido")

    filtered = {}
    for namespace, items in namespaces.items():
        if namespace not in wanted:
            continue
        kept = _keep_namespace_items(items, wanted[namespace])
        if kept:
            filtered[namespace] = kept

    result = dict(issuer_signed)
    result["nameSpaces"] = filtered
    return result


def _issuer_signed_item_element_id(item) -> str | None:
    raw = item.value if isinstance(item, cbor2.CBORTag) else item
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = cbor2.loads(raw)
        except cbor2.CBORDecodeError:
            return None
    if isinstance(raw, cbor2.CBORTag):
        try:
            raw = cbor2.loads(raw.value) if isinstance(raw.value, (bytes, bytearray)) else raw.value
        except cbor2.CBORDecodeError:
            return None
    if isinstance(raw, dict):
        element = raw.get("elementIdentifier")
        return element if isinstance(element, str) else None
    return None


def _ec_private_to_cose(holder_private_key: EllipticCurvePrivateKey) -> EC2Key:
    curve_name = holder_private_key.curve.name
    cose_curve, _ = _CURVE_TO_COSE.get(curve_name, (None, None))
    if cose_curve is None:
        raise ValueError(f"Curva EC non supportata per DeviceAuth: {curve_name}")
    numbers = holder_private_key.private_numbers()
    pub = numbers.public_numbers
    size = (holder_private_key.curve.key_size + 7) // 8
    return EC2Key.from_dict(
        {
            1: 2,
            -1: cose_curve.identifier,
            -2: pub.x.to_bytes(size, "big"),
            -3: pub.y.to_bytes(size, "big"),
            -4: numbers.private_value.to_bytes(size, "big"),
        }
    )


def _sign_device_auth(
    holder_private_key: EllipticCurvePrivateKey,
    session_transcript: list,
    doctype: str,
    device_namespaces,
) -> list:
    payload = cbor2.dumps(
        cbor2.CBORTag(
            24,
            cbor2.dumps(
                [
                    "DeviceAuthentication",
                    session_transcript,
                    doctype,
                    device_namespaces,
                ]
            ),
        )
    )
    cose_key = _ec_private_to_cose(holder_private_key)
    alg = {
        P256.identifier: pycose.algorithms.Es256,
        P384.identifier: pycose.algorithms.Es384,
        P521.identifier: pycose.algorithms.Es512,
    }[cose_key.crv.identifier]
    msg = Sign1Message(phdr={Algorithm: alg}, payload=payload)
    msg.key = cose_key
    cose_obj = list(cbor2.loads(msg.encode(tag=False, sign=True)))
    cose_obj[2] = None
    return cose_obj


def decode_and_verify_issuer_signed(
    issuer_signed_base64_url: str,
    expected_namespaces: list,
    expected_version: str,
    expected_doc_type: str,
    trusted_root_certs: list | None = None,
) -> dict | None:
    """
    Decode and verify a base64url-encoded IssuerSigned CBOR mdoc credential (ISO 18013-5).

    :param issuer_signed_base64_url: Base64url-encoded IssuerSigned CBOR bytes.
    :param expected_namespaces: List of namespace keys expected in the credential.
    :param expected_version: Expected MSO version string.
    :param expected_doc_type: Expected MSO docType string.
    :param trusted_root_certs: IACA/root sources (paths or PEM). Required by pymdoccbor 1.5+.
    :return: Dict with 'nameSpaces' and 'mso' keys, or None if validation fails.
    """
    logger.debug("Decoding and verifying IssuerSigned credential.")
    # codeql[py/log-injection]
    logger.debug("Raw input: %s", sanitize_for_logging(issuer_signed_base64_url))

    if not trusted_root_certs:
        raise ValueError("trusted_root_certs is required for mdoc IssuerSigned verification")

    issuer_signed_bytes = base64url_decode(issuer_signed_base64_url)
    issuer_signed_raw = cbor2.loads(issuer_signed_bytes)

    logger.debug("IssuerSigned decoded successfully: %s", sanitize_for_logging(pprint.pformat(issuer_signed_raw)))

    # create document and device response for pymdoccbor validator
    document = {"docType": expected_doc_type, "issuerSigned": issuer_signed_raw}
    device_response_dict = dict(version=expected_version, documents=[document])
    device_response_bytes = cbor2.dumps(device_response_dict)

    (mdoc := MdocCbor()).loads(device_response_bytes)
    if not mdoc.verify(trusted_root_certs=trusted_root_certs):
        if mdoc.documents_invalid:
            invalid = mdoc.documents_invalid[0]
            if isinstance(invalid, MobileDocument):
                if invalid.hash_verification and not invalid.hash_verification["valid"]:
                    logger.error(
                        "Namespace hash validation failed. Mismatched entries: %s",
                        invalid.hash_verification.get("failed", []),
                    )
                    return None
            else:
                logger.error(
                    "IssuerSigned verification failed with non-document invalid entry: %s",
                    type(invalid).__name__,
                )
        logger.error("IssuerSigned verification failed.")
        return None

    doc: MobileDocument = mdoc.documents[0]
    if doc.hash_verification:
        logger.debug(
            "Namespace hashes verified: %d/%d.",
            doc.hash_verification["verified"],
            doc.hash_verification["total"],
        )

    mso_dict = doc.issuersigned.issuer_auth.payload_as_dict

    _validate_mso_core(mso_dict, expected_version, expected_doc_type)
    _validate_mso_device_and_validity(mso_dict)
    for ns in expected_namespaces:
        if ns not in mdoc.disclosure_map.keys():
            raise ValueError(f"Missing required namespace: {ns}")

    logger.debug("Credential decoded and validated successfully.")
    return {
        "nameSpaces": _make_json_serializable(mdoc.disclosure_map),
        "mso": _mso_to_json(mso_dict),
    }


def _validate_mso_core(mso: dict, expected_version: str, expected_doc_type: str) -> None:
    """Validate MSO core fields: docType, version, valueDigests, digestAlgorithm."""
    HASH_ALGORITHM = "SHA-256"
    doc_type = mso.get("docType")
    if not doc_type or doc_type != expected_doc_type:
        raise ValueError(f"docType: expected '{expected_doc_type}', got '{doc_type}'")
    version = mso.get("version")
    if not version or version != expected_version:
        raise ValueError(f"version: expected '{expected_version}', got '{version}'")
    value_digests = mso.get("valueDigests")
    if not value_digests or not isinstance(value_digests, dict):
        raise ValueError("valueDigests is missing or invalid")
    digest_algorithm = mso.get("digestAlgorithm")
    if not digest_algorithm or digest_algorithm != HASH_ALGORITHM:
        raise ValueError(f"digestAlgorithm: expected '{HASH_ALGORITHM}', got '{digest_algorithm}'")


def _validate_mso_device_and_validity(mso: dict) -> None:
    """Validate MSO deviceKeyInfo and validityInfo."""
    device_key_info = mso.get("deviceKeyInfo")
    if not device_key_info or not isinstance(device_key_info, dict):
        raise ValueError("deviceKeyInfo is missing or invalid")
    device_key = device_key_info.get("deviceKey")
    if not device_key or not isinstance(device_key, dict):
        raise ValueError("deviceKeyInfo.deviceKey is missing or invalid")
    validity_info = mso.get("validityInfo")
    if not validity_info or not isinstance(validity_info, dict):
        raise ValueError("validityInfo is missing or invalid")
    _check_validity_info(validity_info)


def _check_validity_info(validity_info: dict) -> None:
    """
    Validate that validityInfo contains all required fields and that temporal values are consistent.

    :param validity_info: Dictionary containing the MSO validity fields.
    :raises ValueError: If any required field is missing or any temporal constraint is violated.
    """
    for field in ("signed", "validFrom", "validUntil"):
        if field not in validity_info:
            raise ValueError(f"validityInfo: missing required field '{field}'")

    signed_dt = validity_info["signed"]
    valid_from_dt = validity_info["validFrom"]
    valid_until_dt = validity_info["validUntil"]
    now_utc_ts = datetime.now(tz=timezone.utc)

    if not (valid_from_dt <= signed_dt <= valid_until_dt):
        raise ValueError("Field 'signed' is not within the range ['validFrom', 'validUntil']")

    if valid_from_dt > now_utc_ts:
        raise ValueError("Field 'validFrom' is in the future")

    if valid_until_dt < now_utc_ts:
        raise ValueError("Field 'validUntil' has already expired")


def _mso_to_json(mso: dict) -> dict:
    """Extract and return a JSON-serializable subset human-readable of the MSO dict."""

    device_key_info = mso.get("deviceKeyInfo") or {}
    _dict = {
        "docType": mso.get("docType"),
        "version": mso.get("version"),
        "digestAlgorithm": mso.get("digestAlgorithm"),
        "deviceKeyInfo": _decode_cose_key(device_key_info.get("deviceKey")),
        "validityInfo": mso.get("validityInfo"),
    }
    if mso.get("status") is not None:
        _dict["status"] = mso.get("status")
    return _make_json_serializable(_dict)


def _cose_alg_id_to_name(alg_id: int) -> str:
    """
    Map a COSE algorithm numeric ID to its human-readable name.
    Reference: https://www.iana.org/assignments/cose/cose.xhtml#algorithms
    """
    cose_alg_map = {
        -7: "ES256",
        -35: "ES384",
        -36: "ES512",
        -8: "EdDSA",
        -37: "PS256",
        -38: "PS384",
        -39: "PS512",
        -257: "RS256",
        -258: "RS384",
        -259: "RS512",
    }
    if alg_id not in cose_alg_map:
        return "Unknown"
    return cose_alg_map[alg_id]


def _decode_cose_key(device_key: dict) -> dict:
    """Decode a COSE key map into a JWK dict."""
    # Key type map
    kty_map = {2: "EC"}

    crv_map = {1: "P-256", 2: "P-384", 3: "P-521"}

    kty = device_key.get(1)
    alg = device_key.get(3)
    crv = device_key.get(-1)
    x = device_key.get(-2)
    y = device_key.get(-3)

    if kty in kty_map and crv in crv_map and x and y:
        jwk = {"kty": kty_map[kty], "crv": crv_map[crv], "x": base64url_encode(x), "y": base64url_encode(y)}
        alg_name = _cose_alg_id_to_name(alg)
        if alg_name != "Unknown":
            jwk["alg"] = alg_name
        return jwk
    else:
        raise ValueError("Cannot build JWK: missing or invalid COSE key fields")


T = TypeVar("T")


def _make_json_serializable(obj: T) -> T:
    """Recursively convert a decoded CBOR object into a JSON-serializable Python object."""
    if isinstance(obj, dict):
        return {k: _make_json_serializable(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_make_json_serializable(item) for item in obj]
    elif isinstance(obj, (datetime, date)):
        return obj.isoformat()
    elif isinstance(obj, bytes):
        try:
            return base64.b64encode(obj).decode("ascii")
        except Exception:
            raise ValueError("Failed to convert bytes to base64")
    elif isinstance(obj, Decimal):
        return float(obj)
    else:
        return obj
