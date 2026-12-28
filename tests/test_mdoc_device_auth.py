"""DeviceAuth signature of a presented mdoc (ISO 18013-5, OpenID4VP Appendix B.2)."""

import unittest

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from app.utils.cborUtils import build_openid4vp_session_transcript, present_mdoc
from app.utils.utils import base64url_decode, base64url_encode

DOCTYPE = "org.iso.18013.5.1.mDL"
CLIENT_ID = "https://verifier.example.org"
NONCE = "nonce"
RESPONSE_URI = "https://verifier.example.org/response"
HASHES = {"secp256r1": hashes.SHA256(), "secp384r1": hashes.SHA384(), "secp521r1": hashes.SHA512()}


def _key_with_short(curve: ec.EllipticCurve, coordinate: str) -> ec.EllipticCurvePrivateKey:
    """First key of the curve whose given public coordinate starts with a zero byte."""
    size = (curve.key_size + 7) // 8
    for secret in range(1, 5000):
        key = ec.derive_private_key(secret, curve)
        if getattr(key.public_key().public_numbers(), coordinate).bit_length() <= 8 * (size - 1):
            return key
    raise AssertionError(f"no {curve.name} key with a short {coordinate}")


class DeviceAuthTests(unittest.TestCase):
    def _assert_device_signature_verifies(self, key: ec.EllipticCurvePrivateKey) -> None:
        issuer_signed = base64url_encode(cbor2.dumps({"nameSpaces": {}, "issuerAuth": []}))
        response = present_mdoc(issuer_signed, DOCTYPE, CLIENT_ID, NONCE, RESPONSE_URI, key)

        document = cbor2.loads(base64url_decode(response))["documents"][0]
        device_signed = document["deviceSigned"]
        protected, _, payload, signature = device_signed["deviceAuth"]["deviceSignature"]
        self.assertIsNone(payload)

        transcript = build_openid4vp_session_transcript(CLIENT_ID, NONCE, None, RESPONSE_URI)
        authentication = ["DeviceAuthentication", transcript, DOCTYPE, device_signed["nameSpaces"]]
        detached = cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(authentication)))
        signed = cbor2.dumps(["Signature1", protected, b"", detached])
        half = len(signature) // 2
        der = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
        key.public_key().verify(der, signed, ec.ECDSA(HASHES[key.curve.name]))

    def test_coordinates_starting_with_a_zero_byte(self):
        for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()):
            for coordinate in ("x", "y"):
                with self.subTest(curve=curve.name, coordinate=coordinate):
                    self._assert_device_signature_verifies(_key_with_short(curve, coordinate))


if __name__ == "__main__":
    unittest.main()
