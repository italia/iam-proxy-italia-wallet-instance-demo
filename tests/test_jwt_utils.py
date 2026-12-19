import itertools
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from jwcrypto import jwk

from app.utils.jwtUtils import decode_and_verify_jwt
from app.utils.utils import base64url_decode, base64url_encode


def _signed(alg, crv, accept=lambda signature: True):
    """Sign tokens until accept() likes the signature. Returns the token and the public JWKS."""
    key = jwk.JWK.generate(kty="EC", crv=crv, kid="key")
    private = key.export_to_pem(private_key=True, password=None)
    expiry = int(time.time()) + 600
    for attempt in itertools.count():
        token = jwt.encode({"jti": str(attempt), "exp": expiry}, private, algorithm=alg, headers={"kid": "key"})
        if accept(base64url_decode(token.split(".")[2])):
            return token, {"keys": [key.export_public(as_dict=True)]}


def _with_signature(token, signature):
    return ".".join([*token.split(".")[:2], base64url_encode(signature)])


class EcdsaSignatureFormatTests(unittest.TestCase):
    def test_rs_signature_starting_like_der_is_verified(self):
        for alg, crv in (("ES256", "P-256"), ("ES384", "P-384")):
            with self.subTest(alg=alg):
                token, jwks = _signed(alg, crv, lambda signature: signature[0] == 0x30)
                self.assertIn("jti", decode_and_verify_jwt(token, jwks))

    def test_altered_rs_signature_starting_like_der_is_rejected(self):
        token, jwks = _signed("ES256", "P-256", lambda signature: signature[0] == 0x30)
        signature = base64url_decode(token.split(".")[2])
        altered = signature[:-1] + bytes([signature[-1] ^ 1])
        with self.assertRaises(ValueError):
            decode_and_verify_jwt(_with_signature(token, altered), jwks)

    def test_der_signature_is_still_converted(self):
        for alg, crv in (("ES256", "P-256"), ("ES384", "P-384"), ("ES512", "P-521")):
            with self.subTest(alg=alg):
                token, jwks = _signed(alg, crv)
                signature = base64url_decode(token.split(".")[2])
                half = len(signature) // 2
                r, s = int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big")
                self.assertIn("jti", decode_and_verify_jwt(_with_signature(token, encode_dss_signature(r, s)), jwks))


if __name__ == "__main__":
    unittest.main()
