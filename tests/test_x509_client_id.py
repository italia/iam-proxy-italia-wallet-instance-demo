"""Verifier keys from the certificate of the request object (OpenID4VP x509_hash)."""

import base64
import datetime
import os
import tempfile
import unittest

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from flask import Flask
from flask_babel import Babel

from app.utils.jwtUtils import decode_and_verify_jwt
from app.utils.utils import base64url_encode
from app.utils.x509ClientId import jwks_from_x509_hash


def _certificate(name, key, issuer_name, issuer_key, ca=False, days=(-1, 30)):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days[0]))
        .not_valid_after(now + datetime.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def certificate_hash(certificate):
    return base64url_encode(certificate.fingerprint(hashes.SHA256()))


class Verifier:
    """A Relying Party whose certificate is issued by a local root."""

    def __init__(self):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = _certificate("Root", self.root_key, "Root", self.root_key, ca=True)
        self.root_pem = self.root.public_bytes(Encoding.PEM).decode()
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.leaf = self.issue(self.key)

    def issue(self, key, **kwargs):
        return _certificate("Verifier", key, "Root", self.root_key, **kwargs)

    def sign(self, claims, chain=None, key=None):
        x5c = [base64.b64encode(c.public_bytes(Encoding.DER)).decode() for c in chain or [self.leaf]]
        headers = {"typ": "oauth-authz-req+jwt", "x5c": x5c}
        while True:
            token = jwt.encode(claims, key or self.key, algorithm="ES256", headers=headers)
            # jwtUtils takes a raw signature starting with 0x30 for DER
            if base64.urlsafe_b64decode(token.split(".")[2] + "==")[0] != 0x30:
                return token


class X509HashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = Verifier()

    def setUp(self):
        app = Flask(__name__)
        Babel(app)
        context = app.test_request_context()
        context.push()
        self.addCleanup(context.pop)

    def _jwks(self, *chain, roots=None, leaf_hash=None):
        token = self.verifier.sign({}, chain=list(chain))
        return jwks_from_x509_hash(
            token, leaf_hash or certificate_hash(chain[0]), [self.verifier.root_pem] if roots is None else roots
        )

    def _rejected(self, message, *chain, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            self._jwks(*chain, **kwargs)

    def test_key_of_the_leaf_verifies_the_request(self):
        claims = {"nonce": "n"}
        jwks = jwks_from_x509_hash(
            self.verifier.sign(claims), certificate_hash(self.verifier.leaf), [self.verifier.root_pem]
        )
        self.assertEqual(decode_and_verify_jwt(self.verifier.sign(claims), jwks), claims)

    def test_request_signed_with_another_key_is_rejected(self):
        token = self.verifier.sign({"nonce": "n"}, key=ec.generate_private_key(ec.SECP256R1()))
        jwks = jwks_from_x509_hash(token, certificate_hash(self.verifier.leaf), [self.verifier.root_pem])
        with self.assertRaises(ValueError):
            decode_and_verify_jwt(token, jwks)

    def test_root_may_be_a_file_and_may_be_in_x5c(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "root.pem")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(self.verifier.root_pem)
            self.assertTrue(self._jwks(self.verifier.leaf, roots=[path]))
            self.assertTrue(self._jwks(self.verifier.leaf, self.verifier.root, roots=[path]))

    def test_chain_through_an_intermediate(self):
        key = ec.generate_private_key(ec.SECP256R1())
        intermediate = _certificate("Intermediate", key, "Root", self.verifier.root_key, ca=True)
        leaf = _certificate("Verifier", self.verifier.key, "Intermediate", key)
        self.assertTrue(self._jwks(leaf, intermediate))

    def test_hash_of_another_certificate_is_rejected(self):
        self._rejected("non corrisponde", self.verifier.leaf, leaf_hash=certificate_hash(self.verifier.root))

    def test_untrusted_chains_are_rejected(self):
        other = Verifier()
        key = self.verifier.key
        not_ca = _certificate("Verifier 2", key, "Verifier", key)
        self_signed = _certificate("Verifier", key, "Verifier", key)
        for name, chain in {
            "other root": [other.leaf],
            "other root in x5c": [other.leaf, other.root],
            "expired": [self.verifier.issue(key, days=(-30, -1))],
            "not yet valid": [self.verifier.issue(key, days=(1, 30))],
            "issuer is not a CA": [not_ca, self.verifier.leaf],
            "self-signed": [self_signed],
            "self-signed before the root": [self_signed, self.verifier.root],
        }.items():
            with self.subTest(name):
                self._rejected("autorità attendibile", *chain)

    def test_rsa_certificate_is_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._rejected("chiave EC", self.verifier.issue(key))

    def test_missing_or_unreadable_x5c_is_rejected(self):
        for x5c, message in (
            (None, "non contiene"),
            ([], "non contiene"),
            ("abc", "non contiene"),
            (["abc"], "leggibile"),
            ([1], "leggibile"),
        ):
            with self.subTest(x5c=x5c):
                headers = {} if x5c is None else {"x5c": x5c}
                token = jwt.encode({}, self.verifier.key, algorithm="ES256", headers=headers)
                with self.assertRaisesRegex(ValueError, message):
                    jwks_from_x509_hash(token, "hash", [self.verifier.root_pem])
