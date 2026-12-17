"""Regression checks for CVE-2022-29217 on PyJWT 1.7.1."""
import unittest

import jwt
from jwt.algorithms import get_default_algorithms
from jwt.exceptions import InvalidKeyError


class HMACKeyTests(unittest.TestCase):
    def check_rejected(self, key):
        for name in ('HS256', 'HS384', 'HS512'):
            with self.assertRaises(InvalidKeyError):
                get_default_algorithms()[name].prepare_key(key)

    def test_ed25519(self):
        self.check_rejected(u'ssh-ed25519 AAAA')

    def test_dss(self):
        self.check_rejected(b'ssh-dss AAAA')

    def test_ecdsa(self):
        for curve in (b'256', b'384', b'521'):
            self.check_rejected(b'ecdsa-sha2-nistp' + curve + b' AAAA')

    def test_ssh_certificate(self):
        self.check_rejected(b'custom-cert-v01@openssh.com AAAA')

    def test_pem_crlf(self):
        self.check_rejected(
            b'-----BEGIN EC PRIVATE KEY-----\r\nAAAA\r\n'
            b'-----END EC PRIVATE KEY-----\r\n')

    def test_ssh2(self):
        self.check_rejected(
            b'---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n'
            b'---- END SSH2 PUBLIC KEY ----')

    def test_legacy_markers(self):
        for marker in (b'ssh-rsa', b'-----BEGIN PUBLIC KEY-----',
                       b'-----BEGIN RSA PUBLIC KEY-----',
                       b'-----BEGIN CERTIFICATE-----'):
            self.check_rejected(marker)

    def test_binary_secret(self):
        key = b'\x00\xff' * 32
        self.assertEqual(get_default_algorithms()['HS256'].prepare_key(key), key)

    def test_round_trip(self):
        for name in ('HS256', 'HS384', 'HS512'):
            secret = 'test-only-secret' * 4
            claims = {'sub': 'example'}
            token = jwt.encode(claims, secret, algorithm=name)
            self.assertEqual(jwt.decode(token, secret, algorithms=[name]), claims)
