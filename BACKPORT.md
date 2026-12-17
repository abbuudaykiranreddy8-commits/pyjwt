# PyJWT 1.7.1 security backport

[Original release](https://github.com/jpadilla/pyjwt/tree/b65e1ac6dc4d11801f3642eaab34ae6a54162c18) · [Security policy](https://github.com/jpadilla/pyjwt/security/policy) · [CVE-2022-29217](https://github.com/advisories/GHSA-ffqj-6fqr-9h24)

## Original issue

PyJWT supports security updates for 2.x. The unsupported 1.7.1 release
falls within the advisory's affected range, 1.5.0 through 2.3.x.
When an application permits both symmetric and asymmetric algorithms,
accepting public key material as an HMAC secret can invalidate its
signature checks. The old check recognized just four markers.

## Changes

I adapted the [2.4.0 format checks](https://github.com/jpadilla/pyjwt/blob/2.4.0/jwt/utils.py)
for [HMAC key preparation](jwt/algorithms.py). The private helpers detect
PEM blocks, SSH key types and OpenSSH certificate identifiers after byte
conversion. They introduce no dependency on the optional cryptography package.
The caller raises InvalidKeyError before HMAC use.

The compatibility challenge was preserving the older API and syntax.
I removed type annotations and retained the old rejection of isolated
PEM headers, which a complete-block match alone would miss.

## Verification

From the repository root with Python 3.12, run the following commands.

```sh
python -m unittest discover -s tests -p test_hmac_backport.py -v
python -S -m unittest discover -s tests -p test_hmac_backport.py -v
```

To reproduce the baseline in a separate checkout, run these commands
from the patched branch with a clean sibling path.

```sh
git worktree add --detach ../pyjwt-baseline b65e1ac6dc4d11801f3642eaab34ae6a54162c18
git show HEAD:tests/test_hmac_backport.py > ../pyjwt-baseline/tests/test_hmac_backport.py
cd ../pyjwt-baseline
python -m unittest discover -s tests -p test_hmac_backport.py -v
```

| Python 3.12.16 | Passed | Failed |
| --- | ---: | ---: |
| Original 1.7.1 | 3 | 6 |
| Patched with cryptography 50.0.0 | 9 | 0 |
| Patched without site packages (-S) | 9 | 0 |

The original failures were DSS, ECDSA, Ed25519, SSH certificates,
CRLF PEM and SSH2 blocks. The tests use synthetic format markers.
They also check legacy rejections, binary secrets and signed token
round trips across HS256, HS384 and HS512. Python reports an existing
utcnow deprecation warning in api_jwt.py. Only the focused suite ran.

This educational backport covers the 2.4.0 fix only. It does not restore
support for 1.x or address later advisories. Use a maintained release in
production and configure allowed algorithms explicitly for each key type.
