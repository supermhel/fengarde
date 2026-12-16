"""Test-only PKI for the ADR-012 S2-M client-certificate tests: CAs, server and client certificates, a CRL.

Everything is generated at run time into a temporary directory (EC P-256, PyCA ``cryptography``, which the CI gate
installs from .github/ci-requirements). No key material is committed. Not imported by ws1 itself.

    pki = TestPKI(tmpdir)
    pki.ca_a.pem, pki.server.pem, pki.server.key, pki.client("alpha").pem, pki.crl_pem(revoked=[...])
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DAY = dt.timedelta(days=1)


@dataclass
class Issued:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    pem: str        # certificate file
    key_pem: str    # private key file

    @property
    def serial(self) -> int:
        return self.cert.serial_number


def _usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                         encipher_only=False, decipher_only=False)


class TestPKI:
    __test__ = False  # not a pytest class

    def __init__(self, directory) -> None:
        self.dir = Path(directory)
        self.now = dt.datetime.now(dt.timezone.utc)
        self._n = 0
        self.ca_a = self._ca("FENGARDE test sender CA A")
        self.ca_b = self._ca("Unrelated test CA B")
        self.server = self.leaf(self.ca_a, "ws1.test", eku=ExtendedKeyUsageOID.SERVER_AUTH, san=True,
                                name="server")

    # -- files ---------------------------------------------------------------------------------------------------

    def _write(self, name: str, data: bytes) -> str:
        path = self.dir / name
        path.write_bytes(data)
        return str(path)

    def _save(self, name: str, cert: x509.Certificate, key) -> Issued:
        pem = self._write(f"{name}.pem", cert.public_bytes(serialization.Encoding.PEM))
        key_pem = self._write(f"{name}.key", key.private_bytes(serialization.Encoding.PEM,
                                                                 serialization.PrivateFormat.PKCS8,
                                                                 serialization.NoEncryption()))
        return Issued(cert, key, pem, key_pem)

    # -- issuing -------------------------------------------------------------------------------------------------

    def _ca(self, cn: str) -> Issued:
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(self.now - DAY).not_valid_after(self.now + 30 * DAY)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(_usage(ca=True), critical=True)
                .add_extension(ski, critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
                .sign(key, hashes.SHA256()))
        self._n += 1
        return self._save(f"ca{self._n}", cert, key)

    def leaf(self, ca: Issued, *cns: str, eku=ExtendedKeyUsageOID.CLIENT_AUTH, before: dt.timedelta = -DAY,
             after: dt.timedelta = 30 * DAY, san: bool = False, org: Optional[str] = None,
             name: Optional[str] = None) -> Issued:
        """A certificate signed by ``ca`` with one RDN per CN in ``cns`` (none, one or several), valid from
        now+before to now+after."""
        key = ec.generate_private_key(ec.SECP256R1())
        attrs = ([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else []) + [
            x509.NameAttribute(NameOID.COMMON_NAME, cn) for cn in cns]
        ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        b = (x509.CertificateBuilder().subject_name(x509.Name(attrs)).issuer_name(ca.cert.subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(self.now + before).not_valid_after(self.now + after)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(_usage(ca=False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False))
        if san:
            b = b.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        cert = b.sign(ca.key, hashes.SHA256())
        self._n += 1
        return self._save(name or f"leaf{self._n}", cert, key)

    def client(self, cn: str, ca: Optional[Issued] = None, **kw) -> Issued:
        return self.leaf(ca or self.ca_a, cn, **kw)

    def ca(self, cn: str) -> Issued:
        """Another CA (a rollover reusing a subject name passes the same ``cn``; the key is always new)."""
        return self._ca(cn)

    def crl_pem(self, ca: Optional[Issued] = None, revoked=(), *, last=-DAY, next_=7 * DAY, issuer_name=None,
                aki: bool = True) -> str:
        ca = ca or self.ca_a
        ca_ski = ca.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        b = (x509.CertificateRevocationListBuilder().issuer_name(issuer_name or ca.cert.subject)
             .last_update(self.now + last).next_update(self.now + next_)
             .add_extension(x509.CRLNumber(1), critical=False))
        if aki:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
                                critical=False)
        for issued in revoked:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(issued.serial)
                                          .revocation_date(self.now - DAY).build())
        crl = b.sign(ca.key, hashes.SHA256())
        self._n += 1
        return self._write(f"crl{self._n}.pem", crl.public_bytes(serialization.Encoding.PEM))

    # -- client side ---------------------------------------------------------------------------------------------

    def client_context(self, issued: Optional[Issued] = None) -> ssl.SSLContext:
        """What a sender uses: trusts CA A for the server certificate, presents ``issued`` (or no certificate)."""
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.ca_a.pem)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if issued is not None:
            ctx.load_cert_chain(issued.pem, issued.key_pem)
        return ctx
