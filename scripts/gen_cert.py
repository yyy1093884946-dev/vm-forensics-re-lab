"""Generate an isolated lab Root CA and SAN leaf certificate for TLS inspection."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import ipaddress
import os
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def write_bytes(path: str, what: str, material: bytes) -> None:
    with open(path, "wb") as f:
        f.write(material)
    print("wrote", path, what)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate lab Root CA and SAN leaf certificate.")
    ap.add_argument("--out", default="./certs", help="Output directory (default: ./certs)")
    ap.add_argument("--ca-name", default="Lab Root CA", help="Root CA Common Name")
    ap.add_argument("--ca-org", default="Isolated Analysis Lab", help="Root CA Organization")
    ap.add_argument("--cn", default="api.example.test", help="Leaf certificate Common Name")
    ap.add_argument("--domains", default="api.example.test,example.test", help="Comma-separated SAN DNS names")
    ap.add_argument("--ips", default="192.168.6.1,127.0.0.1", help="Comma-separated SAN IP addresses")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    # ---- CA ----
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, args.ca_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, args.ca_org),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    write_bytes(os.path.join(args.out, "ca.crt"), "CA cert", ca_cert.public_bytes(serialization.Encoding.PEM))
    write_bytes(
        os.path.join(args.out, "ca.key"),
        "CA key",
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )

    # ---- Leaf ----
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    san_entries: list[x509.GeneralName] = []
    for d in [x.strip() for x in args.domains.split(",") if x.strip()]:
        san_entries.append(x509.DNSName(d))
    for ip_s in [x.strip() for x in args.ips.split(",") if x.strip()]:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_s)))

    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.cn)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    write_bytes(os.path.join(args.out, "leaf.crt"), "leaf cert", leaf_cert.public_bytes(serialization.Encoding.PEM))
    write_bytes(
        os.path.join(args.out, "leaf.key"),
        "leaf key",
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )

    chain_path = os.path.join(args.out, "chain.pem")
    with open(chain_path, "wb") as f:
        f.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    print("wrote", chain_path)
    fp = hashlib.sha1(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    print("CA SHA1 fp:", " ".join(fp[i : i + 2].upper() for i in range(0, len(fp), 2)))


if __name__ == "__main__":
    main()
