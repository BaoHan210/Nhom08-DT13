"""Tạo chứng chỉ TLS tự ký dùng riêng cho môi trường phát triển DT13.

Không sử dụng chứng chỉ này cho môi trường production.
Khóa riêng server.key không được đưa lên Git.
"""

import argparse
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def generate_dev_certificate(
    cert_path: str | Path,
    key_path: str | Path,
    dns_names: tuple[str, ...] = ("localhost",),
    ip_addresses: tuple[str, ...] = ("127.0.0.1",),
) -> None:
    """Tạo cặp chứng chỉ và khóa riêng tự ký cho Relay Server."""

    cert_path = Path(cert_path)
    key_path = Path(key_path)

    if not dns_names and not ip_addresses:
        raise ValueError("Chứng chỉ phải có ít nhất một SAN.")

    san_entries = []

    for name in dns_names:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("DNS SAN không hợp lệ.")

        san_entries.append(
            x509.DNSName(name.strip())
        )

    for address in ip_addresses:
        try:
            san_entries.append(
                x509.IPAddress(ipaddress.ip_address(address))
            )
        except ValueError as exc:
            raise ValueError(
                f"Địa chỉ IP SAN không hợp lệ: {address}"
            ) from exc

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    if key_path.exists():
        private_key = serialization.load_pem_private_key(
            key_path.read_bytes(),
            password=None,
        )
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Khóa riêng phải là RSA.")
        key_was_generated = False
    else:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        key_was_generated = True

    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME,
            "VN",
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME,
            "DT13 Development",
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            dns_names[0] if dns_names else str(ip_addresses[0]),
        ),
    ])

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(san_entries),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=0,
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    cert_bytes = certificate.public_bytes(
        serialization.Encoding.PEM
    )

    if key_was_generated:
        key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.write_bytes(key_bytes)

        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

        print(f"Đã tạo khóa riêng: {key_path}")
    else:
        print(f"Đã sử dụng khóa riêng hiện có: {key_path}")

    cert_path.write_bytes(cert_bytes)

    print(f"Đã tạo chứng chỉ: {cert_path}")
    print("SAN DNS:", ", ".join(dns_names) or "(không có)")
    print("SAN IP:", ", ".join(ip_addresses) or "(không có)")
    print("Chỉ sử dụng cho môi trường phát triển.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tạo chứng chỉ TLS phát triển cho DT13."
    )

    parser.add_argument(
        "--cert",
        default="certs/server.crt",
    )
    parser.add_argument(
        "--key",
        default="certs/server.key",
    )
    parser.add_argument(
        "--dns",
        action="append",
        default=None,
        help="DNS SAN; có thể truyền nhiều lần.",
    )
    parser.add_argument(
        "--ip",
        action="append",
        default=None,
        help="IP SAN; có thể truyền nhiều lần.",
    )

    args = parser.parse_args()

    try:
        generate_dev_certificate(
            args.cert,
            args.key,
            tuple(args.dns or ["localhost"]),
            tuple(args.ip or ["127.0.0.1"]),
        )
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Lỗi tạo chứng chỉ: {exc}\n")


if __name__ == "__main__":
    main()