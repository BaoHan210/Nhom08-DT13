
import hashlib
import hmac

from cryptography.hazmat.primitives import serialization


# 1. Tạo fingerprint từ khóa công khai
def get_fingerprint(public_key):
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    fingerprint = hashlib.sha256(public_bytes).hexdigest()

    return fingerprint


# 2. Định dạng fingerprint để dễ đối chiếu
def format_fingerprint(fingerprint):
    return " ".join(
        fingerprint[i:i + 4]
        for i in range(0, len(fingerprint), 4)
    )


# 3. Xác minh fingerprint khóa công khai
def verify_fingerprint(public_key, expected_fingerprint):
    actual_fingerprint = get_fingerprint(public_key)

    expected_fingerprint = "".join(
        expected_fingerprint.split()
    ).lower()

    # Kiểm tra độ dài fingerprint
    if len(expected_fingerprint) != 64:
        return False

    # Kiểm tra ký tự hexadecimal
    if any(c not in "0123456789abcdef"
           for c in expected_fingerprint):
        return False

    # So sánh hai fingerprint
    return hmac.compare_digest(
        actual_fingerprint,
        expected_fingerprint
    )
