
from src.crypto.key_exchange import (
    generate_key_pair,
    serialize_public_key,
    deserialize_public_key
)

from src.crypto.fingerprint import (
    get_fingerprint,
    format_fingerprint,
    verify_fingerprint
)


def test_fingerprint():
    print("===== KIỂM THỬ FINGERPRINT SHA-256 =====")

    # 1. Sinh cặp khóa cho hai Client
    private_a, public_a = generate_key_pair()
    private_b, public_b = generate_key_pair()

    # 2. Tạo fingerprint
    fingerprint_a = get_fingerprint(public_a)
    fingerprint_b = get_fingerprint(public_b)

    print("\nFingerprint Client A:")
    print(format_fingerprint(fingerprint_a))

    print("\nFingerprint Client B:")
    print(format_fingerprint(fingerprint_b))

    # 3. Mô phỏng Client A nhận khóa công khai B
    encoded_b = serialize_public_key(public_b)
    received_key = deserialize_public_key(encoded_b)

    # 4. Kiểm thử fingerprint đúng
    print("\n--- TC03: Fingerprint đúng ---")

    result = verify_fingerprint(
        received_key,
        format_fingerprint(fingerprint_b)
    )

    assert result is True
    print("[PASS] Fingerprint đúng được chấp nhận")

    # 5. Kiểm thử fingerprint sai
    print("\n--- TC04: Fingerprint sai ---")

    result = verify_fingerprint(
        received_key,
        fingerprint_a
    )

    assert result is False
    print("[PASS] Fingerprint sai bị từ chối")

    # 6. Kiểm thử fingerprint sai định dạng
    print("\n--- Kiểm tra fingerprint sai định dạng ---")

    assert verify_fingerprint(received_key, "abc") is False
    print("[PASS] Fingerprint sai độ dài bị từ chối")

    assert verify_fingerprint(received_key, "z" * 64) is False
    print("[PASS] Fingerprint sai ký tự bị từ chối")

    print("\n===== KIỂM THỬ THÀNH CÔNG =====")


if __name__ == "__main__":
    test_fingerprint()
