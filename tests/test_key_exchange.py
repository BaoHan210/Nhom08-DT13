import unittest

from src.crypto.key_exchange import (
    generate_key_pair,
    serialize_public_key,
    deserialize_public_key,
    derive_shared_secret
)


class TestKeyExchange(unittest.TestCase):

    def test_key_exchange(self):
        print("===== KIỂM THỬ TRAO ĐỔI KHÓA ECDH =====")

        # Bước 1: Hai Client sinh cặp khóa
        private_a, public_a = generate_key_pair()
        private_b, public_b = generate_key_pair()

        print("[OK] Client A sinh cặp khóa thành công")
        print("[OK] Client B sinh cặp khóa thành công")

        # Bước 2: Chuyển Public Key sang Base64
        encoded_a = serialize_public_key(public_a)
        encoded_b = serialize_public_key(public_b)

        print("[OK] Chuyển Public Key sang Base64 thành công")

        # Bước 3: Mô phỏng trao đổi khóa công khai
        received_a = deserialize_public_key(encoded_b)
        received_b = deserialize_public_key(encoded_a)

        print("[OK] Hai Client nhận và khôi phục khóa công khai")

        # Bước 4: Tính bí mật chung
        shared_a = derive_shared_secret(private_a, received_a)
        shared_b = derive_shared_secret(private_b, received_b)

        print("Độ dài Shared Secret A:", len(shared_a), "bytes")
        print("Độ dài Shared Secret B:", len(shared_b), "bytes")

        # Bước 5: Kiểm tra kết quả
        self.assertEqual(len(shared_a), 32)
        self.assertEqual(len(shared_b), 32)
        self.assertEqual(
            shared_a,
            shared_b,
            "Hai Shared Secret không giống nhau"
        )

        print("[PASS] Hai Shared Secret giống nhau")
        print("===== KIỂM THỬ THÀNH CÔNG =====")
