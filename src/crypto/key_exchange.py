
import base64
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


# 1. Sinh cặp khóa ECDH
def generate_key_pair():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    return private_key, public_key


# 2. Chuyển khóa công khai sang Base64
def serialize_public_key(public_key):
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    return base64.b64encode(public_bytes).decode("utf-8")


# 3. Khôi phục khóa công khai từ Base64
def deserialize_public_key(encoded_key):
    public_bytes = base64.b64decode(encoded_key, validate=True)

    if len(public_bytes) != 65 or public_bytes[0] != 0x04:
        raise ValueError("Định dạng khóa công khai không hợp lệ")

    return ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        public_bytes
    )


# 4. Tính bí mật chung ECDH
def derive_shared_secret(private_key, peer_public_key):
    shared_secret = private_key.exchange(
        ec.ECDH(),
        peer_public_key
    )

    return shared_secret
