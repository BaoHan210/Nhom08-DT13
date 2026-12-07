from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .fingerprint import verify_fingerprint
from .key_exchange import derive_shared_secret


def derive_session_key(
    private_key,
    peer_public_key,
    expected_peer_fingerprint: str,
) -> bytes:
    """Tạo khóa phiên sau khi xác minh khóa công khai của đối phương."""
    if not verify_fingerprint(peer_public_key, expected_peer_fingerprint):
        raise ValueError("Fingerprint không khớp. Dừng thiết lập phiên.")

    shared_secret = derive_shared_secret(private_key, peer_public_key)

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"dt13-e2ee-chat-v1",
    ).derive(shared_secret)