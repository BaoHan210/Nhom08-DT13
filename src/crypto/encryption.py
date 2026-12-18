
"""
Module mã hóa và giải mã AES-256-GCM.
Đề tài ĐT13 - Ứng dụng chat mã hóa đầu cuối.
"""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# Các thông số kỹ thuật thống nhất của nhóm
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


class EncryptionError(Exception):
    """Lỗi mã hóa hoặc giải mã tin nhắn."""
    pass


def validate_key(key: bytes) -> None:
    """Kiểm tra khóa AES-256."""

    if not isinstance(key, bytes):
        raise EncryptionError("Khóa AES phải có kiểu bytes.")

    if len(key) != KEY_SIZE:
        raise EncryptionError("Khóa AES phải có độ dài 32 bytes.")


def validate_aad(aad: bytes | None) -> None:
    """AAD phải là bytes; None chỉ dành cho lời gọi không dùng AAD."""
    if aad is not None and not isinstance(aad, bytes):
        raise EncryptionError("AAD phải có kiểu bytes.")


def encrypt_message(
    key: bytes,
    plaintext: str,
    *,
    aad: bytes | None = None
) -> tuple[bytes, bytes]:
    """
    Mã hóa tin nhắn bằng AES-256-GCM.
    Client chat phải truyền AAD từ sender và receiver.

    Trả về:
        nonce: 12 bytes.
        ciphertext_and_tag: Bản mã nối với tag xác thực.
    """

    validate_key(key)
    validate_aad(aad)

    if not isinstance(plaintext, str):
        raise EncryptionError("Tin nhắn phải có kiểu chuỗi.")

    # Tạo nonce mới cho mỗi lần mã hóa
    nonce = os.urandom(NONCE_SIZE)

    # Khởi tạo AES-GCM với khóa phiên
    aesgcm = AESGCM(key)

    # Chuyển nội dung sang UTF-8
    plaintext_bytes = plaintext.encode("utf-8")

    # Mã hóa và tạo authentication tag
    ciphertext_and_tag = aesgcm.encrypt(
        nonce,
        plaintext_bytes,
        aad
    )

    return nonce, ciphertext_and_tag


def decrypt_message(
    key: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    *,
    aad: bytes | None = None
) -> str:
    """
    Xác thực và giải mã tin nhắn AES-256-GCM.

    Chỉ trả về nội dung khi xác thực thành công.
    AAD phải giống chính xác AAD khi mã hóa; không thử lại với None.
    """

    validate_key(key)
    validate_aad(aad)

    if not isinstance(nonce, bytes):
        raise EncryptionError("Nonce phải có kiểu bytes.")

    if len(nonce) != NONCE_SIZE:
        raise EncryptionError("Nonce phải có độ dài 12 bytes.")

    if not isinstance(ciphertext_and_tag, bytes):
        raise EncryptionError("Bản mã phải có kiểu bytes.")

    if len(ciphertext_and_tag) < TAG_SIZE:
        raise EncryptionError("Dữ liệu mã hóa không hợp lệ.")

    aesgcm = AESGCM(key)

    try:
        plaintext_bytes = aesgcm.decrypt(
            nonce,
            ciphertext_and_tag,
            aad
        )

        return plaintext_bytes.decode("utf-8")

    except InvalidTag:
        raise EncryptionError(
            "DECRYPTION_FAILED: Xác thực AES-GCM thất bại."
        ) from None

    except UnicodeDecodeError:
        raise EncryptionError(
            "Nội dung giải mã không đúng định dạng UTF-8."
        ) from None
