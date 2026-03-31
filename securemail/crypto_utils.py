import base64
import binascii
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings


class PayloadDecryptError(Exception):
    """Conteneur .mailsec illisible ou cle du destinataire inadaptee."""


def _fernet() -> Fernet:
    digest = hashlib.sha256(settings.KEYSTORE_SECRET.encode('utf-8')).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_text(plain_text: str) -> str:
    raw = (plain_text or '').encode('utf-8')
    return _fernet().encrypt(raw).decode('utf-8')


def decrypt_text(encrypted_text: str) -> str:
    if not encrypted_text:
        return ''
    try:
        return _fernet().decrypt(encrypted_text.encode('utf-8')).decode('utf-8')
    except (InvalidToken, ValueError):
        # Compatibilite avec anciens messages stockes en clair.
        return encrypted_text


def generate_rsa_key_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def protect_private_key(private_pem: bytes) -> bytes:
    return _fernet().encrypt(private_pem)


def recover_private_key(encrypted_private: bytes):
    private_pem = _fernet().decrypt(encrypted_private)
    return serialization.load_pem_private_key(private_pem, password=None)


def load_public_key(public_pem: str):
    return serialization.load_pem_public_key(public_pem.encode('utf-8'))


def load_private_key_from_pem(private_pem_bytes: bytes, password: str | None = None):
    secret = password.encode('utf-8') if password else None
    return serialization.load_pem_private_key(private_pem_bytes, password=secret)


def public_key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('utf-8')


def public_key_fingerprint(public_pem: str) -> str:
    normalized = public_pem.strip().encode('utf-8')
    digest = hashlib.sha256(normalized).hexdigest()
    return ':'.join(digest[i:i + 2] for i in range(0, len(digest), 2))


def _canonical_json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')


def sign_and_encrypt_payload(
    file_bytes: bytes,
    file_name: str,
    subject: str,
    body: str,
    sender_username: str,
    sender_private_key,
    signer_public_pem: str,
    recipient_public_key,
):
    signed_payload = {
        'mail': {
            'subject': subject,
            'body': body,
            'sender_username': sender_username,
        },
        'document': {
            'filename': file_name,
            'file_b64': base64.b64encode(file_bytes).decode('ascii'),
        },
    }
    to_sign = _canonical_json_bytes(signed_payload)
    signature = sender_private_key.sign(
        to_sign,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    secure_envelope = {
        'signed_payload': signed_payload,
        'signature_b64': base64.b64encode(signature).decode('ascii'),
        'signature_alg': 'RSA-PSS-SHA256',
        'signer_public_key_pem': signer_public_pem,
        'signer_fingerprint': public_key_fingerprint(signer_public_pem),
    }
    plaintext_payload = json.dumps(secure_envelope).encode('utf-8')

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aes = AESGCM(aes_key)
    ciphertext = aes.encrypt(nonce, plaintext_payload, None)

    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    container = {
        'version': 1,
        'encrypted_key_b64': base64.b64encode(encrypted_key).decode('ascii'),
        'nonce_b64': base64.b64encode(nonce).decode('ascii'),
        'ciphertext_b64': base64.b64encode(ciphertext).decode('ascii'),
        'encryption': 'RSA-OAEP + AES-GCM',
    }
    return json.dumps(container).encode('utf-8')


def decrypt_and_verify_payload(
    container_bytes: bytes,
    recipient_private_key,
    active_fingerprints: set[str],
    revoked_fingerprints: set[str],
    expected_sender_username: str,
    expected_subject: str,
    expected_body: str,
):
    raw = container_bytes.lstrip(b'\xef\xbb\xbf')
    if not raw.strip():
        raise PayloadDecryptError('Пустой или повреждённый файл вложения.')

    try:
        container = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise PayloadDecryptError(
            'Файл не является корректным контейнером mailSEC (ошибка JSON).'
        ) from e

    try:
        enc_b64 = str(container['encrypted_key_b64']).strip()
        nonce_b64 = str(container['nonce_b64']).strip()
        ct_b64 = str(container['ciphertext_b64']).strip()
    except (KeyError, TypeError) as e:
        raise PayloadDecryptError(
            'Файл повреждён: отсутствуют поля шифрования (encrypted_key_b64, nonce_b64, ciphertext_b64).'
        ) from e

    try:
        enc_key = base64.b64decode(enc_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
        ciphertext = base64.b64decode(ct_b64, validate=True)
    except binascii.Error as e:
        raise PayloadDecryptError(
            'Файл повреждён: неверная кодировка Base64 во вложении.'
        ) from e

    rsa_block_len = recipient_private_key.key_size // 8
    if len(enc_key) != rsa_block_len:
        raise PayloadDecryptError(
            'Не удалось расшифровать: длина RSA-блока не совпадает с вашей ключевой парой '
            '(повреждённый файл, несовместимый формат или ключ получателя был пересоздан после отправки).'
        )

    try:
        aes_key = recipient_private_key.decrypt(
            enc_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as e:
        raise PayloadDecryptError(
            'Не удалось расшифровать ключ AES: неверный закрытый ключ получателя или повреждённый файл.'
        ) from e

    if len(aes_key) != 32:
        raise PayloadDecryptError('Внутренняя ошибка: после RSA ожидался ключ AES 256 бит.')

    aes = AESGCM(aes_key)
    try:
        plaintext_payload = aes.decrypt(nonce, ciphertext, None)
    except InvalidTag as e:
        raise PayloadDecryptError(
            'Не удалось расшифровать содержимое: данные повреждены или изменены (проверка AES-GCM).'
        ) from e

    try:
        secure_envelope = json.loads(plaintext_payload.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise PayloadDecryptError(
            'Внутреннее содержимое контейнера повреждено (ошибка JSON после AES).'
        ) from e
    signed_payload = secure_envelope['signed_payload']
    file_bytes = base64.b64decode(signed_payload['document']['file_b64'])
    signature = base64.b64decode(secure_envelope['signature_b64'])
    signer_public_pem = secure_envelope['signer_public_key_pem']
    signer_public_key = load_public_key(signer_public_pem)

    signature_valid = True
    try:
        signer_public_key.verify(
            signature,
            _canonical_json_bytes(signed_payload),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except Exception:
        signature_valid = False

    signed_mail = signed_payload['mail']
    mail_integrity_valid = (
        signed_mail.get('sender_username') == expected_sender_username
        and signed_mail.get('subject') == expected_subject
        and (signed_mail.get('body') or '') == (expected_body or '')
    )

    document_integrity_valid = signature_valid
    actual_fingerprint = public_key_fingerprint(signer_public_pem)
    key_is_revoked = actual_fingerprint in revoked_fingerprints
    key_is_active = actual_fingerprint in active_fingerprints
    authenticity_valid = signature_valid and key_is_active and not key_is_revoked
    authenticity_reason = 'unknown'
    if not signature_valid:
        authenticity_reason = 'invalid_signature'
    elif key_is_revoked:
        authenticity_reason = 'revoked_key'
    elif key_is_active:
        authenticity_reason = 'trusted_active_key'
    else:
        authenticity_reason = 'untrusted_key'

    return {
        'filename': signed_payload['document']['filename'],
        'file_bytes': file_bytes,
        'signature_valid': signature_valid,
        'mail_integrity_valid': mail_integrity_valid,
        'document_integrity_valid': document_integrity_valid,
        'authenticity_valid': authenticity_valid,
        'signer_fingerprint': actual_fingerprint,
        'authenticity_reason': authenticity_reason,
        'signature_algorithm': secure_envelope.get('signature_alg', 'RSA-PSS-SHA256'),
        'encryption_algorithm': container.get('encryption', 'RSA-OAEP + AES-GCM'),
    }
