from django.contrib.auth.models import User
from django.db.models.signals import post_save
from django.dispatch import receiver

from .crypto_utils import generate_rsa_key_pair, protect_private_key, public_key_fingerprint
from .models import UserKeyPair, UserSigningKey


@receiver(post_save, sender=User)
def create_user_keys(sender, instance, created, **kwargs):
    if not created:
        return
    private_pem, public_pem = generate_rsa_key_pair()
    UserKeyPair.objects.create(
        user=instance,
        public_key_pem=public_pem.decode('utf-8'),
        private_key_encrypted=protect_private_key(private_pem),
    )
    signing_private, signing_public = generate_rsa_key_pair()
    signing_public_pem = signing_public.decode('utf-8')
    UserSigningKey.objects.create(
        user=instance,
        label='Основной ключ',
        public_key_pem=signing_public_pem,
        private_key_encrypted=protect_private_key(signing_private),
        fingerprint=public_key_fingerprint(signing_public_pem),
        status=UserSigningKey.STATUS_ACTIVE,
    )
