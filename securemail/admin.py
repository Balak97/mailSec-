from django.contrib import admin
from django.utils import timezone

from .crypto_utils import generate_rsa_key_pair, protect_private_key, public_key_fingerprint
from .models import SecureMessage, UserKeyPair, UserSigningKey


@admin.register(UserKeyPair)
class UserKeyPairAdmin(admin.ModelAdmin):
    list_display = ('user', 'created_at')
    search_fields = ('user__username', 'user__email')


@admin.action(description='Отозвать выбранные ключи')
def revoke_selected_keys(modeladmin, request, queryset):
    queryset.update(
        status=UserSigningKey.STATUS_REVOKED,
        revoked_at=timezone.now(),
        revoked_reason='Отзыв администратором',
    )


@admin.action(description='Ротация выбранных ключей')
def rotate_selected_keys(modeladmin, request, queryset):
    for key in queryset.select_related('user'):
        if key.status != UserSigningKey.STATUS_ACTIVE:
            continue
        private_pem, public_pem = generate_rsa_key_pair()
        new_public = public_pem.decode('utf-8')
        UserSigningKey.objects.create(
            user=key.user,
            label='Ключ после ротации',
            public_key_pem=new_public,
            private_key_encrypted=protect_private_key(private_pem),
            fingerprint=public_key_fingerprint(new_public),
            status=UserSigningKey.STATUS_ACTIVE,
        )
        key.status = UserSigningKey.STATUS_REVOKED
        key.revoked_at = timezone.now()
        key.revoked_reason = 'Ротация ключа'
        key.save(update_fields=['status', 'revoked_at', 'revoked_reason'])


@admin.register(UserSigningKey)
class UserSigningKeyAdmin(admin.ModelAdmin):
    list_display = ('user', 'label', 'status', 'fingerprint', 'created_at', 'revoked_at')
    search_fields = ('user__username', 'user__email', 'fingerprint', 'label')
    list_filter = ('status', 'created_at', 'revoked_at')
    actions = [revoke_selected_keys, rotate_selected_keys]


@admin.register(SecureMessage)
class SecureMessageAdmin(admin.ModelAdmin):
    list_display = ('subject', 'sender', 'recipient', 'signer_key_status', 'created_at')
    search_fields = ('subject', 'sender__username', 'recipient__username', 'signer_fingerprint')
    list_filter = ('created_at', 'used_uploaded_signing_key', 'signer_key_status')

# Register your models here.
