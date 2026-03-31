from django.contrib.auth.models import User
from django.db import models


class UserKeyPair(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='keypair')
    public_key_pem = models.TextField()
    private_key_encrypted = models.BinaryField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f'Clés de {self.user.username}'


class UserSigningKey(models.Model):
    STATUS_ACTIVE = 'active'
    STATUS_REVOKED = 'revoked'
    STATUS_EXPIRED = 'expired'
    STATUS_CHOICES = (
        (STATUS_ACTIVE, 'Active'),
        (STATUS_REVOKED, 'Revoquee'),
        (STATUS_EXPIRED, 'Expiree'),
    )

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='signing_keys')
    label = models.CharField(max_length=120, default='Cle de signature')
    public_key_pem = models.TextField()
    private_key_encrypted = models.BinaryField()
    fingerprint = models.CharField(max_length=191, db_index=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_ACTIVE)
    revoked_reason = models.CharField(max_length=255, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.user.username} - {self.label} ({self.status})'


class SecureMessage(models.Model):
    sender = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='sent_secure_messages',
    )
    recipient = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='received_secure_messages',
    )
    subject = models.CharField(max_length=255)
    body = models.TextField(blank=True)
    encrypted_file = models.FileField(upload_to='secure_payloads/')
    original_filename = models.CharField(max_length=255)
    signature_algorithm = models.CharField(max_length=100, default='RSA-PSS-SHA256')
    encryption_algorithm = models.CharField(max_length=100, default='RSA-OAEP + AES-GCM')
    signer_fingerprint = models.CharField(max_length=191, blank=True)
    signer_key_status = models.CharField(max_length=20, blank=True)
    used_uploaded_signing_key = models.BooleanField(default=False)
    read_at = models.DateTimeField(
        null=True,
        blank=True,
        db_index=True,
        help_text='Quand le destinataire a ouvert le message (boite reception).',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.subject} ({self.sender.username} -> {self.recipient.username})'
