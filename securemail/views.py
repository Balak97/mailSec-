from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.files.base import ContentFile
from django.core.mail import EmailMessage
from django.db.models import Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.utils import timezone
from cryptography.hazmat.primitives import serialization

from .crypto_utils import (
    PayloadDecryptError,
    decrypt_and_verify_payload,
    decrypt_text,
    encrypt_text,
    generate_rsa_key_pair,
    load_public_key,
    public_key_fingerprint,
    protect_private_key,
    recover_private_key,
    sign_and_encrypt_payload,
)
from .forms import ComposeMessageForm, SignUpForm
from .models import SecureMessage, UserSigningKey


def signup_view(request):
    if request.user.is_authenticated:
        return redirect('inbox')

    if request.method == 'POST':
        form = SignUpForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, 'Аккаунт успешно создан.')
            return redirect('inbox')
    else:
        form = SignUpForm()

    return render(request, 'securemail/signup.html', {'form': form})


@login_required
def compose_view(request):
    _ensure_signing_key_exists(request.user)
    if request.method == 'POST':
        form = ComposeMessageForm(request.POST, request.FILES, current_user=request.user)
        if form.is_valid():
            recipient = form.cleaned_data['recipient']
            uploaded_file = form.cleaned_data['file']
            selected_signing_key = (
                UserSigningKey.objects.filter(
                    user=request.user,
                    status=UserSigningKey.STATUS_ACTIVE,
                )
                .order_by('-created_at')
                .first()
            )
            if selected_signing_key is None:
                form.add_error(None, 'Нет активного ключа для подписи сообщения.')
                return render(request, 'securemail/compose.html', {'form': form})
            sender_private = recover_private_key(selected_signing_key.private_key_encrypted)
            sender_public_pem = selected_signing_key.public_key_pem
            signer_key_status = selected_signing_key.status

            recipient_public = load_public_key(recipient.keypair.public_key_pem)
            encrypted_payload = sign_and_encrypt_payload(
                file_bytes=uploaded_file.read(),
                file_name=uploaded_file.name,
                subject=form.cleaned_data['subject'],
                body=form.cleaned_data['body'],
                sender_username=request.user.username,
                sender_private_key=sender_private,
                signer_public_pem=sender_public_pem,
                recipient_public_key=recipient_public,
            )

            secure_message = SecureMessage(
                sender=request.user,
                recipient=recipient,
                subject=form.cleaned_data['subject'],
                body=encrypt_text(form.cleaned_data['body']),
                original_filename=uploaded_file.name,
                signature_algorithm='RSA-PSS-SHA256',
                encryption_algorithm='RSA-OAEP + AES-GCM',
                signer_fingerprint=public_key_fingerprint(sender_public_pem),
                signer_key_status=signer_key_status,
                used_uploaded_signing_key=False,
            )
            secure_message.encrypted_file.save(
                f'{uploaded_file.name}.mailsec',
                ContentFile(encrypted_payload),
                save=True,
            )

            if recipient.email:
                mail = EmailMessage(
                    subject=f'[mailSEC] {secure_message.subject}',
                    body=(
                        f'Пользователь {request.user.username} отправил вам подписанный и зашифрованный файл.\n'
                        f'Войдите в приложение, чтобы расшифровать файл и проверить подпись.'
                    ),
                    to=[recipient.email],
                )
                mail.attach(
                    filename=f'{uploaded_file.name}.mailsec',
                    content=encrypted_payload,
                    mimetype='application/octet-stream',
                )
                mail.send(fail_silently=True)

            messages.success(request, 'Защищенное сообщение отправлено.')
            return redirect('inbox')
    else:
        form = ComposeMessageForm(current_user=request.user)

    return render(request, 'securemail/compose.html', {'form': form})


def _mark_inbox_message_read(message: SecureMessage, user: User) -> None:
    if message.read_at is not None or message.recipient_id != user.id:
        return
    now = timezone.now()
    SecureMessage.objects.filter(pk=message.pk, recipient=user).update(read_at=now)
    message.read_at = now


@login_required
def inbox_view(request, message_id=None):
    messages_list = SecureMessage.objects.filter(recipient=request.user).select_related('sender', 'recipient')
    selected_message = None
    decrypted_data = None

    if message_id:
        selected_message = get_object_or_404(messages_list, id=message_id)
        if request.method == 'GET':
            _mark_inbox_message_read(selected_message, request.user)

    if request.method == 'POST' and selected_message:
        _mark_inbox_message_read(selected_message, request.user)
        action = request.POST.get('action')
        if action == 'decrypt':
            try:
                decrypted_data = _decrypt_for_user(selected_message, request.user)
            except PayloadDecryptError as exc:
                messages.error(request, str(exc))
            else:
                if (
                    decrypted_data['signature_valid']
                    and decrypted_data['mail_integrity_valid']
                    and decrypted_data['document_integrity_valid']
                    and decrypted_data['authenticity_valid']
                ):
                    messages.success(request, 'Проверка пройдена: подпись, целостность и подлинность подтверждены.')
                else:
                    messages.error(request, 'Проверка не пройдена: проверьте детали безопасности.')

    context = {
        'box_type': 'inbox',
        'messages_list': messages_list,
        'selected_message': selected_message,
        'selected_body': decrypt_text(selected_message.body) if selected_message else '',
        'decrypted_data': decrypted_data,
        'selected_message_id': message_id,
    }
    return render(request, 'securemail/mailbox.html', context)


@login_required
def sent_view(request, message_id=None):
    messages_list = SecureMessage.objects.filter(sender=request.user).select_related('sender', 'recipient')
    selected_message = None
    if message_id:
        selected_message = get_object_or_404(messages_list, id=message_id)

    context = {
        'box_type': 'sent',
        'messages_list': messages_list,
        'selected_message': selected_message,
        'selected_body': decrypt_text(selected_message.body) if selected_message else '',
        'selected_message_id': message_id,
    }
    return render(request, 'securemail/mailbox.html', context)


@login_required
def mailbox_list_poll_view(request):
    """Fragment HTML de la liste pour rafraichissement sans rechargement de page."""
    box = request.GET.get('box', 'inbox')
    if box not in ('inbox', 'sent'):
        return JsonResponse({'error': 'bad box'}, status=400)

    selected_raw = request.GET.get('selected', '').strip()
    selected_id = int(selected_raw) if selected_raw.isdigit() else None

    if box == 'inbox':
        messages_list = (
            SecureMessage.objects.filter(recipient=request.user)
            .select_related('sender', 'recipient')
        )
        unread_count = SecureMessage.objects.filter(
            recipient=request.user,
            read_at__isnull=True,
        ).count()
    else:
        messages_list = (
            SecureMessage.objects.filter(sender=request.user)
            .select_related('sender', 'recipient')
        )
        unread_count = SecureMessage.objects.filter(
            recipient=request.user,
            read_at__isnull=True,
        ).count()

    html = render_to_string(
        'securemail/_mail_list_items.html',
        {
            'messages_list': messages_list,
            'box_type': box,
            'selected_id': selected_id,
        },
        request=request,
    )
    return JsonResponse({'html': html, 'unread_count': unread_count})


@login_required
def recipient_suggest_view(request):
    q = (request.GET.get('q') or '').strip()
    if len(q) < 1:
        return JsonResponse({'suggestions': []})

    users = (
        User.objects.filter(Q(username__icontains=q) | Q(email__icontains=q))
        .exclude(id=request.user.id)
        .order_by('username')[:15]
    )
    suggestions = [
        {
            'username': u.username,
            'email': u.email or '',
            'display': f'{u.username}' + (f' · {u.email}' if u.email else ''),
        }
        for u in users
    ]
    return JsonResponse({'suggestions': suggestions})


@login_required
def download_decrypted_view(request, message_id):
    secure_message = get_object_or_404(SecureMessage, id=message_id)
    if secure_message.recipient != request.user:
        raise Http404('Сообщение не найдено.')

    try:
        decrypted = _decrypt_for_user(secure_message, request.user)
    except PayloadDecryptError as exc:
        return HttpResponse(str(exc), status=400, content_type='text/plain; charset=utf-8')
    response = HttpResponse(decrypted['file_bytes'], content_type='application/octet-stream')
    response['Content-Disposition'] = f'attachment; filename="{decrypted["filename"]}"'
    response['X-Signature-Valid'] = 'true' if decrypted['signature_valid'] else 'false'
    return response


def _decrypt_for_user(secure_message: SecureMessage, user: User):
    if secure_message.recipient != user:
        raise Http404('Сообщение не найдено.')
    recipient_private = recover_private_key(user.keypair.private_key_encrypted)
    active_fingerprints = set(
        UserSigningKey.objects.filter(
            user=secure_message.sender,
            status=UserSigningKey.STATUS_ACTIVE,
        ).values_list('fingerprint', flat=True)
    )
    revoked_fingerprints = set(
        UserSigningKey.objects.filter(
            user=secure_message.sender,
            status=UserSigningKey.STATUS_REVOKED,
        ).values_list('fingerprint', flat=True)
    )
    with secure_message.encrypted_file.open('rb') as f:
        container_bytes = f.read()
    return decrypt_and_verify_payload(
        container_bytes=container_bytes,
        recipient_private_key=recipient_private,
        active_fingerprints=active_fingerprints,
        revoked_fingerprints=revoked_fingerprints,
        expected_sender_username=secure_message.sender.username,
        expected_subject=secure_message.subject,
        expected_body=decrypt_text(secure_message.body),
    )


def _ensure_signing_key_exists(user: User):
    if user.signing_keys.exists():
        return
    private_pem, public_pem = generate_rsa_key_pair()
    public_key = public_pem.decode('utf-8')
    UserSigningKey.objects.create(
        user=user,
        label='Основной ключ',
        public_key_pem=public_key,
        private_key_encrypted=protect_private_key(private_pem),
        fingerprint=public_key_fingerprint(public_key),
        status=UserSigningKey.STATUS_ACTIVE,
        revoked_at=None,
        revoked_reason='',
    )


@login_required
def my_private_key_view(request):
    _ensure_signing_key_exists(request.user)
    active_key = (
        UserSigningKey.objects.filter(
            user=request.user,
            status=UserSigningKey.STATUS_ACTIVE,
        )
        .order_by('-created_at')
        .first()
    )
    if active_key is None:
        raise Http404('Нет активного ключа.')

    private_key = recover_private_key(active_key.private_key_encrypted)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode('utf-8')

    return render(
        request,
        'securemail/my_private_key.html',
        {
            'private_pem': private_pem,
            'fingerprint': active_key.fingerprint,
            'key_label': active_key.label,
        },
    )


@login_required
def rotate_my_signing_key_view(request):
    if request.method != 'POST':
        return redirect('my-private-key')

    active_keys = list(
        UserSigningKey.objects.filter(
            user=request.user,
            status=UserSigningKey.STATUS_ACTIVE,
        )
    )

    private_pem, public_pem = generate_rsa_key_pair()
    new_public_pem = public_pem.decode('utf-8')
    UserSigningKey.objects.create(
        user=request.user,
        label='Ключ после ротации',
        public_key_pem=new_public_pem,
        private_key_encrypted=protect_private_key(private_pem),
        fingerprint=public_key_fingerprint(new_public_pem),
        status=UserSigningKey.STATUS_ACTIVE,
        revoked_at=None,
        revoked_reason='',
    )

    now = timezone.now()
    for key in active_keys:
        key.status = UserSigningKey.STATUS_REVOKED
        key.revoked_at = now
        key.revoked_reason = 'Компрометация: ротация по запросу пользователя'
        key.save(update_fields=['status', 'revoked_at', 'revoked_reason'])

    messages.success(
        request,
        'Новый ключ создан. Предыдущий активный ключ отозван как потенциально скомпрометированный.',
    )
    return redirect('my-private-key')
