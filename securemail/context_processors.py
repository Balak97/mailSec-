from .models import SecureMessage


def mailbox_extras(request):
    if not getattr(request.user, 'is_authenticated', False):
        return {'inbox_unread_count': 0}
    unread = SecureMessage.objects.filter(
        recipient=request.user,
        read_at__isnull=True,
    ).count()
    return {'inbox_unread_count': unread}
