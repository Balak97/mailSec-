from django.contrib.auth import views as auth_views
from django.urls import path

from . import views

urlpatterns = [
    path('', views.inbox_view, name='inbox'),
    path('inbox/<int:message_id>/', views.inbox_view, name='inbox-detail'),
    path('sent/', views.sent_view, name='sent'),
    path('sent/<int:message_id>/', views.sent_view, name='sent-detail'),
    path('compose/', views.compose_view, name='compose'),
    path('signup/', views.signup_view, name='signup'),
    path('login/', auth_views.LoginView.as_view(template_name='securemail/login.html'), name='login'),
    path('logout/', auth_views.LogoutView.as_view(), name='logout'),
    path('my-private-key/', views.my_private_key_view, name='my-private-key'),
    path('my-private-key/rotate/', views.rotate_my_signing_key_view, name='rotate-my-signing-key'),
    path('messages/<int:message_id>/download/', views.download_decrypted_view, name='download-decrypted'),
    path('api/mailbox/list/', views.mailbox_list_poll_view, name='mailbox-list-poll'),
    path('api/users/suggest/', views.recipient_suggest_view, name='recipient-suggest'),
]
