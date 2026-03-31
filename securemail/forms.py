from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User
from django.db.models import Q

from .models import UserSigningKey


class SignUpForm(UserCreationForm):
    email = forms.EmailField(required=True)

    class Meta:
        model = User
        fields = ('username', 'email', 'password1', 'password2')


class ComposeMessageForm(forms.Form):
    recipient_identifier = forms.CharField(
        label='Получатель',
        help_text='Введите username или email — появятся подсказки',
        widget=forms.TextInput(
            attrs={
                'placeholder': 'например: alice или alice@domaine.com',
                'id': 'id_recipient_identifier',
                'autocomplete': 'off',
                'class': 'recipient-input',
            }
        ),
    )
    subject = forms.CharField(max_length=255, label='Тема')
    body = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 6}),
        label='Сообщение',
    )
    file = forms.FileField(label='Файл для подписи/шифрования')

    def __init__(self, *args, **kwargs):
        self.current_user = kwargs.pop('current_user')
        super().__init__(*args, **kwargs)

    def clean_recipient_identifier(self):
        raw_value = self.cleaned_data['recipient_identifier'].strip()
        if not raw_value:
            raise forms.ValidationError('Получатель обязателен.')

        recipient = (
            User.objects.filter(Q(username__iexact=raw_value) | Q(email__iexact=raw_value))
            .exclude(id=self.current_user.id)
            .first()
        )
        if recipient is None:
            raise forms.ValidationError('Пользователь с такими данными не найден.')

        self.cleaned_data['recipient'] = recipient
        return raw_value

    def clean(self):
        cleaned_data = super().clean()
        has_active_key = UserSigningKey.objects.filter(
            user=self.current_user,
            status=UserSigningKey.STATUS_ACTIVE,
        ).exists()
        if not has_active_key:
            self.add_error(None, 'Нет активного ключа подписи. Обратитесь к администратору.')

        return cleaned_data
