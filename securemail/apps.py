from django.apps import AppConfig


class SecuremailConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'securemail'

    def ready(self):
        import securemail.signals  # noqa: F401
