from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('securemail', '0003_securemessage_signer_key_status_usersigningkey'),
    ]

    operations = [
        migrations.AddField(
            model_name='securemessage',
            name='read_at',
            field=models.DateTimeField(
                blank=True,
                db_index=True,
                help_text='Quand le destinataire a ouvert le message (boite reception).',
                null=True,
            ),
        ),
    ]
