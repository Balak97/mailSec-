# mailSEC - Envoi de fichiers signes et chiffres

Application Django inspirée d'une interface mail sombre, permettant:

- d'envoyer un fichier signe numeriquement et chiffre;
- de notifier le destinataire par email;
- de decrypter le fichier cote destinataire;
- de verifier l'integrite via signature numerique.

## Installation

```bash
python -m pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

## Configuration email (optionnel)

Par defaut, les emails sont affiches dans la console Django.
Pour utiliser un SMTP reel, definir des variables d'environnement:

- `EMAIL_BACKEND`
- `EMAIL_HOST`
- `EMAIL_PORT`
- `EMAIL_USE_TLS`
- `EMAIL_HOST_USER`
- `EMAIL_HOST_PASSWORD`
- `DEFAULT_FROM_EMAIL`

## Securite des cles privees

Les cles privees RSA utilisateurs sont stockees chiffrees en base (Fernet), derivees de:

- `KEYSTORE_SECRET` (si defini), sinon `SECRET_KEY`.

Definir `KEYSTORE_SECRET` en production.
