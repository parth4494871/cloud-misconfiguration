import os
import secrets

SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
DATABASE = os.environ.get('DATABASE', 'cloud_scanner.db')
UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', 'uploads')
JWT_EXPIRATION = int(os.environ.get('JWT_EXPIRATION', '86400'))
