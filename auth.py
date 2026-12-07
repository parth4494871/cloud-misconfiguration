from functools import wraps
from datetime import datetime, timedelta, timezone
import sqlite3
import bcrypt
import jwt
from flask import (Blueprint, render_template, request, redirect, url_for,
                   flash, make_response, g)
from config import SECRET_KEY, JWT_EXPIRATION
from database import create_user, get_user_by_email, get_user_by_id
from aws_connection import clear_aws_config

auth_bp = Blueprint('auth', __name__)


def hash_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def check_password(password, password_hash):
    try:
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
    except (ValueError, TypeError):
        return False


def create_token(user_id, role):
    return jwt.encode({'user_id': user_id, 'role': role,
                       'exp': datetime.now(timezone.utc) + timedelta(seconds=JWT_EXPIRATION)},
                      SECRET_KEY, algorithm='HS256')


def decode_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except jwt.InvalidTokenError:
        return None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('token')
        payload = decode_token(token) if token else None
        user = get_user_by_id(payload['user_id']) if payload and 'user_id' in payload else None
        if not user:
            flash('Please log in again.', 'warning')
            return redirect(url_for('auth.login'))
        g.user = user
        request.user_id = user['id']
        request.user_role = user['role']
        return f(*args, **kwargs)
    return decorated


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if getattr(request, 'user_role', None) not in roles:
                flash('You do not have permission to access this page.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        if not username or not email or not password:
            flash('All fields are required.', 'danger')
        elif len(password) < 6 or len(password.encode('utf-8')) > 72:
            flash('Use at least 6 characters and at most 72 UTF-8 bytes.', 'danger')
        elif get_user_by_email(email):
            flash('An account with this email already exists.', 'danger')
        else:
            try:
                # Never trust a role supplied by public registration.
                create_user(username, email, hash_password(password), 'user')
            except sqlite3.IntegrityError:
                flash('Username or email already exists.', 'danger')
            else:
                flash('Registration successful! Please log in.', 'success')
                return redirect(url_for('auth.login'))
    return render_template('register.html')


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        user = get_user_by_email(email) if email else None
        if not user or not password or not check_password(password, user['password_hash']):
            flash('Invalid email or password.', 'danger')
        else:
            response = make_response(redirect(url_for('dashboard')))
            response.set_cookie('token', create_token(user['id'], user['role']),
                                httponly=True, samesite='Lax',
                                secure=request.is_secure, max_age=JWT_EXPIRATION)
            flash('Welcome back, ' + user['username'] + '!', 'success')
            return response
    return render_template('login.html')


@auth_bp.route('/logout')
def logout():
    token = request.cookies.get('token')
    payload = decode_token(token) if token else None
    if payload and 'user_id' in payload:
        clear_aws_config(payload['user_id'])
    response = make_response(redirect(url_for('auth.login')))
    response.delete_cookie('token')
    flash('You have been logged out.', 'info')
    return response
