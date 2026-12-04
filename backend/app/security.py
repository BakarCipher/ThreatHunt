import time
import secrets
import jwt
from datetime import timedelta
from fastapi import Depends, HTTPException, Request
from pwdlib import PasswordHash
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from .config import settings
from .db import User, RateBucket, get_db, now

hasher = PasswordHash.recommended()
DUMMY_HASH = hasher.hash('timing-equalization-password')

def limit(db, key, maximum=10, seconds=60):
    window = int(time.time()) // seconds
    insert = sqlite_insert if db.bind.dialect.name == 'sqlite' else pg_insert
    statement = insert(RateBucket).values(key=key, count=1, window=window)
    statement = statement.on_conflict_do_update(index_elements=['key'], set_={
        'count': __import__('sqlalchemy').case((RateBucket.window == window, RateBucket.count + 1), else_=1),
        'window': window,
    }).returning(RateBucket.count)
    count = db.execute(statement).scalar_one()
    db.commit()
    if count > maximum:
        raise HTTPException(429, 'Rate limit reached. Please try again later.', headers={'Retry-After': str(seconds)})

def session_user(request: Request, db=Depends(get_db)):
    token = request.cookies.get('th_session')
    try:
        payload = jwt.decode(token or '', settings.jwt_secret, algorithms=['HS256'], audience='threathunt', issuer='bakarcipher')
        user = db.get(User, int(payload['sub']))
        if not user or not user.active or user.token_version != payload['ver']:
            raise ValueError()
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if request.headers.get('origin') != settings.allowed_origin:
                raise HTTPException(403, 'Untrusted origin')
            csrf = request.headers.get('x-csrf-token', '')
            if not csrf or not csrf.isascii() or not secrets.compare_digest(csrf, payload['csrf']):
                raise HTTPException(403, 'Invalid CSRF token')
        request.state.csrf = payload['csrf']
        return user
    except HTTPException:
        raise
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        raise HTTPException(401, 'Session expired. Sign in again.')

def current_user(user=Depends(session_user)):
    if user.must_change:
        raise HTTPException(403, 'Change your initial password to continue.')
    return user

def admin(user=Depends(current_user)):
    if user.role != 'Super Admin':
        raise HTTPException(403, 'Super Admin access required')
    return user

def issue(user, response, remember=False):
    csrf = secrets.token_urlsafe(32)
    lifetime = timedelta(days=7) if remember else timedelta(hours=8)
    token = jwt.encode({'sub': str(user.id), 'ver': user.token_version, 'csrf': csrf,
                        'iat': now(), 'exp': now() + lifetime, 'aud': 'threathunt', 'iss': 'bakarcipher'}, settings.jwt_secret, algorithm='HS256')
    response.set_cookie('th_session', token, httponly=True, secure=settings.cookie_secure, samesite='strict',
                        max_age=int(lifetime.total_seconds()) if remember else None, path='/api')
    return csrf
