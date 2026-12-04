from sqlalchemy import select
from .db import SessionLocal, Role, User, Integration
from .security import hasher
from .config import settings
from .intelligence import PROVIDERS

def seed():
    if not settings.admin_email or len(settings.admin_password) < 12:
        raise SystemExit('Set ADMIN_EMAIL and ADMIN_PASSWORD (12+ characters) in the environment')
    with SessionLocal() as db:
        for name in ('Super Admin', 'Analyst'):
            if not db.get(Role, name):
                db.add(Role(name=name))
        db.flush()
        if not db.scalar(select(User).where(User.email == settings.admin_email.lower())):
            db.add(User(email=settings.admin_email.lower(), name='Administrator', password_hash=hasher.hash(settings.admin_password), role='Super Admin', must_change=True))
        for provider in PROVIDERS:
            if not db.get(Integration, provider):
                db.add(Integration(provider=provider, enabled=True))
        db.commit()
    print('Development administrator ensured. No threat records generated.')

if __name__ == '__main__':
    seed()
