import os
import uuid
from pathlib import Path
import pytest

_test_path = Path(__file__).resolve().parent.parent / ('test-' + uuid.uuid4().hex + '.db')
os.environ['DATABASE_URL'] = os.environ.get('THREATHUNT_TEST_DATABASE_URL', 'sqlite:///' + _test_path.as_posix())
os.environ['JWT_SECRET'] = 'test-only-secret-with-at-least-32-characters'
os.environ['COOKIE_SECURE'] = 'false'
os.environ['ALLOWED_ORIGIN'] = 'http://localhost:5173'
for key in ('VIRUSTOTAL_API_KEY', 'ABUSEIPDB_API_KEY', 'OTX_API_KEY'):
    os.environ[key] = ''

from fastapi.testclient import TestClient
from app.main import app
from app.db import Base, engine, SessionLocal, Role, User
from app.security import hasher

@pytest.fixture(autouse=True)
def database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        db.add_all([Role(name='Super Admin'), Role(name='Analyst')])
        db.flush()
        db.add_all([User(email='admin@example.com', name='Admin', password_hash=hasher.hash('initial-password-123'), role='Super Admin', must_change=True),
                    User(email='analyst@example.com', name='Analyst', password_hash=hasher.hash('analyst-password-123'), role='Analyst', must_change=False)])
        db.commit()

@pytest.fixture
def client():
    with TestClient(app, headers={'Origin': 'http://localhost:5173'}) as client:
        yield client

def pytest_sessionfinish(session, exitstatus):
    engine.dispose()
    _test_path.unlink(missing_ok=True)

def authenticate(client, admin=True):
    r = client.post('/api/auth/login', json={'email': 'admin@example.com' if admin else 'analyst@example.com', 'password': 'initial-password-123' if admin else 'analyst-password-123'})
    assert r.status_code == 200, r.text
    client.headers['X-CSRF-Token'] = r.json()['csrf']
    if admin:
        r = client.post('/api/auth/password', json={'current_password': 'initial-password-123', 'new_password': 'new-strong-password-123'})
        assert r.status_code == 200, r.text
        client.headers['X-CSRF-Token'] = r.json()['csrf']
    return client
