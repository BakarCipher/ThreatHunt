from datetime import datetime, timezone
from sqlalchemy import create_engine, Column, Integer, String, Text, Boolean, DateTime, ForeignKey, JSON, UniqueConstraint
from sqlalchemy.orm import declarative_base, sessionmaker
from .config import settings

engine = create_engine(settings.database_url, pool_pre_ping=True, **({'connect_args': {'check_same_thread': False}} if settings.database_url.startswith('sqlite') else {}))
SessionLocal = sessionmaker(engine, expire_on_commit=False)
Base = declarative_base()

def now():
    return datetime.now(timezone.utc)

class Role(Base):
    __tablename__ = 'roles'
    name = Column(String(30), primary_key=True)

class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True)
    email = Column(String(254), unique=True, nullable=False)
    name = Column(String(100), nullable=False)
    password_hash = Column(Text, nullable=False)
    role = Column(String(30), ForeignKey('roles.name'), nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    must_change = Column(Boolean, default=True, nullable=False)
    token_version = Column(Integer, default=0, nullable=False)

class Indicator(Base):
    __tablename__ = 'indicators'
    id = Column(Integer, primary_key=True)
    value = Column(String(2048), unique=True, nullable=False)
    kind = Column(String(20), nullable=False)
    score = Column(Integer, nullable=True)
    country = Column(String(100), nullable=True)
    latitude = Column(String(30), nullable=True)
    longitude = Column(String(30), nullable=True)
    created_at = Column(DateTime(timezone=True), default=now, index=True)
    updated_at = Column(DateTime(timezone=True), default=now)

class IntelResult(Base):
    __tablename__ = 'intelligence_results'
    id = Column(Integer, primary_key=True)
    indicator_id = Column(Integer, ForeignKey('indicators.id'), nullable=False, index=True)
    provider = Column(String(30), nullable=False)
    status = Column(String(30), nullable=False)
    data = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)

class Case(Base):
    __tablename__ = 'investigations'
    id = Column(Integer, primary_key=True)
    title = Column(String(200), nullable=False)
    summary = Column(Text, default='')
    recommendations = Column(Text, default='')
    status = Column(String(20), default='Open', index=True)
    severity = Column(String(20), default='Medium')
    priority = Column(String(20), default='Medium')
    analyst_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    created_at = Column(DateTime(timezone=True), default=now, index=True)
    updated_at = Column(DateTime(timezone=True), default=now)

class CaseIndicator(Base):
    __tablename__ = 'case_indicators'
    case_id = Column(Integer, ForeignKey('investigations.id'), primary_key=True)
    indicator_id = Column(Integer, ForeignKey('indicators.id'), primary_key=True)

class Evidence(Base):
    __tablename__ = 'evidence'
    id = Column(Integer, primary_key=True)
    case_id = Column(Integer, ForeignKey('investigations.id'), index=True, nullable=False)
    author_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    kind = Column(String(20), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)

class Tag(Base):
    __tablename__ = 'indicator_tags'
    indicator_id = Column(Integer, ForeignKey('indicators.id'), primary_key=True)
    name = Column(String(50), primary_key=True)

class IndicatorNote(Base):
    __tablename__ = 'indicator_notes'
    id = Column(Integer, primary_key=True)
    indicator_id = Column(Integer, ForeignKey('indicators.id'), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=now)

class Technique(Base):
    __tablename__ = 'techniques'
    id = Column(String(30), primary_key=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    tactics = Column(JSON, nullable=False)
    groups = Column(JSON, nullable=False)
    url = Column(String(300), nullable=False)

class Mapping(Base):
    __tablename__ = 'technique_mappings'
    case_id = Column(Integer, ForeignKey('investigations.id'), primary_key=True)
    technique_id = Column(String(30), ForeignKey('techniques.id'), primary_key=True)
    rationale = Column(Text, nullable=False)
    author_id = Column(Integer, ForeignKey('users.id'), nullable=False)

class SavedQuery(Base):
    __tablename__ = 'saved_queries'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    name = Column(String(100), nullable=False)
    query = Column(String(300), nullable=False)

class Integration(Base):
    __tablename__ = 'integration_settings'
    provider = Column(String(30), primary_key=True)
    enabled = Column(Boolean, default=True, nullable=False)

class Audit(Base):
    __tablename__ = 'audit_logs'
    id = Column(Integer, primary_key=True)
    actor_id = Column(Integer, ForeignKey('users.id'), nullable=True)
    action = Column(String(100), nullable=False)
    entity = Column(String(100), nullable=False)
    detail = Column(Text, default='')
    created_at = Column(DateTime(timezone=True), default=now, index=True)

class RateBucket(Base):
    __tablename__ = 'rate_buckets'
    key = Column(String(200), primary_key=True)
    count = Column(Integer, default=0, nullable=False)
    window = Column(Integer, nullable=False)

def get_db():
    with SessionLocal() as db:
        yield db
