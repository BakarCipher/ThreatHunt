from typing import Literal
from pydantic import BaseModel, EmailStr, Field, ConfigDict

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)

class Login(Strict):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    remember: bool = False

class Password(Strict):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=12, max_length=128)

class UserCreate(Strict):
    email: EmailStr
    name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=12, max_length=128)
    role: Literal['Super Admin', 'Analyst'] = 'Analyst'

class UserUpdate(Strict):
    role: Literal['Super Admin', 'Analyst']
    active: bool

class Profile(Strict):
    name: str = Field(min_length=1, max_length=100)

class Analyze(Strict):
    value: str = Field(min_length=1, max_length=2048)

class CaseCreate(Strict):
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(default='', max_length=20000)
    recommendations: str = Field(default='', max_length=20000)
    severity: Literal['Low', 'Medium', 'High', 'Critical'] = 'Medium'
    priority: Literal['Low', 'Medium', 'High', 'Critical'] = 'Medium'
    analyst_id: int | None = None

class CaseUpdate(CaseCreate):
    status: Literal['Open', 'Investigating', 'Escalated', 'Resolved', 'Closed']

class Content(Strict):
    content: str = Field(min_length=1, max_length=20000)

class EvidenceCreate(Content):
    kind: Literal['note', 'evidence'] = 'note'

class Link(Strict):
    indicator_id: int

class TagCreate(Strict):
    name: str = Field(min_length=1, max_length=50)

class MapCreate(Strict):
    technique_id: str = Field(max_length=30)
    rationale: str = Field(min_length=10, max_length=10000)

class QueryCreate(Strict):
    name: str = Field(min_length=1, max_length=100)
    query: str = Field(min_length=1, max_length=300)

class IntegrationUpdate(Strict):
    enabled: bool
