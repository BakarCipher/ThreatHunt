import asyncio
import io
import logging
import time
from datetime import timedelta
from xml.sax.saxutils import escape
from fastapi import FastAPI, Depends, HTTPException, Request, Response, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy import select, func, or_, cast, Text as SqlText
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from .config import settings
from .db import *
from .schemas import *
from .security import session_user, current_user, admin, issue, hasher, DUMMY_HASH, limit
from .intelligence import classify, lookup, PROVIDERS

log = logging.getLogger('threathunt')
logging.basicConfig(level=logging.INFO, format='%(message)s')
app = FastAPI(title='BakarCipher ThreatHunt', version='1.0.0')
app.add_middleware(CORSMiddleware, allow_origins=[settings.allowed_origin], allow_credentials=True,
                   allow_methods=['GET', 'POST', 'PATCH', 'DELETE'], allow_headers=['Content-Type', 'X-CSRF-Token'])

@app.middleware('http')
async def headers(request, call_next):
    start = time.monotonic()
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    log.info(__import__('json').dumps({'event': 'request', 'method': request.method, 'status': response.status_code, 'duration_ms': round((time.monotonic()-start)*1000)}))
    return response

@app.exception_handler(IntegrityError)
async def conflict_handler(request, error):
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=409, content={'detail': 'This record already exists or conflicts with another update.'})

def dump(row):
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}

def public_user(user):
    return {k: getattr(user, k) for k in ('id', 'email', 'name', 'role', 'active', 'must_change')}

def audit(db, user, action, entity, detail=''):
    db.add(Audit(actor_id=user.id if user else None, action=action, entity=str(entity), detail=detail))

def found(db, model, ident):
    row = db.get(model, ident)
    if not row:
        raise HTTPException(404, 'Record not found')
    return row

def page(db, query, offset, size):
    return {'items': [dump(x) for x in db.scalars(query.offset(offset).limit(size))],
            'total': db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))}

def case_access(db, ident, user):
    case = found(db, Case, ident)
    if user.role != 'Super Admin' and case.analyst_id != user.id:
        raise HTTPException(403, 'This investigation is assigned to another analyst')
    return case

def case_scope(user):
    return True if user.role == 'Super Admin' else Case.analyst_id == user.id

@app.get('/api/health')
def health(db: Session = Depends(get_db)):
    db.execute(select(1))
    return {'status': 'ok', 'database': 'connected'}

@app.post('/api/auth/login')
def login(data: Login, request: Request, response: Response, db: Session = Depends(get_db)):
    if request.headers.get('origin') != settings.allowed_origin:
        raise HTTPException(403, 'Untrusted origin')
    limit(db, 'login-ip:' + request.client.host, 20, 300)
    limit(db, 'login-user:' + data.email.lower(), 10, 300)
    user = db.scalar(select(User).where(User.email == data.email.lower()))
    valid = hasher.verify(data.password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid or not user.active:
        audit(db, None, 'login_failed', 'authentication')
        db.commit()
        raise HTTPException(401, 'Invalid email or password')
    csrf = issue(user, response, data.remember)
    audit(db, user, 'login', 'authentication')
    db.commit()
    return {'user': public_user(user), 'csrf': csrf}

@app.get('/api/auth/me')
def me(request: Request, user=Depends(session_user)):
    return {'user': public_user(user), 'csrf': request.state.csrf}

@app.post('/api/auth/logout')
def logout(response: Response, user=Depends(session_user), db: Session = Depends(get_db)):
    user = db.merge(user)
    user.token_version += 1
    audit(db, user, 'logout', 'authentication')
    db.commit()
    response.delete_cookie('th_session', path='/api', secure=settings.cookie_secure, httponly=True, samesite='strict')
    return {'ok': True}

@app.post('/api/auth/password')
def password(data: Password, response: Response, user=Depends(session_user), db: Session = Depends(get_db)):
    limit(db, f'password:{user.id}', 5, 300)
    user = db.merge(user)
    if not hasher.verify(data.current_password, user.password_hash):
        raise HTTPException(400, 'Current password is incorrect')
    if data.current_password == data.new_password:
        raise HTTPException(422, 'Choose a different password')
    user.password_hash = hasher.hash(data.new_password)
    user.must_change = False
    user.token_version += 1
    audit(db, user, 'password_changed', f'user:{user.id}')
    db.commit()
    return {'user': public_user(user), 'csrf': issue(user, response)}

@app.patch('/api/profile')
def profile(data: Profile, user=Depends(current_user), db: Session = Depends(get_db)):
    user = db.merge(user)
    user.name = data.name
    audit(db, user, 'profile_updated', f'user:{user.id}')
    db.commit()
    return public_user(user)

@app.get('/api/analysts')
def analysts(user=Depends(current_user), db: Session = Depends(get_db)):
    return [public_user(x) for x in db.scalars(select(User).where(User.active.is_(True)))]

@app.get('/api/users')
def users(user=Depends(admin), db: Session = Depends(get_db)):
    return [public_user(x) for x in db.scalars(select(User).order_by(User.id))]

@app.post('/api/users', status_code=201)
def create_user(data: UserCreate, user=Depends(admin), db: Session = Depends(get_db)):
    row = User(email=data.email.lower(), name=data.name, password_hash=hasher.hash(data.password), role=data.role, must_change=True)
    db.add(row)
    db.flush()
    audit(db, user, 'user_created', f'user:{row.id}')
    db.commit()
    return public_user(row)

@app.patch('/api/users/{ident}')
def update_user(ident: int, data: UserUpdate, user=Depends(admin), db: Session = Depends(get_db)):
    if ident == user.id:
        raise HTTPException(400, 'You cannot change your own role or account activation')
    row = found(db, User, ident)
    row.role, row.active = data.role, data.active
    row.token_version += 1
    audit(db, user, 'user_updated', f'user:{ident}')
    db.commit()
    return public_user(row)

@app.get('/api/integrations')
def integrations(user=Depends(current_user), db: Session = Depends(get_db)):
    return [{'provider': p, 'configured': bool(getattr(settings, key)), 'enabled': db.get(Integration, p).enabled if db.get(Integration, p) else True} for p, key in PROVIDERS.items()]

@app.patch('/api/integrations/{provider}')
def update_integration(provider: str, data: IntegrationUpdate, user=Depends(admin), db: Session = Depends(get_db)):
    if provider not in PROVIDERS:
        raise HTTPException(404, 'Unknown provider')
    db.merge(Integration(provider=provider, enabled=data.enabled))
    audit(db, user, 'integration_updated', provider, str(data.enabled))
    db.commit()
    return {'ok': True}

@app.get('/api/dashboard')
def dashboard(days: int = Query(30, ge=1, le=365), user=Depends(current_user), db: Session = Depends(get_db)):
    cutoff = now() - timedelta(days=days)
    items = list(db.scalars(select(Indicator).where(Indicator.created_at >= cutoff)))
    cases = list(db.scalars(select(Case).where(case_scope(user))))
    trends = {}
    kinds, severity = {}, {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Unknown': 0}
    for i in items:
        day = i.created_at.date().isoformat()
        trends.setdefault(day, {'date': day, 'analyzed': 0, 'malicious': 0})
        trends[day]['analyzed'] += 1
        trends[day]['malicious'] += int(i.score is not None and i.score >= 70)
        kinds[i.kind] = kinds.get(i.kind, 0) + 1
        key = 'Unknown' if i.score is None else 'Critical' if i.score >= 90 else 'High' if i.score >= 70 else 'Medium' if i.score >= 40 else 'Low'
        severity[key] += 1
    return {'total': len(items), 'malicious': sum(i.score is not None and i.score >= 70 for i in items),
            'active': sum(c.status not in ('Closed', 'Resolved') for c in cases),
            'high_risk': sum(i.score is not None and i.score >= 90 for i in items),
            'trends': sorted(trends.values(), key=lambda t: t['date']),
            'distribution': [{'name': k, 'value': v} for k,v in kinds.items()],
            'severity': [{'name': k, 'value': v} for k,v in severity.items()],
            'recent_cases': [dump(c) for c in sorted(cases, key=lambda c: c.created_at, reverse=True)[:5]],
            'top_ips': [dump(i) for i in sorted([i for i in items if i.kind in ('IPv4', 'IPv6') and i.score is not None and i.score >= 40], key=lambda i: i.score, reverse=True)[:5]],
            'latest': [dump(i) for i in sorted(items, key=lambda i: i.updated_at, reverse=True)[:5]]}

@app.post('/api/indicators/analyze')
async def analyze(data: Analyze, user=Depends(current_user), db: Session = Depends(get_db)):
    limit(db, f'analyze:{user.id}', 20, 60)
    value, kind = classify(data.value)
    indicator = db.scalar(select(Indicator).where(Indicator.value == value))
    if indicator:
        recent = db.scalar(select(IntelResult).where(IntelResult.indicator_id == indicator.id).order_by(IntelResult.created_at.desc()))
        if recent and (now().replace(tzinfo=None) - recent.created_at.replace(tzinfo=None)).total_seconds() < 300:
            return indicator_detail(indicator.id, user, db)
    results = await asyncio.gather(*(lookup(p, value, kind, (db.get(Integration, p).enabled if db.get(Integration, p) else True)) for p in PROVIDERS))
    if not indicator:
        indicator = Indicator(value=value, kind=kind)
        db.add(indicator)
        db.flush()
    scores = []
    for provider, status, result in results:
        db.add(IntelResult(indicator_id=indicator.id, provider=provider, status=status, data=result))
        if status == 'available':
            if isinstance(result.get('score'), (int, float)):
                scores.append(max(0, min(100, int(result['score']))))
            for field in ('country', 'latitude', 'longitude'):
                if result.get(field) is not None:
                    setattr(indicator, field, str(result[field])[:100])
    indicator.score = max(scores) if scores else None
    indicator.updated_at = now()
    audit(db, user, 'indicator_analyzed', f'indicator:{indicator.id}')
    db.commit()
    return indicator_detail(indicator.id, user, db)

@app.get('/api/indicators')
def indicators(q: str = Query('', max_length=300), kind: str = '', country: str = '', risk: str = '', sort: str = 'recent',
               offset: int = Query(0, ge=0), size: int = Query(20, ge=1, le=100), user=Depends(current_user), db: Session = Depends(get_db)):
    query = select(Indicator).where(Indicator.value.icontains(q, autoescape=True))
    if kind:
        query = query.where(Indicator.kind == kind)
    if country:
        query = query.where(Indicator.country == country)
    if risk == 'high':
        query = query.where(Indicator.score >= 70)
    if risk == 'unknown':
        query = query.where(Indicator.score.is_(None))
    if q:
        query = select(Indicator).where(or_(Indicator.value.icontains(q, autoescape=True), Indicator.id.in_(select(Tag.indicator_id).where(Tag.name.icontains(q, autoescape=True)))))
        if kind: query = query.where(Indicator.kind == kind)
        if country: query = query.where(Indicator.country == country)
        if risk == 'high': query = query.where(Indicator.score >= 70)
        if risk == 'unknown': query = query.where(Indicator.score.is_(None))
    ordering = Indicator.score.desc().nulls_last() if sort == 'risk' else Indicator.value.asc() if sort == 'value' else Indicator.updated_at.desc()
    return page(db, query.order_by(ordering, Indicator.id), offset, size)

@app.get('/api/indicators/{ident}')
def indicator_detail(ident: int, user=Depends(current_user), db: Session = Depends(get_db)):
    row = found(db, Indicator, ident)
    result = dump(row)
    result['results'] = [dump(r) for r in db.scalars(select(IntelResult).where(IntelResult.indicator_id == ident).order_by(IntelResult.created_at.desc()).limit(60))]
    result['tags'] = list(db.scalars(select(Tag.name).where(Tag.indicator_id == ident)))
    result['notes'] = [dump(r) for r in db.scalars(select(IndicatorNote).where(IndicatorNote.indicator_id == ident).order_by(IndicatorNote.created_at.desc()))]
    result['cases'] = [dump(c) for c in db.scalars(select(Case).join(CaseIndicator, CaseIndicator.case_id == Case.id).where(CaseIndicator.indicator_id == ident, case_scope(user)))]
    return result

@app.post('/api/indicators/{ident}/notes')
def indicator_note(ident: int, data: Content, user=Depends(current_user), db: Session = Depends(get_db)):
    found(db, Indicator, ident)
    db.add(IndicatorNote(indicator_id=ident, author_id=user.id, content=data.content))
    audit(db, user, 'indicator_note_added', f'indicator:{ident}')
    db.commit()
    return {'ok': True}

@app.post('/api/indicators/{ident}/tags')
def tag(ident: int, data: TagCreate, user=Depends(current_user), db: Session = Depends(get_db)):
    found(db, Indicator, ident)
    db.merge(Tag(indicator_id=ident, name=data.name))
    audit(db, user, 'tag_added', f'indicator:{ident}', data.name)
    db.commit()
    return {'ok': True}

@app.get('/api/cases')
def cases(q: str = Query('', max_length=300), status: str = '', offset: int = Query(0, ge=0), size: int = Query(20, ge=1, le=100), user=Depends(current_user), db: Session = Depends(get_db)):
    query = select(Case).where(case_scope(user), Case.title.icontains(q, autoescape=True))
    if status: query = query.where(Case.status == status)
    return page(db, query.order_by(Case.updated_at.desc(), Case.id), offset, size)

@app.post('/api/cases', status_code=201)
def create_case(data: CaseCreate, user=Depends(current_user), db: Session = Depends(get_db)):
    target = data.analyst_id or user.id
    if target != user.id and user.role != 'Super Admin':
        raise HTTPException(403, 'Only administrators may assign other analysts')
    if not found(db, User, target).active:
        raise HTTPException(422, 'Assigned analyst is inactive')
    row = Case(**data.model_dump(exclude={'analyst_id'}), analyst_id=target)
    db.add(row)
    db.flush()
    audit(db, user, 'case_created', f'case:{row.id}', row.title)
    db.commit()
    return dump(row)

@app.get('/api/cases/{ident}')
def case_detail(ident: int, user=Depends(current_user), db: Session = Depends(get_db)):
    row = case_access(db, ident, user)
    result = dump(row)
    result['indicators'] = [dump(i) for i in db.scalars(select(Indicator).join(CaseIndicator, CaseIndicator.indicator_id == Indicator.id).where(CaseIndicator.case_id == ident))]
    result['evidence'] = [dump(i) for i in db.scalars(select(Evidence).where(Evidence.case_id == ident).order_by(Evidence.created_at.desc()))]
    result['mappings'] = [{**dump(m), 'name': t.name} for m,t in db.execute(select(Mapping, Technique).join(Technique).where(Mapping.case_id == ident))]
    result['activity'] = [dump(a) for a in db.scalars(select(Audit).where(Audit.entity == f'case:{ident}').order_by(Audit.created_at.desc()))]
    return result

@app.patch('/api/cases/{ident}')
def update_case(ident: int, data: CaseUpdate, user=Depends(current_user), db: Session = Depends(get_db)):
    row = case_access(db, ident, user)
    if data.analyst_id and data.analyst_id != row.analyst_id:
        if user.role != 'Super Admin': raise HTTPException(403, 'Only administrators may reassign cases')
        if not found(db, User, data.analyst_id).active: raise HTTPException(422, 'Assigned analyst is inactive')
    old_status = row.status
    for key, value in data.model_dump().items():
        if value is not None: setattr(row, key, value)
    row.updated_at = now()
    audit(db, user, 'case_updated', f'case:{ident}', f'{old_status} → {row.status}')
    db.commit()
    return dump(row)

@app.post('/api/cases/{ident}/evidence')
def evidence(ident: int, data: EvidenceCreate, user=Depends(current_user), db: Session = Depends(get_db)):
    case_access(db, ident, user)
    row = Evidence(case_id=ident, author_id=user.id, **data.model_dump())
    db.add(row)
    audit(db, user, f'{data.kind}_added', f'case:{ident}')
    db.commit()
    return dump(row)

@app.post('/api/cases/{ident}/indicators')
def link(ident: int, data: Link, user=Depends(current_user), db: Session = Depends(get_db)):
    case_access(db, ident, user)
    found(db, Indicator, data.indicator_id)
    db.merge(CaseIndicator(case_id=ident, indicator_id=data.indicator_id))
    audit(db, user, 'indicator_linked', f'case:{ident}', str(data.indicator_id))
    db.commit()
    return {'ok': True}

@app.post('/api/cases/{ident}/techniques')
def map_technique(ident: int, data: MapCreate, user=Depends(current_user), db: Session = Depends(get_db)):
    case_access(db, ident, user)
    found(db, Technique, data.technique_id)
    db.merge(Mapping(case_id=ident, author_id=user.id, **data.model_dump()))
    audit(db, user, 'technique_mapped', f'case:{ident}', data.technique_id)
    db.commit()
    return {'ok': True}

@app.get('/api/techniques')
def techniques(q: str = Query('', max_length=300), offset: int = Query(0, ge=0), size: int = Query(30, ge=1, le=100), user=Depends(current_user), db: Session = Depends(get_db)):
    return page(db, select(Technique).where(or_(Technique.name.icontains(q, autoescape=True), Technique.id.icontains(q, autoescape=True), Technique.description.icontains(q, autoescape=True), cast(Technique.tactics, SqlText).icontains(q, autoescape=True))).order_by(Technique.id), offset, size)

@app.get('/api/queries')
def queries(user=Depends(current_user), db: Session = Depends(get_db)):
    return [dump(q) for q in db.scalars(select(SavedQuery).where(SavedQuery.user_id == user.id))]

@app.post('/api/queries')
def save_query(data: QueryCreate, user=Depends(current_user), db: Session = Depends(get_db)):
    row = SavedQuery(user_id=user.id, **data.model_dump())
    db.add(row)
    db.commit()
    return dump(row)

@app.delete('/api/queries/{ident}')
def delete_query(ident: int, user=Depends(current_user), db: Session = Depends(get_db)):
    row = found(db, SavedQuery, ident)
    if row.user_id != user.id: raise HTTPException(403, 'Query belongs to another analyst')
    db.delete(row)
    db.commit()
    return {'ok': True}

@app.get('/api/map')
def geo(country: str = '', user=Depends(current_user), db: Session = Depends(get_db)):
    query = select(Indicator).where(Indicator.latitude.is_not(None), Indicator.longitude.is_not(None))
    if country: query = query.where(Indicator.country == country)
    rows = list(db.scalars(query.limit(2000)))
    return {'items': [dump(r) for r in rows], 'limit': 2000,
            'countries': list(db.scalars(select(Indicator.country).where(Indicator.country.is_not(None)).distinct())),
            'notice': 'Geolocation represents network infrastructure, not an attacker’s physical location.'}

@app.get('/api/audit')
def audits(offset: int = Query(0, ge=0), size: int = Query(30, ge=1, le=100), user=Depends(admin), db: Session = Depends(get_db)):
    return page(db, select(Audit).order_by(Audit.created_at.desc()), offset, size)

@app.get('/api/cases/{ident}/report')
def report(ident: int, user=Depends(current_user), db: Session = Depends(get_db)):
    case = case_detail(ident, user, db)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, title=f'BakarCipher Investigation {ident}', author='BakarCipher ThreatHunt', rightMargin=42, leftMargin=42)
    styles = getSampleStyleSheet()
    styles['Title'].textColor = colors.HexColor('#EA580C')
    story = []
    def para(text, style='BodyText'):
        story.append(Paragraph(escape(str(text)).replace('\n', '<br/>'), styles[style]))
        story.append(Spacer(1, 10))
    para('BakarCipher ThreatHunt', 'Title')
    para('INTELLIGENCE DRIVEN. THREAT FOCUSED.', 'Heading2')
    para(f'Investigation BC-{ident:04d} · Generated {now().isoformat()} UTC')
    para(case['title'], 'Heading1')
    para(f"Status: {case['status']} | Severity: {case['severity']} | Priority: {case['priority']}")
    para(f"Assigned analyst: {found(db, User, case['analyst_id']).name}")
    para('Executive summary', 'Heading2')
    para(case['summary'] or 'No executive summary recorded.')
    para('IOC analysis and risk assessment', 'Heading2')
    para('Scores are the maximum available provider score. A reputation score alone does not establish compromise or an observed ATT&CK technique. Unknown means no provider score is available.')
    for indicator in case['indicators']:
        para(f"{indicator['value']} | {indicator['kind']} | Score: {indicator['score'] if indicator['score'] is not None else 'Unknown'} | Country: {indicator['country'] or 'Unavailable'}")
        para(f"First analyzed: {indicator['created_at']} | Last analyzed: {indicator['updated_at']}")
        results = list(db.scalars(select(IntelResult).where(IntelResult.indicator_id == indicator['id']).order_by(IntelResult.created_at.desc()).limit(3)))
        for r in results: para(f'{r.provider}: {r.status} | {r.created_at} | {r.data}')
    if not case['indicators']: para('No indicators linked.')
    para('MITRE ATT&CK mappings', 'Heading2')
    for m in case['mappings']: para(f"{m['technique_id']} — {m['name']}: {m['rationale']}")
    if not case['mappings']: para('No evidence-based mappings recorded.')
    para('Evidence and analyst notes', 'Heading2')
    for e in case['evidence']: para(f"{e['created_at']} | {e['kind']} | Analyst {e['author_id']}: {e['content']}")
    if not case['evidence']: para('No evidence recorded.')
    para('Analyst recommendations', 'Heading2')
    para(case['recommendations'] or 'No recommendations recorded.')
    para('Geolocation identifies network infrastructure and does not establish an attacker’s physical location.')
    def footer(canvas, document):
        canvas.setFont('Helvetica', 8)
        canvas.drawString(42, 28, 'BakarCipher ThreatHunt | Confidential intelligence report')
        canvas.drawRightString(550, 28, str(document.page))
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    audit(db, user, 'report_exported', f'case:{ident}')
    db.commit()
    buffer.seek(0)
    return StreamingResponse(buffer, media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename="BC-{ident:04d}-report.pdf"'})
