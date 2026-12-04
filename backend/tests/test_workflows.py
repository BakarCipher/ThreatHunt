import asyncio
import pytest
import httpx
from fastapi import HTTPException
from conftest import authenticate
from app.intelligence import classify, request_json

def test_auth_first_change_csrf_and_revocation(client):
    assert client.get('/api/dashboard').status_code == 401
    login = client.post('/api/auth/login', json={'email':'admin@example.com','password':'initial-password-123','remember':True})
    assert login.status_code == 200
    cookie = login.headers['set-cookie']
    assert 'HttpOnly' in cookie and 'SameSite=strict' in cookie and 'Max-Age=' in cookie
    client.headers['X-CSRF-Token'] = login.json()['csrf']
    assert client.get('/api/dashboard').status_code == 403
    assert client.post('/api/auth/password',json={'current_password':'wrong','new_password':'new-password-123456'}).status_code == 400
    changed = client.post('/api/auth/password',json={'current_password':'initial-password-123','new_password':'new-password-123456'})
    assert changed.status_code == 200
    client.headers['X-CSRF-Token'] = changed.json()['csrf']
    assert client.get('/api/dashboard').status_code == 200
    assert client.post('/api/cases',headers={'X-CSRF-Token':'bad'},json={'title':'Bad CSRF'}).status_code == 403
    assert client.post('/api/cases',headers={'Origin':'https://evil.example'},json={'title':'Bad origin'}).status_code == 403
    old = client.cookies.get('th_session')
    assert client.post('/api/auth/logout').status_code == 200
    client.cookies.set('th_session',old)
    assert client.get('/api/dashboard').status_code == 401

def test_end_to_end_case_indicator_pdf(client):
    authenticate(client)
    dash = client.get('/api/dashboard').json()
    assert dash['total'] == 0 and dash['malicious'] == 0
    analyzed = client.post('/api/indicators/analyze',json={'value':'2001:4860:4860::8888'})
    assert analyzed.status_code == 200, analyzed.text
    indicator = analyzed.json()
    assert indicator['score'] is None
    assert len(indicator['results']) == 3
    assert all(r['status']=='unconfigured' for r in indicator['results'])
    ident = indicator['id']
    assert client.post(f'/api/indicators/{ident}/tags',json={'name':'dns-review'}).status_code == 200
    assert client.get('/api/indicators?q=dns-review').json()['total'] == 1
    assert client.post(f'/api/indicators/{ident}/notes',json={'content':'Reputation is unknown; verify internal DNS telemetry.'}).status_code == 200
    case = client.post('/api/cases',json={'title':'DNS infrastructure review','summary':'Validate resolver use','severity':'Low'}).json()
    cid=case['id']
    assert client.post(f'/api/cases/{cid}/indicators',json={'indicator_id':ident}).status_code == 200
    assert client.post(f'/api/cases/{cid}/evidence',json={'kind':'evidence','content':'SIEM query reference: DNS-001, 2026-11-14T00:00:00Z'}).status_code == 200
    assert client.get(f'/api/indicators/{ident}').json()['cases'][0]['id']==cid
    for status in ('Investigating','Escalated','Resolved','Closed','Open'):
        assert client.patch(f'/api/cases/{cid}',json={'title':case['title'],'status':status,'severity':'Low'}).status_code==200
    pdf=client.get(f'/api/cases/{cid}/report')
    assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-')
    assert client.get('/api/map').json()['items']==[]
    dash=client.get('/api/dashboard').json()
    assert dash['total']==1 and dash['malicious']==0 and dash['severity'][-1]['value']==1
    cached=client.post('/api/indicators/analyze',json={'value':indicator['value']}).json()
    assert len(cached['results'])==3

def test_rbac_and_case_isolation(client):
    authenticate(client,admin=False)
    assert client.get('/api/users').status_code==403
    assert client.get('/api/audit').status_code==403
    assert client.patch('/api/integrations/VirusTotal',json={'enabled':False}).status_code==403
    assert client.post('/api/cases',json={'title':'Unauthorized assignment','analyst_id':1}).status_code==403
    from app.db import SessionLocal, Case
    with SessionLocal() as db:
        row=Case(title='Private admin case',analyst_id=1)
        db.add(row);db.commit();cid=row.id
    assert client.get(f'/api/cases/{cid}').status_code==403
    assert client.get(f'/api/cases/{cid}/report').status_code==403
    assert client.get('/api/cases').json()['total']==0

@pytest.mark.parametrize('value,kind',[('8.8.8.8','IPv4'),('2001:db8::1','IPv6'),('Example.COM.','Domain'),('https://example.com/a?q=1','URL'),('a'*32,'MD5'),('b'*40,'SHA-1'),('c'*64,'SHA-256')])
def test_classification(value,kind):
    assert classify(value)[1]==kind

@pytest.mark.parametrize('value',['javascript:alert(1)','http://user:pass@example.com','http://','bad domain','999.999.999.999','file:///etc/passwd'])
def test_invalid_indicators(value):
    with pytest.raises(HTTPException): classify(value)

def test_url_ssrf_never_fetches_target(client,monkeypatch):
    authenticate(client)
    calls=[]
    async def blocked(*args,**kwargs):
        calls.append(args)
        raise AssertionError('No network request should happen without provider keys')
    monkeypatch.setattr(httpx.AsyncClient,'get',blocked)
    response=client.post('/api/indicators/analyze',json={'value':'http://169.254.169.254/latest/meta-data/'})
    assert response.status_code==200 and not calls

def test_provider_rate_limit_status():
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r:httpx.Response(429))) as client:
            status,data=await request_json(client,'https://provider.example',{})
            assert status=='rate_limited'
    asyncio.run(run())

def test_login_throttling(client):
    for _ in range(10):
        assert client.post('/api/auth/login',json={'email':'nobody@example.com','password':'wrong'}).status_code==401
    assert client.post('/api/auth/login',json={'email':'nobody@example.com','password':'wrong'}).status_code==429

def test_admin_user_lifecycle_and_query_ownership(client):
    authenticate(client)
    created=client.post('/api/users',json={'email':'new@example.com','name':'New Analyst','password':'new-user-password-123'} )
    assert created.status_code==201
    assert created.json()['must_change'] and 'password_hash' not in created.json()
    ident=created.json()['id']
    assert client.patch(f'/api/users/{ident}',json={'role':'Analyst','active':False}).status_code==200
    assert client.patch('/api/users/1',json={'role':'Analyst','active':False}).status_code==400
    saved=client.post('/api/queries',json={'name':'Resolver','query':'dns'}).json()
    assert client.get('/api/queries').json()[0]['id']==saved['id']
    assert client.delete('/api/queries/'+str(saved['id'])).status_code==200
