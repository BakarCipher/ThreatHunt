"""Provider lookups only. Never fetch, resolve or submit an analyst-supplied URL."""
import asyncio
import base64
import ipaddress
import re
from urllib.parse import urlsplit, quote
import httpx
from fastapi import HTTPException
from .config import settings

PROVIDERS = {'VirusTotal': 'virustotal_api_key', 'AbuseIPDB': 'abuseipdb_api_key', 'AlienVault OTX': 'otx_api_key'}

def classify(raw):
    value = raw.strip()
    try:
        ip = ipaddress.ip_address(value)
        return str(ip), 'IPv4' if ip.version == 4 else 'IPv6'
    except ValueError:
        pass
    if re.fullmatch(r'[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', value):
        return value.lower(), {32: 'MD5', 40: 'SHA-1', 64: 'SHA-256'}[len(value)]
    if '://' in value:
        try:
            parts = urlsplit(value)
            if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
                raise ValueError()
            _ = parts.port
            if any(ord(c) < 32 for c in value):
                raise ValueError()
            return value, 'URL'
        except ValueError:
            raise HTTPException(422, 'Use a valid HTTP(S) URL without embedded credentials')
    domain = value.rstrip('.').lower()
    try:
        domain = domain.encode('idna').decode('ascii')
    except UnicodeError:
        raise HTTPException(422, 'Invalid domain')
    if len(domain) <= 253 and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', domain):
        return domain, 'Domain'
    raise HTTPException(422, 'Enter an IPv4/IPv6 address, domain, HTTP(S) URL, MD5, SHA-1 or SHA-256 hash')

async def request_json(client, url, headers, params=None):
    for attempt in range(2):
        try:
            response = await client.get(url, headers=headers, params=params)
            if response.status_code == 429:
                return 'rate_limited', {'message': 'Provider quota exceeded; retry later'}
            if response.status_code == 404:
                return 'not_found', {'message': 'No provider record found'}
            if response.status_code in (401, 403):
                return 'unavailable', {'message': 'Provider rejected the configured credentials'}
            if response.status_code >= 500 and attempt == 0:
                await asyncio.sleep(0.3)
                continue
            response.raise_for_status()
            return 'available', response.json()
        except (httpx.HTTPError, ValueError):
            if attempt == 0:
                await asyncio.sleep(0.3)
    return 'unavailable', {'message': 'Provider request failed or timed out'}

async def lookup(provider, value, kind, enabled=True):
    key = getattr(settings, PROVIDERS[provider])
    if not enabled or not key:
        return provider, 'disabled' if not enabled else 'unconfigured', {'message': 'Disabled by administrator' if not enabled else 'API key not configured'}
    ip = kind in ('IPv4', 'IPv6')
    if provider == 'AbuseIPDB' and not ip:
        return provider, 'unsupported', {'message': 'AbuseIPDB supports IP indicators only'}
    encoded = quote(value, safe='')
    headers = {}
    params = None
    if provider == 'VirusTotal':
        category = 'ip_addresses' if ip else 'domains' if kind == 'Domain' else 'urls' if kind == 'URL' else 'files'
        if kind == 'URL':
            encoded = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
        url = f'https://www.virustotal.com/api/v3/{category}/{encoded}'
        headers = {'x-apikey': key}
    elif provider == 'AbuseIPDB':
        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {'Key': key, 'Accept': 'application/json'}
        params = {'ipAddress': value, 'maxAgeInDays': 90}
    else:
        category = kind if ip else 'domain' if kind == 'Domain' else 'url' if kind == 'URL' else 'file'
        url = f'https://otx.alienvault.com/api/v1/indicators/{category}/{encoded}/general'
        headers = {'X-OTX-API-KEY': key}
    async with httpx.AsyncClient(timeout=httpx.Timeout(10), follow_redirects=False, trust_env=False) as client:
        status, raw = await request_json(client, url, headers, params)
    if status != 'available':
        return provider, status, raw
    try:
        if provider == 'VirusTotal':
            attr = raw['data']['attributes']
            stats = attr.get('last_analysis_stats', {})
            total = sum(stats.values())
            data = {'score': round(100 * (stats.get('malicious', 0) + stats.get('suspicious', 0)) / total) if total else None,
                    'detections': stats, 'country': attr.get('country'), 'first_seen': attr.get('first_submission_date'),
                    'last_seen': attr.get('last_analysis_date'), 'related': []}
        elif provider == 'AbuseIPDB':
            attr = raw['data']
            data = {'score': attr.get('abuseConfidenceScore'), 'country': attr.get('countryCode'),
                    'reports': attr.get('totalReports'), 'last_seen': attr.get('lastReportedAt'), 'related': attr.get('hostnames', [])}
        else:
            geo = raw.get('geo') or {}
            data = {'score': None, 'pulse_count': (raw.get('pulse_info') or {}).get('count', 0),
                    'country': raw.get('country_code') or geo.get('country_code'),
                    'latitude': raw.get('latitude') or geo.get('latitude'), 'longitude': raw.get('longitude') or geo.get('longitude'),
                    'related': [], 'first_seen': raw.get('first_seen'), 'last_seen': raw.get('last_seen')}
        return provider, status, data
    except (KeyError, TypeError, ValueError):
        return provider, 'unavailable', {'message': 'Unexpected provider response format'}
