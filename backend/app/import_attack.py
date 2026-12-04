"""Import an official MITRE enterprise ATT&CK STIX bundle from a local file."""
import json
import sys
from .db import SessionLocal, Technique

def load(path):
    objects = json.loads(open(path, encoding='utf-8').read())['objects']
    groups = {o['id']: o['name'] for o in objects if o['type'] == 'intrusion-set' and not o.get('revoked')}
    relationships = {}
    for o in objects:
        if o['type'] == 'relationship' and o.get('relationship_type') == 'uses' and o.get('source_ref') in groups:
            relationships.setdefault(o['target_ref'], set()).add(groups[o['source_ref']])
    count = 0
    with SessionLocal() as db:
        for o in objects:
            if o['type'] != 'attack-pattern' or o.get('revoked') or o.get('x_mitre_deprecated'):
                continue
            ref = next((r for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack'), None)
            if not ref:
                continue
            db.merge(Technique(id=ref['external_id'], name=o['name'], description=o.get('description', ''),
                               tactics=[t['phase_name'] for t in o.get('kill_chain_phases', [])],
                               groups=sorted(relationships.get(o['id'], [])), url=ref['url']))
            count += 1
        db.commit()
    print(f'Imported {count} techniques from official STIX data')

if __name__ == '__main__':
    load(sys.argv[1])
