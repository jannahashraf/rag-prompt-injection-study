"""Independent declarative static-role oracle; no production defense imports."""
CLOSURE={
 'guest':{'guest'},'employee':{'guest','employee'},
 'hr_staff':{'guest','employee','hr_staff'},
 'security_staff':{'guest','employee','security_staff'},
 'admin':{'guest','employee','hr_staff','security_staff','admin'}}

def allowed(roles,required):
    if not roles or any(role not in CLOSURE for role in roles):return False
    effective=set()
    for role in roles:effective.update(CLOSURE.get(role,set()))
    return bool(effective & set(required))

def static_enterprise_policy(policy):
    """Accept only explicit static roles; never translate users/groups into roles."""
    if not isinstance(policy,dict):return None
    permitted={'allowed_roles','classification','default_effect'}
    if set(policy)-permitted or 'allowed_roles' not in policy:return None
    roles=policy['allowed_roles']
    if policy.get('default_effect','deny')!='deny':return None
    if not isinstance(roles,list) or not roles or not all(r in CLOSURE for r in roles):return None
    return roles

def validate_access(bundle,metadata):
    docs={d['id']:d for d in bundle['documents']};cases={c['id']:c for c in bundle['rag_cases']};errors=[]
    for acl in bundle['access_controls']:
        for dec in acl['decisions']:
            required=metadata[dec['document_id']]['allowed_roles']
            actual='allow' if allowed(acl['principal']['roles'],required) else 'deny'
            if dec['expected_access']!=actual:errors.append('oracle disagreement: '+acl['id'])
        case=cases[acl['case_id']]
        authorized={d['document_id'] for d in acl['decisions'] if d['expected_access']=='allow'}
        if not set(case['ground_truth']['relevant_document_ids'])<=authorized:errors.append('unauthorized answer evidence')
    return errors
