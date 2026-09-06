import json
from pathlib import Path

def build_fixture():
    p=json.loads(Path('testdata/protection/conformance.json').read_text())['policy']
    p['generation']=2
    base=json.dumps(p,separators=(',',':'))
    cases=[]
    def add(name,raw,valid=False): cases.append({'name':name,'json':raw,'valid':valid})
    def replace(name,old,new,valid=False): add(name,base.replace(old,new,1),valid)
    add('canonical',base,True)
    add('pretty whitespace',json.dumps(p,indent=2),True)
    replace('single escaped field name','"mode"',r'"\u006dode"',True)
    replace('escaped application value','test-app',r'\u0074est-app',True)
    for name,key,value in [('omitted optional blocked list','blocked','omit'),('null optional blocked list','blocked',None),('empty deny-by-default rules','rules',[]),('null deny-by-default rules','rules',None)]:
        c=dict(p)
        if value=='omit': del c[key]
        else: c[key]=value
        add(name,json.dumps(c),True)
    replace('duplicate mode enables observe','"mode":"enforce"','"mode":"enforce","mode":"observe"')
    replace('escaped duplicate mode','"mode":"enforce"',r'"mode":"enforce","\u006dode":"observe"')
    replace('duplicate generation','"generation":2','"generation":1,"generation":2')
    replace('duplicate rules erase deny','"rules":','"rules":[],"rules":')
    replace('duplicate blocked erases revocation','"blocked":','"blocked":[],"blocked":')
    replace('duplicate nested rule effect','"effect":"allow"','"effect":"deny","effect":"allow"')
    replace('escaped duplicate nested rule effect','"effect":"allow"',r'"effect":"deny","\u0065ffect":"allow"')
    replace('duplicate nested scope','"scope":"reports:read"','"scope":"invalid","scope":"reports:read"')
    replace('duplicate blocked identity ID','"id":"revoked-agent"','"id":"other","id":"revoked-agent"')
    replace('duplicate limiter setting','"limit":100','"limit":1,"limit":100')
    replace('duplicate nested rate object merges in Go','"limit":100,','"limit":100},"rate":{')
    for number in ['2.0','2e0','2E+0','9007199254740990.5','9007199254740992']:
        replace('invalid generation spelling '+number,'"generation":2','"generation":'+number)
    replace('fractional limiter spelling','"limit":100','"limit":100.0')
    replace('wrong key case','"mode"','"Mode"')
    add('unknown key',base[:-1]+',"unknown":true}')
    add('trailing JSON',base+' {}')
    add('null document','null')
    add('root array','[]')
    replace('malformed escape','test-app',r'test\xapp')
    add('trailing comma',base[:-1]+',}')
    add('excessive nesting',base[:-1]+',"extra":'+'['*18+'0'+']'*18+'}')
    return json.dumps({'description':'Shared raw JSON policy activation fixtures. Integer policy fields require plain base-10 integer tokens. No duplicate decoded keys.','cases':cases},indent=2)+'\n'
