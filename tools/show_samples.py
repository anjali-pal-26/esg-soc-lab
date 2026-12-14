#!/usr/bin/env python3
"""Print attack-related sample lines from each lab log source. Run from the project root: python tools/show_samples.py"""
import json,re
def first(f,pat,n=1):
    out=[]
    for l in open('data/logs/'+f):
        if re.search(pat,l): out.append(l.rstrip()); 
        if len(out)>=n: break
    return out
print("== web_access.log  (Apache combined)")
for p in [r'Nuclei',r'rahul.mehta .*POST /login HTTP/1.1" 401',r'rahul.mehta .*POST /login HTTP/1.1" 302.*python',r'rahul.mehta .*export']:
    for l in first('web_access.log',p): print(l[:200])
print("== linux_auth.log  (sshd / sudo)")
for p in [r'Failed password for meteradmin from 10.10.10.21',r'Accepted password for meteradmin',r'COMMAND=/bin/tar']:
    for l in first('linux_auth.log',p): print(l[:200])
print("== firewall.log  (traffic + SSL-VPN, key=value)")
for p in [r'type=vpn event=login result=success user=rahul',r'dst=198.51.100.23 sport=\d+ dport=443|dst=198.51.100.23 .*dport=443']:
    for l in first('firewall.log',p): print(l[:200])
print("== windows_security.json  (JSON, selected fields)")
for code,k in [(4625,'TargetUserName'),(4104,'ScriptBlockText'),(4720,'TargetUserName'),(4732,'MemberName'),(1102,'SubjectUserName')]:
    for l in open('data/logs/windows_security.json'):
        e=json.loads(l)
        if e['EventCode']==code and e['Computer'].startswith('FS-ESG01') and ('10.10.99.23'==e.get('IpAddress') or code!=4625) and (code!=4104 or 'Download' in e.get('ScriptBlockText','')):
            print("%s  EventCode=%d  %s  %s=%s" % (e['TimeCreated'],code,e['Computer'],k,str(e.get(k))[:110])); break
