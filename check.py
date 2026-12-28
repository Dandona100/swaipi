"""Every Hebrew text in the code must have an English and a French line in static/i18n.js."""
import ast,json,re,sys
t=open('static/i18n.js').read(); have=set(json.loads('"'+m+'"') for m in re.findall(r'\["((?:[^"\\]|\\.)*)", "(?:[^"\\]|\\.)*", "(?:[^"\\]|\\.)*"\]',t)); keys=[]
s=open('static/app.js').read()
for m in re.finditer(r'(?:T|toast)\((?:"((?:[^"\\]|\\.)*)"|`((?:[^`\\]|\\.)*)`)\)',s): keys.append((m.group(1) or re.sub(r'\$\{(?:[^{}]|\{[^{}]*\})*\}','{}',m.group(2) or '')).replace('\\n','\n').replace('\\"','"'))
for f in ('agent.py','server.py'):
    src=open(f).read(); ast.parse(src)
    for m in re.finditer(r'(?:Refused\(|"err": |bad\(|RuntimeError\(|err=|else )\s*(f?)"((?:[^"\\]|\\.)*)"',src):
        if re.search('[א-ת]',m.group(2)): keys.append(re.sub(r'\{[^{}]*\}','{}',m.group(2)))
h=open('static/index.html').read(); keys+=[x.strip() for x in re.findall(r'>([^<>]*[א-ת][^<>]*)<',h)]+re.findall(r'(?:aria-label|placeholder)="([^"]*[א-ת][^"]*)"',h)
miss=[k for k in dict.fromkeys(keys) if re.search('[א-ת]',k) and k not in have and k.rstrip()+' {}' not in have]
print('missing:',miss); sys.exit(bool(miss))
