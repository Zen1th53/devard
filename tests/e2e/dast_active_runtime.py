"""Actual Linux/Podman local DAST engine and network boundary acceptance.

Uses only the operator-created internal fixture. No external scanning, real
credentials in output, or fabricated scanner observations. This tests the runtime;
the parent API/run persistence acceptance is separate.
"""

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIMA = ROOT / ".local/vm-tools/bin/limactl"
ENV = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
CODE = r"""
import json,uuid,time,subprocess
from pathlib import Path
from services.dast import runtime
p=Path('/tmp/appsec-dast-acceptance.json');binding=json.loads(p.read_text());p.unlink()
evidence={'engines':{},'real_linux_podman':True}
original=runtime.run_container
def diagnosed(lease,workspace,*args,**kwargs):
 try:return original(lease,workspace,*args,**kwargs)
 except Exception:
  raw=(workspace/'engine-output').read_text(errors='replace')[-4000:]
  secret=(lease.get('auth') or {}).get('value','')
  print(raw.replace(secret,'[REDACTED]') if secret else raw,file=__import__('sys').stderr)
  raise
runtime.run_container=diagnosed
for scanner,mode in [('zap','workflow'),('nikto','active'),('zap','active')]:
 profile=binding['scanners'][scanner]
 if mode=='active' and scanner!='nikto':profile=profile['active']
 lease={'run_id':str(uuid.uuid4()),'scanner':scanner,'origin':binding['origin'],'profile':{**profile,'max_rps':5,'mode':mode,'timeout_seconds':60},'network':binding['network'],'target_container':binding['target_container'],'auth':binding['auth']['acceptance-bearer'],'openapi':{'openapi':'3.0.3','paths':{'/private':{'get':{}},'/workflow':{method:{'requestBody':{'content':{'application/json':{'example':{'message':'asoc fixture'}}}}} for method in ['post','put','patch','delete']}},'x-asoc-operation-sequence':[{'method':'GET','path':'/private'},*[{'method':method,'path':'/workflow'} for method in ['POST','PUT','PATCH','DELETE']]]}}
 before=time.monotonic()
 try:result=runtime.scan(lease)
 except Exception:
  print('Failed engine: '+scanner+' '+mode,file=__import__('sys').stderr);raise
 assert result['health']['auth_verified'] and result['health']['status_code']==200,result
 if mode=='workflow':
  assert [s['method'] for s in result['health']['workflow']]==['GET','POST','PUT','PATCH','DELETE']
  assert result['status']=='completed',result
 else:assert result['health']['active']['rules']>0,result
 rows=[json.loads(line) for line in subprocess.check_output(['podman','exec',binding['target_container'],'cat','/tmp/requests.jsonl']).splitlines()]
 times=[r['time'] for r in rows if r['time']>=before]
 gaps=[b-a for a,b in zip(times,times[1:])]
 assert gaps and min(gaps)>=0.17,min(gaps)
 evidence['engines'][scanner+'-'+mode]={'status':result['status'],'health':result['health'],'findings':len(result['results']),'elapsed_seconds':round(time.monotonic()-before,2),'min_request_gap':round(min(gaps),4)}
print(json.dumps(evidence))
"""


def main():
    state = json.loads((ROOT / ".local/dast-state.json").read_text())
    b = json.loads((ROOT / ".local/dast.json").read_text())["networks"][state["network_ref"]]
    from sys import path

    path.insert(0, str(ROOT / "infra/dev"))
    from configure_dast import IMAGES

    b["fixture_image"] = IMAGES["fixture"]
    local = ROOT / ".local/dast-acceptance-private.json"
    local.write_text(json.dumps(b))
    local.chmod(0o600)
    try:
        subprocess.run(
            [str(LIMA), "copy", str(local), "appsec:/tmp/appsec-dast-acceptance.json"],
            env=ENV,
            check=True,
        )
        result = subprocess.run(
            [str(LIMA), "shell", "--workdir=/workspace", "appsec", "--", "python3", "-c", CODE],
            env=ENV,
            check=False,
            capture_output=True,
        )
        if result.returncode:
            raise SystemExit(result.stderr.decode())
        evidence = json.loads(result.stdout)
    finally:
        local.unlink(missing_ok=True)
    evidence["project_id"] = state["project_id"]
    out = ROOT / ".local/evidence/dast-active-runtime.json"
    out.write_text(json.dumps(evidence, indent=2) + "\n")
    out.chmod(0o600)
    print("Real ZAP API workflow, Nikto and ZAP active scans passed; evidence saved")


if __name__ == "__main__":
    main()
