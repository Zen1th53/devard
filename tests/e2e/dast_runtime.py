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
import copy,json,subprocess,time,uuid
from pathlib import Path
from services.dast import runtime
p=Path('/tmp/appsec-dast-acceptance.json');binding=json.loads(p.read_text());p.unlink()
def lease(scanner,mode='baseline',auth='acceptance-bearer'):
 return {'run_id':str(uuid.uuid4()),'scanner':scanner,'origin':binding['origin'],'profile':{**binding['scanners'][scanner],'max_rps':5,'mode':mode},'network':binding['network'],'target_container':binding['target_container'],'auth':binding['auth'][auth] if auth else None,'openapi':{'openapi':'3.0.3','paths':{'/private':{'get':{}}}}}
evidence={'real_linux_podman':True,'internal_network':binding['network'],'engines':{},'boundaries':{}}
for scanner in ['nuclei','zap']:
 before=time.monotonic();result=runtime.scan(lease(scanner));elapsed=round(time.monotonic()-before,2)
 assert result['status']=='completed' and result['health']['status_code']==200 and result['health']['auth_verified'] is True and any('CSP' in r['title'] or 'Content-Security-Policy' in r['title'] for r in result['results'])
 evidence['engines'][scanner]={'profile':binding['scanners'][scanner],'status':result['status'],'health':result['health'],'findings':len(result['results']),'rules':[r['template_id'] for r in result['results']],'elapsed_seconds':elapsed}
 if scanner=='nuclei':
  expected={t['id'] for t in json.loads(Path('scanners/adapters/nuclei/headers.json').read_text())}
  assert expected==set(evidence['engines'][scanner]['rules'])
 if scanner=='zap':
  raw=subprocess.check_output(['podman','exec',binding['target_container'],'cat','/tmp/requests.jsonl'])
  rows=[json.loads(line) for line in raw.splitlines()]
  times=[r['time'] for r in rows if r['time']>=before]
  gaps=[b-a for a,b in zip(times,times[1:])]
  assert gaps and min(gaps)>=0.17, min(gaps)
  evidence['boundaries']['zap_actual_min_request_gap_seconds']=round(min(gaps),4)
# A fresh Nuclei process must not reset a shared target's one-second budget.
# At 1 RPS, real request audit must show separated health/main/after phases too.
limited=lease('nuclei');limited['profile']['max_rps']=1
before=time.monotonic();limited_result=runtime.scan(limited)
assert limited_result['status']=='completed' and limited_result['health']['auth_verified'] is True
rows=[json.loads(line) for line in subprocess.check_output(['podman','exec',binding['target_container'],'cat','/tmp/requests.jsonl']).splitlines()]
times=[r['time'] for r in rows if r['time']>=before];gaps=[b-a for a,b in zip(times,times[1:])]
assert len(times)>=5 and gaps and min(gaps)>=0.85,min(gaps)
evidence['boundaries']['nuclei_actual_1rps_min_gap_seconds']=round(min(gaps),4)
for scanner in ['nuclei','zap']:
 invalid=lease(scanner,'healthcheck');invalid['auth']['value']='intentionally-expired-acceptance-token'
 try:runtime.scan(invalid)
 except runtime.BoundaryError:pass
 else:raise AssertionError('Expired auth must not continue anonymously')
 evidence['boundaries'][scanner+'_expired_auth_denied']=True
cookie=runtime.scan(lease('nuclei','healthcheck','acceptance-cookie'))
assert cookie['health']['auth_verified'] is True;evidence['boundaries']['cookie_identity_verified']=True
value=lease('zap');called=[]
def cancel():called.append(True);raise RuntimeError('Canceled/revoked capability')
try:runtime.scan(value,cancel)
except RuntimeError:pass
else:raise AssertionError('Canceled scan continued')
assert called
peers=json.loads(subprocess.check_output(['podman','ps','-a','--filter','name=appsec-dast-scan-','--format','json']))
assert not peers;evidence['boundaries']['cancel_cleans_containers']=True
# Add an explicitly hostile extra peer: preflight must refuse before scanning.
name='appsec-dast-unapproved-probe'
try:
 subprocess.run(['podman','run','-d','--name',name,'--network',binding['network'],'--entrypoint','python3',binding['fixture_image'],'-c','import time;time.sleep(30)'],check=True,stdout=subprocess.DEVNULL)
 try:runtime.preflight(lease('nuclei'))
 except runtime.BoundaryError as e:assert str(e)=='unexpected_network_peer'
 else:raise AssertionError('Unapproved peer accepted')
finally:subprocess.run(['podman','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
evidence['boundaries']['unexpected_peer_denied']=True
# Socket attempts on the internal fixture network must not reach host/API/metadata.
probe="import socket; targets=[('169.254.169.254',80),('10.0.2.2',8000),('1.1.1.1',80)]; ok=[]\nfor host,port in targets:\n try:\n  s=socket.create_connection((host,port),timeout=1);s.close();ok.append(False)\n except OSError:ok.append(True)\nassert all(ok);print('isolated')"
subprocess.run(['podman','run','--rm','--network',binding['network'],'--entrypoint','python3',binding['fixture_image'],'-c',probe],check=True,stdout=subprocess.DEVNULL)
evidence['boundaries']['host_metadata_and_external_network_denied']=True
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
            check=True,
            capture_output=True,
        )
        evidence = json.loads(result.stdout)
    finally:
        local.unlink(missing_ok=True)
    evidence["project_id"] = state["project_id"]
    out = ROOT / ".local/evidence/dast-runtime.json"
    out.write_text(json.dumps(evidence, indent=2) + "\n")
    out.chmod(0o600)
    print(
        "Real Nuclei and ZAP baseline/auth/rate/network/cancel runtime boundaries passed; safe evidence saved"
    )


if __name__ == "__main__":
    main()
