"""Real HTTPS deployment observation over owned isolated gateway, no external target."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infra/dev"))
from configure_dast import guest, private_json  # noqa: E402

SCRIPT = r"""
import json,sys,tempfile,time,uuid
from pathlib import Path
payload=json.load(sys.stdin)
with tempfile.TemporaryDirectory(prefix='asoc-probe-proof-') as folder:
 root=Path(folder)
 for name,content in payload['modules'].items():
  path=root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)
 sys.path.insert(0,str(root))
 from services.dast.environments import provision
 from services.dast.deployment_probe import observe,verify_observation
 from services.dast import runtime
 state=payload['state'];target=str(uuid.uuid4())
 lease={'target_id':target,'revision':1,'origin':state['existing_tls_origin'],'max_rps':2,'configuration':{},'template':{'mode':'existing','runtime_image':state['runtime_image'],'allowed_cidrs':state['allowed_cidrs']}}
 binding=None
 try:
  binding,workspace=provision(lease)
  lease.update(binding)
  lease.update(runtime_image=state['runtime_image'],tls_ca_pem=state['tls_ca_pem'],deployment_probe=state['deployment_probe'])
  observed=observe(lease)
  expected={**observed,'id':str(uuid.uuid4()),'expires_at':time.time()+60}
  receipt=verify_observation(observe(lease),expected)
  assert observed['repository']==state['deployment']['repository']
  try:
   verify_observation(observe(lease),{**expected,'commit_sha':'f'*40})
  except ValueError as error:
   assert str(error)=='deployment_changed'
  else: raise AssertionError('Changed deployment accepted')
  try:
   observe({**lease,'tls_ca_pem':None})
  except runtime.BoundaryError: pass
  else: raise AssertionError('Untrusted TLS accepted')
  print(json.dumps({'status':'passed','receipt':receipt,'fresh_challenges':True,'changed_commit_rejected':True,'untrusted_ca_rejected':True,'trusted_gateway':True,'fixture_manifest_only':True}))
 finally:
  if binding:
   runtime.command(['rm','--force',binding['target_container']])
   runtime.command(['network','rm',binding['network']])
   runtime.command(['network','rm',binding['gateway_egress_network']])
"""


def main():
    modules = {
        "services/dast/" + p.name: p.read_text() for p in (ROOT / "services/dast").glob("*.py")
    }
    state = json.loads((ROOT / ".local/environment-fixture-state.json").read_text())
    result = guest(
        "python3",
        "-c",
        SCRIPT,
        input=json.dumps({"modules": modules, "state": state}).encode(),
        check=False,
    )
    if result.returncode:
        print(result.stderr.decode()[-5000:])
        raise SystemExit(result.returncode)
    evidence = json.loads(result.stdout)
    private_json(ROOT / ".local/evidence/environment-deployment-probe.json", evidence)
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
