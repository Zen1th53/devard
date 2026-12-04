"""Generate the Helm workload template from the maintained Compose service definitions.

No host paths, engine sockets, or Kubernetes API permissions are granted to workloads.
The shared configuration layout deliberately targets one selected node.
"""

import json
from pathlib import Path

from infra.production.compose import ROOT, manifest

TARGET = ROOT / "deploy/helm/devard/templates/resources.yaml"
REV = "{{ .Release.Revision }}"


def resources():
    original = manifest(Path("/state"), "kubernetes")
    output = []
    labels = {"app.kubernetes.io/part-of": "devard"}
    for name in ["state", "postgres", "seaweed", "metrics"]:
        output.append(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "devard-" + name,
                    "annotations": {"helm.sh/resource-policy": "keep"},
                },
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "{{ .Values.storage.className }}",
                    "resources": {"requests": {"storage": "{{ .Values.storage." + name + " }}"}},
                },
            }
        )

    def pod(name, container, volumes, mounts, uid=10001, waits=()):
        container.update(
            name=name,
            volumeMounts=mounts,
            securityContext={
                "runAsUser": uid,
                "runAsGroup": uid,
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            },
            resources={
                "requests": {"cpu": "100m", "memory": "128Mi"},
                "limits": {"cpu": "2", "memory": "2Gi"},
            },
        )
        spec = {
            "automountServiceAccountToken": False,
            "nodeSelector": {"kubernetes.io/hostname": "{{ .Values.nodeName }}"},
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [container],
            "volumes": volumes,
        }
        if waits:
            code = "import pathlib,socket,time\n"
            code += "checks=" + repr(list(waits)) + "\n"
            code += """for kind,value in checks:
 for attempt in range(300):
  try:
   if kind == 'file':
    if not pathlib.Path(value).exists(): raise OSError('waiting')
   else:
    host,port=value.split(':'); socket.create_connection((host,int(port)),2).close()
   break
  except OSError: time.sleep(2)
 else: raise SystemExit('Dependency readiness timeout')
"""
            spec["initContainers"] = [
                {
                    "name": "wait-dependencies",
                    "image": "{{ .Values.images.control }}",
                    "imagePullPolicy": "{{ .Values.imagePullPolicy }}",
                    "command": ["python", "-c", code],
                    "volumeMounts": [{"name": "state", "mountPath": "/state", "readOnly": True}],
                    "securityContext": {
                        "runAsUser": uid,
                        "runAsGroup": uid,
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "20m", "memory": "32Mi"},
                        "limits": {"cpu": "100m", "memory": "128Mi"},
                    },
                }
            ]
        return {"metadata": {"labels": {**labels, "app.kubernetes.io/name": name}}, "spec": spec}

    def persistent(name):
        return {"name": name, "persistentVolumeClaim": {"claimName": "devard-" + name}}

    bootstrap = pod(
        "bootstrap",
        {
            "image": "{{ .Values.images.control }}",
            "command": [
                "python",
                "-m",
                "infra.production.kubernetes",
                "/state",
                "/bootstrap/config.json",
            ],
        },
        [persistent(n) for n in ["state", "postgres", "seaweed", "metrics"]]
        + [
            {
                "name": "bootstrap",
                "secret": {"secretName": "{{ .Values.bootstrapSecret }}", "defaultMode": 256},
            },
            {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}},
        ],
        [{"name": n, "mountPath": "/" + n} for n in ["state", "postgres", "seaweed", "metrics"]]
        + [
            {"name": "bootstrap", "mountPath": "/bootstrap", "readOnly": True},
            {"name": "tmp", "mountPath": "/tmp"},
        ],
        uid=0,
    )
    bootstrap["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = [
        "CHOWN",
        "FOWNER",
        "DAC_OVERRIDE",
    ]
    bootstrap["spec"]["containers"][0]["env"] = [
        {"name": "POD_NAMESPACE", "value": "{{ .Release.Namespace }}"},
        {"name": "EXPECTED_DOMAIN", "value": "{{ .Values.domain }}"},
    ]
    bootstrap["spec"]["restartPolicy"] = "Never"
    output.append(
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "bootstrap-" + REV},
            "spec": {"backoffLimit": 2, "activeDeadlineSeconds": 600, "template": bootstrap},
        }
    )

    for name, service in original["services"].items():
        if name == "volume-init":
            continue
        volumes, mounts = [persistent("state")], []
        for index, value in enumerate(service.get("volumes", [])):
            source, dest, *mode = value.split(":")
            if name == "web" and source in {"caddy-data", "caddy-config"}:
                continue
            if name == "web" and dest == "/etc/caddy/Caddyfile":
                source = "/state/web.Caddyfile"
            if source.startswith("/state/"):
                mounts.append(
                    {
                        "name": "state",
                        "mountPath": dest,
                        "subPath": source.removeprefix("/state/"),
                        "readOnly": mode == ["ro"],
                    }
                )
            elif source in {"postgres", "seaweed", "metrics"}:
                volume_name = "data-" + str(index)
                volumes.append(
                    {
                        "name": volume_name,
                        "persistentVolumeClaim": {"claimName": "devard-" + source},
                    }
                )
                mounts.append({"name": volume_name, "mountPath": dest})
            else:
                raise ValueError("Unsupported volume: " + value)
        volumes.append({"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}})
        mounts.append({"name": "tmp", "mountPath": "/tmp"})
        container = {"image": service["image"], "imagePullPolicy": "{{ .Values.imagePullPolicy }}"}
        if service["image"] in {
            original["services"]["api"]["image"], original["services"]["web"]["image"]
        }:
            container["image"] = (
                "{{ .Values.images." + ("web" if name == "web" else "control") + " }}"
            )
        if service.get("entrypoint"):
            container["command"] = service["entrypoint"]
        if service.get("command"):
            container["args"] = service["command"]
        if service.get("environment"):
            container["env"] = [
                {"name": k, "value": str(v)} for k, v in service["environment"].items()
            ]
        waits = [("file", "/state/kubernetes-ready")]
        for dep in service.get("depends_on", {}):
            if dep == "postgres":
                waits.append(("tcp", "postgres:5432"))
            elif dep == "temporal":
                waits.append(("tcp", "temporal:7233"))
            elif dep == "migrate":
                waits.append(("file", "/state/runtime/kube-migrate-" + REV))
            elif dep == "initialize":
                waits.append(("file", "/state/runtime/kube-initialize-" + REV))
            elif dep == "api":
                waits.append(("tcp", "api:8000"))
        uid = int(service.get("user", "10001:10001").split(":")[0])
        is_job = service.get("restart") == "no"
        if name in {"migrate", "initialize"}:
            container["command"] = ["sh", "-c"]
            container["args"] = [
                "python -m infra.production.entry "
                + name
                + " && touch /runtime/kube-"
                + name
                + "-"
                + REV
            ]
            for mount in mounts:
                if mount["mountPath"] == "/runtime":
                    mount["readOnly"] = False
        if name == "temporal":
            waits.append(("file", "/state/temporal/kube-schema-" + REV))
        if name == "temporal-schema":
            container["command"] = ["sh", "-c"]
            container["args"] = [
                "sh /etc/temporal/config/schema.sh && touch /etc/temporal/config/kube-schema-" + REV
            ]
            for mount in mounts:
                mount["readOnly"] = False
        if name == "seaweed":
            container["args"] = [
                arg.replace("-ip=seaweed", "-ip=127.0.0.1") for arg in container["args"]
            ]
            container["args"].append("-ip.bind=0.0.0.0")
        if name == "web":
            uid = 10001
            container["command"] = [
                "caddy",
                "run",
                "--config",
                "/etc/caddy/Caddyfile",
                "--adapter",
                "caddyfile",
            ]
            container.pop("args", None)
            container["env"] = [
                {"name": "XDG_DATA_HOME", "value": "/tmp/caddy-data"},
                {"name": "XDG_CONFIG_HOME", "value": "/tmp/caddy-config"},
            ]
        template = pod(name, container, volumes, mounts, uid, waits)
        if name == "postgres":
            # The database root filesystem may need its UNIX socket directory.
            template["spec"]["volumes"].append({"name": "pgsocket", "emptyDir": {}})
            container["volumeMounts"].append(
                {"name": "pgsocket", "mountPath": "/var/run/postgresql"}
            )
        ports = {
            "postgres": 5432,
            "seaweed": 8333,
            "objects": 8333,
            "temporal": 7233,
            "api": 8000,
            "web": 8080,
        }
        if name in ports:
            port = ports[name]
            container["ports"] = [{"name": "service", "containerPort": port}]
            container["readinessProbe"] = {
                "tcpSocket": {"port": port},
                "periodSeconds": 5,
                "failureThreshold": 12,
            }
            container["startupProbe"] = {
                "tcpSocket": {"port": port},
                "periodSeconds": 5,
                "failureThreshold": 120,
            }
            output.append(
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": name},
                    "spec": {
                        "selector": {"app.kubernetes.io/name": name},
                        "ports": [{"port": port, "targetPort": port}],
                    },
                }
            )
        if is_job:
            template["spec"]["restartPolicy"] = "Never"
            output.append(
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "metadata": {"name": name + "-" + REV},
                    "spec": {
                        "backoffLimit": 8,
                        "activeDeadlineSeconds": 1200,
                        "template": template,
                    },
                }
            )
        else:
            output.append(
                {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": name},
                    "spec": {
                        "replicas": 1,
                        "strategy": {"type": "Recreate"},
                        "selector": {"matchLabels": {"app.kubernetes.io/name": name}},
                        "template": template,
                    },
                }
            )
    # Default deny ingress; allow only necessary service edges within this namespace.
    edges = {
        "postgres": [
            ("migrate", 5432),
            ("initialize", 5432),
            ("api", 5432),
            ("orchestrator", 5432),
            ("fetcher", 5432),
            ("metrics", 5432),
            ("temporal", 5432),
            ("temporal-schema", 5432),
        ],
        "objects": [(n, 8333) for n in ["initialize", "api", "orchestrator", "fetcher", "metrics"]],
        "seaweed": [("objects", 8333)],
        "temporal": [
            (n, 7233) for n in ["initialize", "api", "orchestrator", "fetcher", "metrics"]
        ],
        "api": [("web", 8000), ("orchestrator", 8000), ("fetcher", 8000), ("metrics", 8000)],
    }
    for name in ["postgres", "objects", "seaweed", "temporal", "api", "web"]:
        ingress = [
            {
                "from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": peer}}}],
                "ports": [{"protocol": "TCP", "port": port}],
            }
            for peer, port in edges.get(name, [])
        ]
        if name == "web":
            ingress = [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "{{ .Values.ingress.namespace }}"
                                }
                            }
                        }
                    ],
                    "ports": [{"protocol": "TCP", "port": 8080}],
                }
            ]
        if name == "temporal":
            ingress.append(
                {"from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "temporal"}}}]}
            )
        output.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": name},
                "spec": {
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": name}},
                    "policyTypes": ["Ingress"],
                    "ingress": ingress,
                },
            }
        )
    output.append(
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {"name": "devard"},
            "spec": {
                "ingressClassName": "{{ .Values.ingress.className }}",
                "tls": [
                    {
                        "hosts": ["{{ .Values.domain }}"],
                        "secretName": "{{ .Values.ingress.tlsSecret }}",
                    }
                ],
                "rules": [
                    {
                        "host": "{{ .Values.domain }}",
                        "http": {
                            "paths": [
                                {
                                    "path": "/",
                                    "pathType": "Prefix",
                                    "backend": {
                                        "service": {"name": "web", "port": {"number": 8080}}
                                    },
                                }
                            ]
                        },
                    }
                ],
            },
        }
    )
    return output


def render():
    return (
        "# Generated by python -m infra.production.helm_resources; do not edit.\n"
        + "\n---\n".join(json.dumps(obj, indent=2) for obj in resources())
        + "\n"
    )


if __name__ == "__main__":
    import sys

    if "--check" in sys.argv:
        if TARGET.read_text() != render():
            raise SystemExit("Regenerate Helm resources")
    else:
        TARGET.write_text(render())
