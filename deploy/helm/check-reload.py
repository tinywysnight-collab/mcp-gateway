#!/usr/bin/env python3
"""Render the opt-in telemetry profiles locally. Requires PyYAML, Helm and kubectl."""
import json
import subprocess
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
CHART = HERE / "mcp-gateway"
KUBE = HERE.parent / "kubernetes/v1"
STARTERS = {"mcp-notes", "mcp-projects", "rest-profile", "rest-reports"}


def documents(*args):
    raw = subprocess.check_output(args, text=True)
    return [doc for doc in yaml.safe_load_all(raw) if doc]


def helm(profile, *options):
    return documents("helm", "template", "test", CHART, "-f", CHART / f"values-{profile}.yaml", *options)


def check(docs, starters, combined, enabled=True, helm_chart=True):
    resources = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    monitored = {"gateway"} | (starters if enabled else set())
    assert {name for kind, name in resources if kind == "ServiceMonitor"} == monitored
    network = resources["NetworkPolicy", "mcp-metrics"]["spec"]
    selected = network["podSelector"]
    if enabled:
        assert set(selected["matchExpressions"][0]["values"]) == monitored
    else:
        assert selected["matchLabels"]["app.kubernetes.io/name"] == "gateway"
    source, = network["ingress"][0]["from"]
    assert source["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "observability"
    assert source["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "prometheus"
    for name in starters | {"gateway"}:
        svc = resources["Service", name]["spec"]
        assert svc["type"] == "ClusterIP"
        ports = {p["name"]: p["targetPort"] for p in svc["ports"]}
        pod = resources["Deployment", name]["spec"]["template"]["spec"]
        assert pod["automountServiceAccountToken"] is False
        assert "monitoring.example.com" not in json.dumps(pod)
        container = pod["containers"][0]
        exposed = {p["name"]: p["containerPort"] for p in container["ports"]}
        assert "health" not in ports
        if name != "gateway":
            cfg, = [d["data"]["settings.yaml"] for d in docs if d["kind"] == "ConfigMap"
                    and d["metadata"]["name"].startswith(name + "-settings")]
            assert (yaml.safe_load(cfg).get("metricsListen") == ":9090") == enabled
            assert exposed["health"] == 8081
        if name not in monitored:
            assert "metrics" not in ports and "metrics" not in exposed
            continue
        assert exposed["metrics"] == 9090 and ports["metrics"] == "metrics"
        sm = resources["ServiceMonitor", name]
        assert sm["metadata"]["namespace"] == "observability"
        assert sm["spec"]["selector"]["matchLabels"]["app.kubernetes.io/name"] == name
        endpoint, = sm["spec"]["endpoints"]
        assert (endpoint["scheme"], endpoint["port"], endpoint["path"]) == ("https", "metrics", "/metrics")
        relabel = endpoint["relabelings"]
        assert {"sourceLabels": ["__meta_kubernetes_pod_ready"], "regex": "true", "action": "keep"} in relabel
        assert {"sourceLabels": ["__meta_kubernetes_pod_uid"], "targetLabel": "pod_uid"} in relabel
        assert {"sourceLabels": ["__meta_kubernetes_service_name"], "targetLabel": "workload"} in relabel
        tls = endpoint["tlsConfig"]
        assert tls["serverName"] == name + ".business.svc.cluster.local"
        assert not tls.get("insecureSkipVerify")
        creds = [tls["ca"]["secret"], tls["cert"]["secret"], tls["keySecret"]]
        assert [c["key"] for c in creds] == ["ca.crt", "tls.crt", "tls.key"]
        expected = (["prometheus-scrape-tls"] * 3 if combined else
                    ["enterprise-ca", "prometheus-scrape-cert", "prometheus-scrape-key"])
        assert [c["name"] for c in creds] == expected
        if helm_chart:
            for secret in set(expected):
                assert any(d["kind"] == ("Certificate" if combined else "ExternalSecret")
                           and d["metadata"]["namespace"] == "observability" and
                           d["metadata"]["name"] == secret for d in docs)
    for d in docs:
        if d["kind"] in ("Ingress", "IngressRoute"):
            assert all(s not in json.dumps(d["spec"]) for s in ("9090", "/metrics", "8081"))


def main():
    receivers = ("--set", "monitoring.receiverMetrics.enabled=true")
    for profile in ("minikube", "eks"):
        combined = profile == "minikube"
        check(helm(profile), STARTERS, combined, enabled=False)
        check(helm(profile, *receivers), STARTERS, combined)
        mixed = helm(profile, *receivers, "--set", "workloads.mcpProjects.enabled=false,workloads.restProfile.enabled=false")
        check(mixed, {"mcp-notes", "rest-reports"}, combined)
        folder = ("minikube" if combined else "entra") + "-monitored"
        check(documents("kubectl", "kustomize", KUBE / folder), STARTERS, combined, helm_chart=False)
    for doc in helm("eks", "--set", "monitoring.reload.enabled=true,workloads.a2ui.enabled=true"):
        if doc["kind"] == "Deployment":
            pod = doc["spec"]["template"]["spec"]
            assert not pod["automountServiceAccountToken"]
            assert not any(tag in json.dumps(pod) for tag in ("mcp-business-", "serviceAccountToken", "monitoring.example.com"))
    allowlist = yaml.safe_load((KUBE / "kube-state-metrics-reload-values.yaml").read_text())
    assert allowlist["kube-state-metrics"]["metricLabelsAllowlist"] == [
        "configmaps=[monitoring.example.com/revision,monitoring.example.com/urgency]"]
    grants = yaml.safe_load((KUBE / "permissions.example.yaml").read_text())["services"]
    for name in STARTERS | {"gateway"}:
        assert [r["action"] for r in grants[name] if r["caller"] ==
                "prometheus.observability.svc.cluster.local"] == ["metrics.read"]
    print("Reload listener, discovery and policy checks passed")


if __name__ == "__main__":
    main()
