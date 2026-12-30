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


def settings(docs, app="gateway"):
    cm = next(d for d in docs if d["kind"] == "ConfigMap" and
              d["metadata"]["name"].startswith(app + "-settings"))
    return yaml.safe_load(cm["data"]["settings.yaml"])


def check_publication(docs, starters):
    reviewed = yaml.safe_load((HERE.parent.parent / "review/gateway-targets.yaml").read_text())
    gateway = settings(docs)
    assert "routes" not in gateway and "gateway-routes" not in json.dumps(docs)
    assert all("/etc/routes" not in json.dumps(d) for d in docs if d["kind"] == "Deployment")
    assert set(gateway["targets"]) == starters
    assert gateway["internal"]["audience"] == reviewed["internal"]["audience"]
    for name in starters:
        target = gateway["targets"][name]
        assert target == reviewed["targets"][name]
        assert target["protocols"] == [name.split("-")[0]]
        assert settings(docs, name)["audience"] == gateway["internal"]["audience"]
    if "rest-reports" in starters:
        rule = next(d for d in docs if d["kind"] == "NetworkPolicy" and
                    d["metadata"]["name"] == "report-job-to-reports")["spec"]
        assert rule["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "rest-reports"
        source = rule["ingress"][0]["from"][0]["podSelector"]
        assert source["matchLabels"] == {"app.kubernetes.io/name": "report-job"}


def check(docs, starters, combined, enabled=True, helm_chart=True):
    check_publication(docs, starters)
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
    def checksums(docs):
        return {d["metadata"]["name"]: d["spec"]["template"]["metadata"]["annotations"]["checksum/settings"]
                for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] != "a2ui"}

    initial = helm("eks")
    withdrawn = helm("eks", "--set-string", "workloads.gateway.targets.mcp-notes.approvedDigest=")
    assert not settings(withdrawn)["targets"]["mcp-notes"]["approvedDigest"]
    assert checksums(initial) == checksums(withdrawn)
    isolated = helm("eks", "--set-string", "workloads.gateway.targets.rest-reports.audience=reports-only")
    assert settings(isolated)["targets"]["rest-reports"]["audience"] == "reports-only"
    assert settings(isolated, "rest-reports")["audience"] == "reports-only"
    assert checksums(initial) != checksums(isolated)
    legacy = helm("eks", "--set", "workloads.gateway.legacyRoutes=true")
    assert settings(legacy)["routes"] == "/etc/routes/routes.yaml"
    assert all("protocols" not in item for item in settings(legacy)["targets"].values())
    assert any(d["kind"] == "ExternalSecret" and d["metadata"]["name"] == "gateway-routes" for d in legacy)
    optional = helm("eks", "--set", "monitoring.reload.enabled=true,workloads.a2ui.enabled=true")
    assert not settings(optional)["targets"]["a2ui"].get("approvedDigest")
    ui = ("--set", "workloads.a2ui.enabled=true,workloads.a2ui.port=9443,workloads.gateway.toolGroupSettings.a2ui.auth=none")
    digest = "sha256:" + "a" * 64
    before = helm("eks", *ui)
    approved = helm("eks", *ui, "--set-string", "workloads.gateway.targets.a2ui.approvedDigest=" + digest)
    assert settings(approved)["targets"]["a2ui"] == {
        "anonymous": True, "protocols": ["mcp"], "serverName": "a2ui.business.svc.cluster.local",
        "address": "a2ui.business.svc.cluster.local:9443", "approvedDigest": digest,
    }
    assert checksums(before) == checksums(approved)
    legacy_ui = helm("eks", *ui, "--set", "workloads.gateway.legacyRoutes=true")
    assert settings(legacy_ui)["targets"]["a2ui"] == {"anonymous": True, "serverName": "a2ui.business.svc.cluster.local"}
    for invalid in ("anonymous=false", "audience=private", "protocols[0]=rest"):
        bad = subprocess.run(["helm", "template", "test", CHART, *ui, "--set",
                              "workloads.gateway.targets.a2ui." + invalid], text=True, capture_output=True)
        assert bad.returncode and "a2ui must be anonymous MCP" in bad.stderr, bad.stderr
    for doc in optional:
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
    print("Reload, approval, audience, discovery and policy checks passed")


if __name__ == "__main__":
    main()
