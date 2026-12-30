#!/usr/bin/env python3
"""Test the actual rendered PrometheusRule. Requires Helm, PyYAML and promtool."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
CHART = HERE / "mcp-gateway"
KSM = {"job": "kube-state-metrics", "service": "kube-prometheus-stack-kube-state-metrics", "instance": "ksm:8080"}
RUNBOOK = "https://example.org/runbooks/reload"
ONLY_GATEWAY = [f"workloads.{name}.enabled=false" for name in ("mcpNotes", "mcpProjects", "restProfile", "restReports")]


def render(profile="eks", options=(), reject=False):
    cmd = ["helm", "template", "test", CHART, "-f", CHART / f"values-{profile}.yaml",
           "--show-only", "templates/reload-rules.yaml", "--set", "monitoring.reload.enabled=true"]
    for option in options:
        cmd += ["--set", option]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if reject:
        assert proc.returncode and ("reload" in proc.stderr or "duration" in proc.stderr), options
        return
    if proc.returncode:
        raise ValueError(proc.stderr)
    return yaml.safe_load(proc.stdout)["spec"]


def scopes(spec):
    return {(r["labels"]["workload"], r["labels"]["component"]): r["labels"]["marker"]
            for r in spec["groups"][0]["rules"] if r.get("record") == "mcp_reload:check_limit_seconds"}


def check_matrix():
    eks = scopes(render(options=["workloads.a2ui.enabled=true",
                                 "monitoring.reload.externalWorkloads.shipping.container=app",
                                 "monitoring.reload.externalWorkloads.shipping.readers.policy=policy",
                                 "monitoring.reload.externalWorkloads.shipping.readers.tls=health"]))
    assert eks["gateway", "entra_keys"] == eks["gateway", "entra_oauth"] == "none"
    assert ("gateway", "users") not in eks and ("gateway", "jwtkeys") not in eks
    assert eks["shipping", "tls"] == "none" and ("a2ui", "jwtkeys") not in eks
    assert eks["gateway", "tls"] == "mcp-business-gateway-tls"
    assert eks["a2ui", "policy"] == eks["shipping", "policy"] == "mcp-business-policy"
    local = scopes(render("minikube", ["workloads.restReports.enabled=false"]))
    assert all(name != "rest-reports" and not key.startswith("entra_") for name, key in local)
    assert local["gateway", "users"] == "mcp-business-users"
    assert local["gateway", "jwtkeys"] == "mcp-business-local-jwtkeys"
    assert local["rest-profile", "jwtkeys"] == "mcp-business-internal-jwtkeys"
    assert local["gateway", "tls"] == local["mcp-notes", "tls"] == "none"
    render(options=["monitoring.reload.externalWorkloads.shipping.readers.policy=health"], reject=True)
    render(options=["monitoring.reload.tlsModes.gateway=automatic"], reject=True)


def test(name):
    return {"name": name, "interval": "30s", "input_series": [],
            "promql_expr_test": [], "alert_rule_test": []}


def add(case, metric, labels, values="1+0x24"):
    dims = ",".join(f"{key}={json.dumps(value)}" for key, value in labels.items())
    case["input_series"].append({"series": metric + "{" + dims + "}", "values": values})


def expect(case, expr, value, at="2m"):
    samples = [] if value is None else [{"labels": "{}", "value": value}]
    case["promql_expr_test"].append({"expr": expr, "eval_time": at, "exp_samples": samples})


def intent(case, revision="v12", urgency="normal", scope="policy", source=KSM, values="1+0x24"):
    add(case, "kube_configmap_labels",
        dict(source, namespace="observability", configmap="mcp-business-" + scope,
             label_monitoring_example_com_revision=revision, label_monitoring_example_com_urgency=urgency), values)


def feed_cases():
    live = test("release owner and trusted metadata exporter")
    add(live, "up", dict(KSM, namespace="observability"))
    intent(live, urgency="urgent")
    intent(live, source=dict(KSM, service="other"), revision="wrong")
    intent(live, scope="undeclared")
    expect(live, 'count(mcp_reload:target{marker="mcp-business-policy",desired_revision="v12",urgency="urgent"})', 1)
    expect(live, "count(mcp_reload:target)", 1)
    lost = test("missing and stale inventory")
    add(lost, "up", dict(KSM, namespace="observability"), "1 0 1")
    intent(lost)
    for at in ("30s", "90s", "3m"):
        expect(lost, "mcp_reload:target", None, at)
    conflict = test("conflicting metadata and reserved revision")
    add(conflict, "up", dict(KSM, namespace="observability"))
    intent(conflict)
    intent(conflict, revision="v13")
    intent(conflict, scope="routes", revision="unavailable")
    expect(conflict, "mcp_reload:target", None)
    return [live, lost, conflict]



def inventory(name, count=1, desired=None, reported=None, target=True, ready=None, start="1+0x24", phase="Running"):
    case = test(name)
    add(case, "up", dict(KSM, namespace="observability"))
    if target:
        intent(case)
    labels = dict(KSM, namespace="business")
    deployment = dict(labels, deployment="gateway")
    for metric, value in (("spec", desired), ("status", reported)):
        add(case, f"kube_deployment_{metric}_replicas", deployment, f"{count if value is None else value}+0x24")
    add(case, "kube_replicaset_owner", dict(labels, replicaset="gateway-abc", owner_kind="Deployment",
                                            owner_name="gateway", owner_is_controller="true"))
    for i in range(1, count + 1):
        pod = dict(labels, pod=f"gateway-abc-{i}", uid=f"id{i}")
        add(case, "kube_pod_owner", dict(pod, owner_name="gateway-abc", owner_kind="ReplicaSet", owner_is_controller="true"))
        add(case, "kube_pod_status_phase", dict(pod, phase=phase))
        add(case, "kube_pod_status_ready", dict(pod, condition="true"), (ready or {}).get(i, "1+0x24"))
        add(case, "kube_pod_container_state_started", dict(pod, container="gateway"), start)
        add(case, "kube_pod_container_state_started", dict(pod, container="sidecar"), "99+0x24")
    return case


def reader(case, i=1, revision="v12", origin="startup", success="1+0x24", up="1+0x24",
           checked="0+30x24", applied="1+0x24", rejected="0+0x24", reloads="0+0x24",
           instance="", omit=(), component="policy", uid="", activity="1+0x24"):
    target = dict(cluster="mcp", namespace="business", workload="gateway", pod=f"gateway-abc-{i}",
                  pod_uid=uid or f"id{i}", job="gateway", service="gateway", instance=instance or f"gw{i}:9090")
    if up:
        add(case, "up", target, up)
    labels = dict(target, component=component)
    data = [("active_info", dict(labels, origin=origin, revision=revision), activity),
            ("last_applied_timestamp_seconds", labels, applied),
            ("last_check_timestamp_seconds", labels, checked),
            ("last_reload_success", labels, success),
            ("reload_total", dict(labels, result="success"), reloads),
            ("reload_total", dict(labels, result="rejected"), rejected)]
    for key, attrs, values in data:
        if key not in omit:
            add(case, "config_" + key, attrs, values)


def state(case, status, count=1, at="2m", extra=""):
    where = f'component="policy",state="{status}"' + extra
    expect(case, "count(mcp_reload:state{" + where + "})", count or None, at)


def complete(case, value, at="2m"):
    expect(case, 'max(mcp_reload:complete{marker="mcp-business-policy"})', value, at)


def reconciliation():
    mixed = inventory("2/5 mixed, startup and hot reload", count=5)
    reader(mixed)
    reader(mixed, 2, origin="reload", reloads="1+0x24")
    reader(mixed, 3, revision="v11")
    reader(mixed, 4, revision="v11", success="0+0x24", rejected="1+0x24")
    for outcome, total in (("applied", 2), ("pending", 1), ("unknown", 1), ("rejected", 1)):
        state(mixed, outcome, total)
    expect(mixed, 'max(count by(pod_uid)(mcp_reload:state{component="policy"}))', 1)
    state(mixed, "unknown", extra=',pod_uid="id5",reason="no_target"')
    complete(mixed, 0)
    yield mixed

    older = inventory("all old", count=2)
    reader(older, revision="v11")
    reader(older, 2, revision="v11")
    state(older, "pending", 2)
    complete(older, 0)
    yield older

    missing = inventory("no desired metadata", target=False)
    reader(missing)
    state(missing, "unknown", extra=',reason="target_missing"')
    complete(missing, None)
    yield missing

    for name, kwargs, reason in [
        ("new pod", {"phase": "Pending"}, "not_ready"),
        ("draining", {"ready": {1: "0+0x24"}}, "not_ready"),
        ("old container sample", {"start": "1 1 1 89+0x21"}, "before_restart"),
    ]:
        case = inventory(name, **kwargs)
        reader(case, up="1 1 1" if reason == "before_restart" else "1+0x24")
        state(case, "unknown", at="90s", extra=f',reason="{reason}"')
        complete(case, 0, "90s")
        yield case

    restart = inventory("new process requires fresh evidence", start="1 1 1 89+0x21")
    reader(restart, up="1 1 1 _ 1+0x20", applied="1 1 1 _ 89+0x20", checked="0 30 60 _ 120+30x20")
    state(restart, "unknown", at="90s")
    state(restart, "applied", at="2m")
    complete(restart, 1)
    yield restart

    for name, count, desired, reported, result in [("surge", 3, 2, 3, 1), ("scaled down", 0, 0, 0, 0),
                                                   ("replica deficit", 1, 2, 1, 0), ("missing owner", 2, 2, 3, 0)]:
        case = inventory(name, count=count, desired=desired, reported=reported)
        for i in range(1, count + 1):
            reader(case, i)
        state(case, "applied", count)
        expect(case, "max(mcp_reload:deficit)", max(0, desired - count))
        complete(case, result)
        yield case

    for name, kwargs, reason in [
        ("failed scrape", {"up": "1 1 1 1 0+0x20"}, "scrape_failed"),
        ("same name old UID", {"uid": "previous"}, "no_target"),
        ("missing counters", {"omit": ["reload_total"]}, "missing_series"),
        ("scrape stalled", {"up": "1 1"}, "scrape_stale"),
        ("reader stalled", {"checked": "2+0x24"}, "check_stalled"),
        ("ambiguous version", {"revision": "unavailable"}, "revision_unavailable"),
    ]:
        case = inventory(name)
        reader(case, **kwargs)
        state(case, "unknown", extra=f',reason="{reason}"')
        complete(case, 0)
        yield case

    for revision in ("v12", "v11"):
        case = inventory("duplicates " + revision)
        reader(case)
        reader(case, instance="copy:9090", revision=revision)
        identical = revision == "v12"
        state(case, "applied" if identical else "unknown")
        complete(case, int(identical))
        yield case

    gone = inventory("inventory loss")
    reader(gone)
    gone["input_series"][0]["values"] = "1 1 1 0+0x21"
    expect(gone, "mcp_reload:state", None)
    expect(gone, 'count(mcp_reload:inventory_problem{reason="inventory_missing"})', 1)
    complete(gone, None)
    yield gone

    finished = inventory("terminal", phase="Succeeded")
    reader(finished)
    expect(finished, "mcp_reload:state", None)
    complete(finished, 0)
    yield finished

    health = inventory("provider health")
    reader(health, component="entra_keys", revision="public", checked="1+0x24")
    expect(health, 'count(mcp_reload:health{component="entra_keys",state="healthy"})', 1)
    expect(health, 'mcp_reload:state{component="entra_keys"}', None)
    yield health



def dashboard_checks(cases):
    def read(raw):
        return json.loads(next(iter(yaml.safe_load(raw)["data"].values())))

    raw = subprocess.check_output(["helm", "template", "test", CHART, "-s", "templates/grafana-dashboard.yaml"])
    dashboard = read(raw)
    assert dashboard == read((HERE.parent / "kubernetes/v1/minikube/grafana-dashboard.yaml").read_text())
    panels = {p["id"]: p for p in dashboard["panels"]}
    assert panels[40]["title"] == "Configuration & Hot Reload"
    assert [v["name"] for v in dashboard["templating"]["list"]] == ["workload", "component"]
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, HERE / "export-monitoring.py", "--out", tmp], check=True)
        out = Path(tmp)
        overview = json.loads((out / "gateway-dashboard.json").read_text())
        reload = json.loads((out / "gateway-hot-reload.json").read_text())
        assert overview["uid"] != reload["uid"] == "mcp-hot-reload"
        assert [p["id"] for p in reload["panels"]] == list(range(40, 48))
        assert reload["panels"][0]["gridPos"]["y"] == 0
        assert reload["templating"]["list"][1]["current"]["value"] == ["policy"]
        for view in (overview, reload):
            assert view["__inputs"][0]["name"] == "DS_PROMETHEUS"
            for item in view["templating"]["list"] + view["panels"]:
                if "datasource" in item:
                    assert item["datasource"]["uid"] == "${DS_PROMETHEUS}"
        assert yaml.safe_load((out / "gateway-servicemonitor.yaml").read_text())["kind"] == "ServiceMonitor"
        assert not list(out.glob("*secret*"))
    columns = panels[45]["transformations"][1]["options"]["renameByName"]
    assert set(columns.values()) >= {"Workload", "Reader", "Pod", "Pod UID", "State", "Desired", "Active",
                                     "Origin", "Check", "Last applied", "Last check", "Reloads", "Rejections"}
    assert all(q["instant"] and not q["range"] for q in panels[45]["targets"])

    def expr(panel, i=0, component="policy"):
        text = panels[panel]["targets"][i]["expr"]
        return text.replace("$component", component).replace("$workload", "gateway").replace(
            "$__range", "2m").replace("$__rate_interval", "2m")

    mixed = cases[0]
    for panel, count in zip(range(41, 45), (2, 1, 1, 1)):
        expect(mixed, expr(panel), count)
    expect(mixed, f"count({expr(45)})", 5)
    for i in (1, 2, 3):
        expect(mixed, f"count({expr(45, i)})", 4)
    expect(mixed, 'count(mcp_reload:row{state="rejected",revision="v11",desired_revision="v12"})', 1)
    expect(mixed, 'count(mcp_reload:row{component="policy",origin="startup",state="applied"})', 1)
    expect(mixed, 'count(mcp_reload:row{component="policy",origin="reload",state="applied"})', 1)
    expect(mixed, f"count({expr(46)})", 1)
    expect(mixed, f"max({expr(46)})", 0)
    expect(mixed, f'count(({expr(46)}) and on(marker,reason) label_replace(mcp_reload:target, "reason","unconfirmed","",""))', 1)
    expect(cases[-1], f"count({expr(45, component='entra_keys')})", 1)

    history = inventory("sampled changes survive reset and require history")
    reader(history, reloads="0 0 1 0 1+0x20", rejected="0 0 1 1 2+0x20")
    for i in (4, 5):
        expect(history, f"count(({expr(45, i)}) > 0)", 1)
        expect(history, f"count({expr(45, i)})", None, "1m")
    expect(history, f"count(({expr(47)}) > 0)", 2)
    expect(history, f"count({expr(47)})", None, "1m")
    cases.append(history)
    gap = inventory("scrape loss leaves a gap in the activity graph")
    reader(gap, up="1 1 0 1+0x21")
    expect(gap, f"count({expr(47)})", None)
    cases.append(gap)

    basic = test("standalone monitor without recording rules")
    reader(basic, origin="reload", reloads="0 0 1+0x22")
    expect(basic, f"count({expr(45)})", 1)
    expect(basic, f"max({expr(45, 1)})", 1000)
    expect(basic, f"max({expr(45, 2)})", 120000)
    expect(basic, f"max({expr(45, 3)})", 1)
    expect(basic, f"count({expr(45, 4)})", 1)
    expect(basic, expr(41), None)
    run({"groups": []}, [basic])



def firing(case, name, count, at, extra=""):
    expr = f'count(ALERTS{{alertname="MCPConfig{name}",alertstate="firing",component="policy"{extra}}})'
    expect(case, expr, count or None, at)


def alerts():
    case = inventory("failed latest check, no business calls")
    reader(case, success="1 1 0 1+0x21")
    firing(case, "ReloadRejected", 1, "60s")
    firing(case, "ReloadRejected", 0, "90s")
    case["alert_rule_test"].append({
        "eval_time": "60s", "alertname": "MCPConfigReloadRejected", "exp_alerts": [{
            "exp_labels": {"cluster": "mcp", "namespace": "business", "workload": "gateway",
                           "pod": "gateway-abc-1", "pod_uid": "id1", "component": "policy", "severity": "critical"},
            "exp_annotations": {"summary": "A reader rejected an update on business/gateway-abc-1 (policy)",
                                "runbook_url": RUNBOOK}}]})
    yield case

    case = inventory("failed and restored between scrapes")
    reader(case, rejected="0 0 1+0x22")
    firing(case, "ReloadRejected", 1, "60s")
    firing(case, "ReloadRejected", 1, "90s")
    firing(case, "ReloadRejected", 0, "120s")
    complete(case, 1, "60s")
    yield case

    case = inventory("persistent ordinary mismatch, recovery")
    reader(case, revision="v11", activity="1+0x11")
    target = dict(cluster="mcp", namespace="business", workload="gateway", pod="gateway-abc-1", pod_uid="id1",
                  job="gateway", service="gateway", instance="gw1:9090", component="policy", revision="v12", origin="reload")
    add(case, "config_active_info", target, "_ _ _ _ _ _ _ _ _ _ _ _ 1+0x12")
    firing(case, "RevisionPending", 0, "270s")
    firing(case, "RevisionPending", 0, "300s")
    firing(case, "RevisionPending", 1, "330s", ',desired_revision="v12"')
    firing(case, "RevisionPending", 0, "360s")
    complete(case, 1, "360s")
    yield case

    case = inventory("new desired revision restarts the hold", target=False)
    intent(case, values="1+0x8")
    intent(case, revision="v13", values="_ _ _ _ _ _ _ _ _ 1+0x15")
    reader(case, revision="v11")
    firing(case, "RevisionPending", 0, "330s")
    firing(case, "RevisionPending", 0, "540s")
    firing(case, "RevisionPending", 1, "570s", ',desired_revision="v13"')
    yield case

    for condition in ("missing pod", "stale", "rejection", "loss", "older", "ready"):
        case = inventory("urgent " + condition, count=0 if condition == "missing pod" else 1, desired=1, target=False)
        intent(case, urgency="urgent")
        if condition != "missing pod":
            reader(case, checked="1+0x24" if condition == "stale" else "0+30x24",
                   up="1 1 0 1+0x21" if condition == "loss" else "1+0x24",
                   success="1 1 0 1+0x21" if condition == "rejection" else "1+0x24",
                   revision="v11" if condition == "older" else "v12")
        firing(case, "RevocationUnconfirmed", int(condition != "ready"), "120s" if condition == "stale" else "60s")
        firing(case, "RevisionPending", 0, "6m")
        if condition in ("loss", "rejection"):
            firing(case, "RevocationUnconfirmed", 0, "90s")
            complete(case, 1, "90s")
        yield case

    case = inventory("lost target before final match", target=False)
    intent(case, values="1 1")
    reader(case, revision="v11")
    firing(case, "PolicyTargetMissing", 1, "60s")
    complete(case, None)
    yield case

    case = inventory("reader stops, scraping continues")
    reader(case, checked="1+0x24")
    firing(case, "ChecksStalled", 0, "90s")
    firing(case, "ChecksStalled", 1, "120s")
    yield case

    case = inventory("lost and restored scrape")
    reader(case, up="1 1 0+0x4 1+0x17")
    firing(case, "EvidenceMissing", 0, "150s")
    firing(case, "EvidenceMissing", 1, "180s", ',reason="scrape_failed"')
    firing(case, "EvidenceMissing", 0, "210s")
    complete(case, 1, "210s")
    yield case

    case = inventory("old activation and timely unchanged checks")
    reader(case)
    complete(case, 1, "10m")
    expect(case, 'count(ALERTS{component="policy",alertstate="firing"})', None, "10m")
    yield case


def check_alerts():
    on = ["monitoring.reload.alerts.enabled=true", "monitoring.reload.alerts.runbookURL=" + RUNBOOK]
    spec = render(options=ONLY_GATEWAY + on)
    rules = spec["groups"][0]["rules"]
    quiet = render(options=ONLY_GATEWAY)["groups"][0]["rules"]
    assert quiet and not any("alert" in r for r in quiet)
    assert [r for r in rules if "record" in r] == quiet
    active = [r for r in rules if "alert" in r]
    assert len(active) == 6 and all(r["annotations"]["runbook_url"] == RUNBOOK for r in active)
    for invalid in ("alerts.pendingFor=0s", "alerts.missingFor=-1m", "inventory.interval=1s",
                    "checkPeriods.gateway=0s", "checkPeriods.remote=invalid", "alerts.runbookURL=http://bad"):
        render(options=on + ["monitoring.reload." + invalid], reject=True)
    run(spec, list(alerts()))


def run(spec, cases):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "rules.yaml").write_text(json.dumps(spec))
        Path(tmp, "tests.yaml").write_text(json.dumps({
            "rule_files": ["rules.yaml"], "evaluation_interval": "30s", "tests": cases}))
        subprocess.run(["promtool", "check", "rules", "rules.yaml"], cwd=tmp, check=True)
        subprocess.run(["promtool", "test", "rules", "tests.yaml"], cwd=tmp, check=True)


if __name__ == "__main__":
    check_matrix()
    cases = list(reconciliation())
    dashboard_checks(cases)
    run(render(options=ONLY_GATEWAY), feed_cases() + cases)
    check_alerts()
