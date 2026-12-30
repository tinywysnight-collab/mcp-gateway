#!/usr/bin/env python3
"""Exercise the rendered Gateway dashboards and Prometheus rules locally."""

import json
import re
import subprocess
import tempfile
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHART = HERE / "mcp-gateway"
RUNBOOK = "https://example.org/runbooks/tool-outcomes"
ON = ["enabled=true", f"runbookURL={RUNBOOK}", "window=1m", "hold=2m"]
NAMES = ["GatewayMCPToolFailureRatioHigh", "GatewayMCPToolOverloadRatioHigh",
         "GatewayMCPToolCoverageMissing"]
SCOPE = 'namespace="business",service="gateway"'
TARGET = SCOPE + ',target="notes"'
RESULTS = ("success", "tool_error", "invalid_params", "canceled", "overloaded",
           "circuit_open", "upstream_timeout", "upstream_failure", "gateway_error")


def render(template="", values=(), reject=False):
    cmd = ["helm", "template", "test", str(CHART)]
    if template:
        cmd += ["--show-only", f"templates/{template}.yaml"]
    for item in values:
        cmd += ["--set", "monitoring.toolAlerts." + item]
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if reject:
        assert proc.returncode and any(
            hint in proc.stderr for hint in ("toolAlerts", "tool alert windows")
        ), values
    elif proc.returncode:
        raise RuntimeError(proc.stderr)
    return proc.stdout


def all_panels(raw):
    data = json.loads(raw.split(".json: |-")[1])
    assert any("gateway_requests_total" in str(p) for p in data["panels"])
    return data["panels"]


def panels(raw):
    selected = [p for p in all_panels(raw) if 20 <= p["id"] <= 25]
    assert len(selected) == 6 and 'scope="global"' in str(selected)
    return selected


def fixture(name, rates, covered=None, down=(), fresh=(), partial=()):
    series = []
    for pod, values in enumerate(rates):
        labels = SCOPE + f',pod="gw-{pod}"'
        series.append({"series": f'up{{{labels}}}', "values": f"{int(pod not in down)}+0x9"})
        labels += ',target="notes"'
        series.append({"series": f'gateway_upstream_circuit_state{{{labels}}}', "values": "0+0x9"})
        if covered is not None and pod >= covered:
            continue
        for result in RESULTS:
            if pod in partial and result == "gateway_error":
                continue
            seq = values.get(result, "0+0x9")
            if pod in fresh:
                seq = "_ _ _ _ _ 0"
            series.append({"series": f'gateway_mcp_tool_calls_total{{{labels},result="{result}"}}',
                           "values": seq})
    return {"name": name, "interval": "30s", "input_series": series,
            "promql_expr_test": [], "alert_rule_test": []}


def expect(test, query, value, at="150s", labels=TARGET):
    samples = [] if value is None else [{"labels": "{" + labels + "}", "value": value}]
    test["promql_expr_test"].append({"expr": query, "eval_time": at, "exp_samples": samples})


def alerts(test, firing=(), at="150s"):
    for name in NAMES:
        expected = []
        if name in firing:
            expected.append({
                "exp_labels": {"namespace": "business", "service": "gateway", "target": "notes",
                               "severity": "warning", "deployment": "gateway"},
                "exp_annotations": {"summary": f"{name} on business/gateway for notes",
                                    "runbook_url": RUNBOOK},
            })
        test["alert_rule_test"].append({"eval_time": at, "alertname": name, "exp_alerts": expected})


def cases(db):
    q = [[item["expr"] for item in p["targets"]] for p in db]
    success, unsuccessful, business, failure, overload = q[0]
    throughput, eligible, invalid, canceled = q[1]
    covered, warm, ready = q[2]
    coverage, failed = q[3][0], q[5][0]
    t = fixture("first burst from a zero scrape", [{"success": "0 3840+0x8",
                                                    "overloaded": "0 2160+0x8"}])
    for expr, value in [(success, .64), (unsuccessful, .36), (overload, .36),
                        (failure, .36), (business, 0)]:
        expect(t, expr, value, "30s")
    alerts(t)
    yield t
    t = fixture("HTTP 200 overload then measured recovery",
                [{"success": "0+64x5 420+100x3", "overloaded": "0+36x5 180+0x3"}])
    alerts(t, at="120s")
    alerts(t, NAMES[:2])
    alerts(t, at="210s")
    expect(t, success, 1, "210s")
    yield t
    t = fixture("business errors and exclusions", [{"success": "0+70x9", "tool_error": "0+30x9",
                                                   "invalid_params": "0+30x9", "canceled": "0+60x9"}])
    for expr, value in [(business, .3), (failure, 0), (overload, 0), (invalid, 1), (canceled, 2)]:
        expect(t, expr, value)
    alerts(t)
    yield t
    t = fixture("per pod resets and unequal traffic",
                [{"success": "0 90 180 270 360 90+90x4"}, {"upstream_timeout": "0+10x9"}])
    expect(t, failure, .1)
    expect(t, success, .9)
    expect(t, throughput, 3)
    alerts(t, [NAMES[0]])
    yield t
    for name, values, value in [("idle", {}, None), ("low volume", {"overloaded": "0+1x9"}, 1),
                                ("healthy", {"success": "0+90x9"}, 0)]:
        t = fixture(name, [values])
        expect(t, failure, value)
        alerts(t)
        yield t
    for n in (3, 2, 0):
        t = fixture(f"{n}/3 exporters", [{"success": "0+90x9"}] * 3, covered=n)
        expect(t, covered, n)
        expect(t, ready, 3, labels=SCOPE)
        expect(t, coverage, n / 3)
        expect(t, success, 1 if n == 3 else None)
        alerts(t, [] if n == 3 else [NAMES[2]])
        yield t
    t = fixture("eight of nine series", [{}, {}, {}], partial=[2])
    expect(t, coverage, 2 / 3)
    alerts(t, [NAMES[2]])
    yield t
    t = fixture("one sample", [{"success": "0+90x9"}, {}], fresh=[1])
    expect(t, warm, 1)
    expect(t, coverage, 1)
    expect(t, success, None)
    yield t
    for n in (1, 3):
        t = fixture("failed scrapes", [{"success": "0+90x9"}] * 3, down=range(n))
        expect(t, failed, n, labels=SCOPE)
        expect(t, coverage, 1 if n < 3 else None)
        expect(t, success, None)
        yield t


def main():
    for settings in ([], ON):
        cmd = ["helm", "lint", str(CHART)]
        for item in settings:
            cmd += ["--set", "monitoring.toolAlerts." + item]
        subprocess.run(cmd, check=True)
    assert "kind: PrometheusRule" not in render()
    for invalid in ("window=45s", "hold=0s", "minCallsPerSecond=0", "overloadRatio=1",
                    "failureRatio=-1", "runbookURL=http://invalid"):
        render(values=ON + [invalid], reject=True)
    static = HERE.parent / "kubernetes/v1/minikube/grafana-dashboard.yaml"
    assert all_panels(render("grafana-dashboard")) == all_panels(static.read_text())
    rules = render("tool-alerts", ON)
    assert "namespace: observability" in rules and "team: gateway" in rules
    assert set(re.findall(r"- alert: (\w+)", rules)) == set(NAMES)
    db = panels(render("grafana-dashboard", ON))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "rules.yaml").write_text(textwrap.dedent(rules.split("\nspec:\n")[1]))
        tests = {"fuzzy_compare": True, "rule_files": ["rules.yaml"], "evaluation_interval": "30s", "tests": list(cases(db))}
        (path / "test.yaml").write_text(json.dumps(tests))
        subprocess.run(["promtool", "check", "rules", "rules.yaml"], cwd=tmp, check=True)
        subprocess.run(["promtool", "test", "rules", "test.yaml"], cwd=tmp, check=True)


if __name__ == "__main__":
    main()
