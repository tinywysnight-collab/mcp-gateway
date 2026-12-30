#!/usr/bin/env python3
"""Export standalone monitoring resources without exporting a Secret or chart values."""
import argparse
import json
import subprocess
from pathlib import Path

import yaml

CHART = Path(__file__).resolve().parent / "mcp-gateway"


def datasource(obj):
    if isinstance(obj, dict):
        if obj.get("type") == "prometheus" and obj.get("uid") == "prometheus":
            obj["uid"] = "${DS_PROMETHEUS}"
        for child in obj.values():
            datasource(child)
    elif isinstance(obj, list):
        for child in obj:
            datasource(child)


def write_dashboards(out, data):
    datasource(data)
    data["__inputs"] = [{"name": "DS_PROMETHEUS", "label": "Prometheus", "type": "datasource",
                         "pluginId": "prometheus", "pluginName": "Prometheus"}]
    (out / "gateway-dashboard.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    # A separate UID lets operators add this view alongside a provisioned overview.
    data["title"] = "MCP Gateway · Configuration & Hot Reload"
    data["uid"] = "mcp-hot-reload"
    data["panels"] = [panel for panel in data["panels"] if 40 <= panel["id"] <= 47]
    top = min(panel["gridPos"]["y"] for panel in data["panels"])
    for panel in data["panels"]:
        panel["gridPos"]["y"] -= top
    for variable in data["templating"]["list"]:
        if variable["name"] == "component":
            variable["current"] = {"text": ["policy"], "value": ["policy"]}
    (out / "gateway-hot-reload.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--profile", choices=["eks", "minikube"], default="eks")
    parser.add_argument("-f", "--values", action="append", default=[])
    parser.add_argument("--set", action="append", default=[])
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    cmd = ["helm", "template", "mcp-gateway", CHART, "-f", CHART / f"values-{args.profile}.yaml"]
    for file in args.values:
        cmd.extend(["-f", file])
    for pair in args.set:
        cmd.extend(["--set", pair])
    cmd.extend(["--set", "monitoring.serviceMonitors.enabled=true,monitoring.grafanaDashboard.enabled=true"])
    for doc in yaml.safe_load_all(subprocess.check_output(cmd, text=True)):
        if not doc:
            continue
        kind, name = doc["kind"], doc["metadata"]["name"]
        if kind == "ConfigMap" and name == "mcp-gateway-dashboard":
            data = json.loads(doc["data"]["mcp-gateway-overview.json"])
            write_dashboards(args.out, data)
        elif kind in ("ServiceMonitor", "PrometheusRule"):
            header = "# Use only if Helm does not manage this resource. Match the monitoring selectors.\n"
            if kind == "ServiceMonitor":
                header += ("# Check service DNS, namespaces and the local CA, client certificate and key Secrets.\n"
                           "# Grant metrics.read to the verified monitoring identity and restrict port 9090.\n")
            (args.out / f"{name}-{kind.lower()}.yaml").write_text(
                header + yaml.safe_dump(doc, sort_keys=False, width=110))


if __name__ == "__main__":
    main()
