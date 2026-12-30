#!/usr/bin/env python3
"""Read current container event logs. This cannot certify completeness of retained logs."""
import argparse
import datetime
import json
import re
import subprocess
import sys


def observed(lines, start, component, desired):
    """Require an intact startup baseline for the current container."""
    baseline = False
    revision = origin = "unknown"
    rejected = False
    for line in lines:
        try:
            item = json.loads(line)
            when = datetime.datetime.fromisoformat(item["time"].replace("Z", "+00:00"))
            if when < start or item.get("log_type") != "event":
                continue
        except (TypeError, ValueError, KeyError, AttributeError):
            return "unconfirmed", "unknown", "unknown"
        key = item.get("component")
        if key != component and not (component == "tls" and key == "mtls"):
            continue
        event = item.get("event")
        if event == "reload_rejected":
            rejected = True
        if event not in ("policy_loaded", "routes_loaded", "users_loaded", "tls_loaded",
                         "jwt_keys_loaded", "reload_completed") or item.get("changed") is False:
            continue
        origin = item.get("origin")
        if origin == "startup":
            baseline = True
        if origin not in ("startup", "reload"):
            return "unconfirmed", "unknown", "unknown"
        revision = item.get("revision")
        if not isinstance(revision, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", revision):
            return "unconfirmed", "unknown", "unknown"
        rejected = False
    ok = baseline and not rejected and revision == desired and revision != "unavailable"
    return "observed" if ok else "unconfirmed", revision, origin


def identity(pod, container):
    status = pod["status"]
    current = next((c for c in status.get("containerStatuses", []) if c["name"] == container), {})
    ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", []))
    return (pod["metadata"]["uid"], current.get("containerID"), current.get("state", {}).get("running", {}).get("startedAt"), ready)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", default="business")
    parser.add_argument("--component", default="policy")
    parser.add_argument("--revision", required=True)
    parser.add_argument("workloads", nargs="+", help="Deployment or Deployment:container")
    args = parser.parse_args()

    def read(*cmd):
        return subprocess.check_output(["kubectl", "--context", args.context, "-n", args.namespace,
                                        *cmd], text=True, stderr=subprocess.DEVNULL)

    ok = True
    print("WORKLOAD POD UID STARTED STATUS REVISION ORIGIN")
    for item in args.workloads:
        workload, _, container = item.partition(":")
        container = container or workload
        replicas = json.loads(read("get", "deployment", workload, "-o", "json"))["spec"]["replicas"]
        selector = "app.kubernetes.io/name=" + workload

        def inventory():
            return {p["metadata"]["name"]: identity(p, container)
                    for p in json.loads(read("get", "pods", "-l", selector, "-o", "json"))["items"]
                    if p["status"].get("phase") not in ("Failed", "Succeeded")}

        pods = inventory()
        for name, (uid, cid, start, ready) in pods.items():
            result = "unconfirmed", "unknown", "unknown"
            if cid and start and ready:
                try:
                    lines = read("logs", name, "-c", container, "--since-time=" + start).splitlines()
                    result = observed(lines, datetime.datetime.fromisoformat(start.replace("Z", "+00:00")),
                                      args.component, args.revision)
                except subprocess.CalledProcessError:
                    pass
            print(workload, name, uid, start, *result)
            ok &= result[0] == "observed"
        if replicas <= 0 or len(pods) < replicas or inventory() != pods:
            print(workload, "unconfirmed inventory")
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (subprocess.CalledProcessError, KeyError, ValueError):
        sys.exit("unconfirmed inventory or log history")
