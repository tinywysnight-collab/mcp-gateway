# Run the three processes locally

Use Go 1.25 or newer, Bash, curl and jq. Start in the repository root with the six ports below free. Keep shell tracing off. The setup creates a private directory with a 24-hour certificate authority (CA), four certificates, separate signing keys and two random account passwords. The client files contain credentials. Keep them out of Git, terminal output and tickets.

## Build and start

```sh
umask 077
DEMO=$(mktemp -d)
go run ./cmd/demo-init --out "$DEMO"
go build -o "$DEMO/bin/" ./cmd/gateway ./demos/orders ./demos/support
```

Start the two business servers first. Each reads its own settings from its working directory. Wait for their startup events before starting the Gateway. Keep using this shell so the process IDs and paths stay available.

```sh
(cd "$DEMO/order" && exec ../bin/orders) > "$DEMO/order.jsonl" &
ORDER_PID=$!
(cd "$DEMO/support" && exec ../bin/support) > "$DEMO/support.jsonl" &
SUPPORT_PID=$!
wait_for_demo() {
  for attempt in {1..100}; do
    grep -q '"event":"started"' "$DEMO/$1.jsonl" && return 0
    sleep 0.1
  done
  echo "$1 did not start. Check its event log." >&2
  return 1
}
wait_for_demo order && wait_for_demo support
(cd "$DEMO/gateway" && exec ../bin/gateway --auth-mode=local) > "$DEMO/gateway.jsonl" &
GATEWAY_PID=$!
wait_for_demo gateway
ps -p "$ORDER_PID,$SUPPORT_PID,$GATEWAY_PID" -o pid,comm
```

| Process | Directory | HTTPS port | Metrics port | Certificate name |
| --- | --- | --- | --- | --- |
| Gateway | `gateway` | 8443 | 9090 | `gateway.business.svc.cluster.local` |
| Orders | `order` | 9441 | 9091 | `order.business.svc.cluster.local` |
| Support | `support` | 9442 | 9092 | `support.business.svc.cluster.local` |

All listeners use `127.0.0.1`. The Gateway pins the service names when it opens a mutual TLS (mTLS) connection. No hosts file changes are needed. The user entry point accepts HTTPS without a client certificate. Use `--config=/path/to/gateway.yaml` to choose another settings file. Relative file paths resolve from that file's directory.

## Log in and read a record

The login response contains a bearer token valid for 15 minutes. This example keeps it out of command arguments and prints only the record and trace ID. Repeat the login after expiry.

```sh
CLIENT="$DEMO/client"
ROOT=https://127.0.0.1:8443
demo_login() {
  curl --noproxy '*' --cacert "$CLIENT/ca.crt" -fsS \
    -H 'Content-Type: application/json' --data-binary "@$CLIENT/$1.json" \
    "$ROOT/auth/login" | jq -er '.data.accessToken'
}
demo_request() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl --noproxy '*' --cacert "$CLIENT/ca.crt" -sS --header @- "$@"
}
TOKEN=$(demo_login alex)
demo_request "$ROOT/orders/42" | jq '{data,traceId:.meta.traceId}'
demo_request "$ROOT/orders/77" | jq '{status,code,traceId}'
```

Alex owns order 42 and ticket T8. Sam owns order 77 and ticket T9. Alex receives HTTP 403 for order 77. Sam has no order permission.

The tools show Alex's order as `alex-42` and ticket as `alex-T8`. Use `alex-42` or `42` with `get_order`. Use `alex-T8` or `T8` with `get_ticket`. The REST endpoints still use `/orders/42` and `/tickets/T8`. Each service checks ownership using the tenant and user ID.

## Try both Model Context Protocol (MCP) groups

In a Streamable HTTP client, trust `$CLIENT/ca.crt` and set `Authorization: Bearer <accessToken>` on every request. Give each server its own URL. The client can use `server/discover` with version `2026-07-28` or initialize with `2025-11-25`. Follow `nextCursor` until it is empty.

| URL | Alex | Sam |
| --- | --- | --- |
| `https://127.0.0.1:8443/mcp/orders` | `get_order`, `list_orders` | Empty |
| `https://127.0.0.1:8443/mcp/support` | `get_order`, `get_ticket`, `list_tickets` | `get_ticket`, `list_tickets` |

The examples below use the older protocol on a stateless connection. Each page contains at most one visible tool. Sam sees `get_ticket` first in support, then `list_tickets` with no further cursor.

```sh
demo_rpc() {
  demo_request -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -H 'MCP-Protocol-Version: 2025-11-25' --data-binary "$2" "$ROOT/mcp/$1"
}
demo_list() {
  demo_rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local","version":"1"}}}' >/dev/null
  demo_rpc "$1" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  page=$(demo_rpc "$1" '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
  while true; do
    printf '%s\n' "$page" | jq -c '.result.tools | map(.name)'
    cursor=$(printf '%s\n' "$page" | jq -r '.result.nextCursor // empty')
    [ -n "$cursor" ] || break
    page=$(demo_rpc "$1" "$(jq -cn --arg c "$cursor" '{jsonrpc:"2.0",id:3,method:"tools/list",params:{cursor:$c}}')")
  done
}
demo_list orders
demo_list support
demo_rpc support '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_orders","arguments":{}}}' | jq '.error.code'
demo_rpc orders '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_order","arguments":{"orderID":"77"}}}' | jq '.result.isError'
TOKEN=$(demo_login sam)
demo_list orders
demo_list support
demo_request "$ROOT/tickets/T9" | jq '.data'
unset TOKEN
```

The hidden tool returns a JSON-RPC error. The visible tool runs and reports `isError: true` for the unowned order. Run `go test -race -count=1 -v ./demos/integration` to check both versions, all pages, resource ownership, per-request authorization, discovery after restart and the two authentication modes with the Go MCP client. The test uses fresh ports and a local OpenID issuer.

## Scrape each process

Only the monitoring certificate has `metrics.read`. curl uses the real service name for server verification. See [the metrics guide](Observability.md) for label meanings and log searches.

```sh
demo_scrape() {
  name="$1.business.svc.cluster.local"
  curl --noproxy '*' --resolve "$name:$2:127.0.0.1" --cacert "$CLIENT/ca.crt" \
    --cert "$CLIENT/tls.crt" --key "$CLIENT/tls.key" -fsS "https://$name:$2/metrics" |
    grep '^gateway_requests_total{'
}
demo_scrape gateway 9090
demo_scrape order 9091
demo_scrape support 9092
cat "$DEMO/gateway.jsonl" "$DEMO/order.jsonl" "$DEMO/support.jsonl" > "$DEMO/access.jsonl"
```

## Stop

```sh
kill "$GATEWAY_PID" "$ORDER_PID" "$SUPPORT_PID"
wait "$GATEWAY_PID" "$ORDER_PID" "$SUPPORT_PID"
```

After reviewing the logs, delete the private temporary directory created for this run. Never copy these demo credentials to a production cluster. For Entra deployment and rollback see [the cluster guide](../deploy/kubernetes/v1/README.md).
