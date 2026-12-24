#!/bin/sh
# Puts the chat MCP on a public HTTPS address with Tailscale Funnel:
#   ./connect.sh [port]     (443, 8443 or 10000; default 10000)
# Asks for a new passphrase, starts the server, checks it, then opens the
# address. `./connect.sh stop [port]` closes the address and stops the server.
set -eu
cd "$(dirname "$0")"
stopping=
if [ "${1:-}" = stop ]; then stopping=1; shift; fi
port=${1:-10000}
state=${CHAT_MCP_STATE_DIR:-$HOME/.birdaemon-chat-mcp}
setting() { # name, default
  node -p 'const fs = require("fs"), [file, name, other] = process.argv.slice(1);
    (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8"))[name] : null) ?? other' "$state/config.json" "$1" "$2"
}
target=http://127.0.0.1:$(setting port 8790)
fail() { echo "$1" >&2; exit 1; }

case $port in 443 | 8443 | 10000) ;; *) fail "Tailscale Funnel only offers ports 443, 8443 and 10000." ;; esac
in_use=$(tailscale serve status --json | node -e '
  const config = JSON.parse(require("fs").readFileSync(0, "utf8").trim() || "{}") ?? {};
  const [port, target] = process.argv.slice(1);
  const web = Object.entries(config.Web ?? {}).filter(([host]) => host.endsWith(`:${port}`));
  const ours = web.length > 0 && web.every(([, { Handlers = {} }]) =>
    Object.entries(Handlers).every(([path, handler]) => path === "/" && handler.Proxy === target));
  console.log(ours ? "ours" : web.length || config.TCP?.[port] ? "other" : "free");
' "$port" "$target") || fail "Could not read Tailscale's settings. Is it running and signed in?"

stop_server() {
  [ -f "$state/server.pid" ] || return 0
  pid=$(cat "$state/server.pid")
  # The number may have been reused since, so check what it is before stopping it.
  if pgrep -f server.mjs | grep -qx "$pid"; then
    kill "$pid"
    while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
  fi
  rm -f "$state/server.pid"
}

if [ "$stopping" ]; then
  if [ "$in_use" = ours ]; then tailscale funnel --https="$port" off; fi
  stop_server
  echo "The public address is closed and the server is stopped."
  exit 0
fi

[ "$in_use" != other ] || fail "Port $port already serves something else. Choose another: ./connect.sh 8443"
[ -x "$(setting labCommand lab/target/debug/chat-lab)" ] || fail "Run ./build-lab.sh first."
name=$(tailscale status --json | node -p 'JSON.parse(require("fs").readFileSync(0, "utf8")).Self.DNSName.replace(/\.$/, "")')
[ -n "$name" ] || fail "Tailscale gave no name for this computer."
if [ "$port" = 443 ]; then url=https://$name; else url=https://$name:$port; fi

node setup.mjs "$url"
stop_server
# An older server here would go on taking the old passphrase.
if curl -s --max-time 2 -o /dev/null "$target"; then fail "Something else already answers on $target. Stop it, then run this again."; fi
nohup node "$PWD/server.mjs" >>"$state/server.log" 2>&1 </dev/null &
echo $! >"$state/server.pid"
tries=0
until curl -fsS --max-time 2 "$target/.well-known/oauth-authorization-server" 2>/dev/null | grep -qF "\"issuer\":\"$url\""; do
  tries=$((tries + 1))
  [ "$tries" -lt 50 ] || fail "The server did not start. See $state/server.log"
  sleep 0.2
done
tailscale funnel --bg --https="$port" "$target"
echo
echo "Add this as a custom connector: $url/mcp"
echo "It stops when this computer restarts; run ./connect.sh again then."
