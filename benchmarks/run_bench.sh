#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v wrk >/dev/null 2>&1; then
  echo "Error: wrk is required (brew install wrk)"
  exit 1
fi

echo "Building release benchmark binaries..."
cargo build --release --manifest-path Cargo.toml

TARGET_DIR="../target/release"
DURATION="${DURATION:-3s}"
THREADS="${THREADS:-4}"
CONNS="${CONNS:-64}"

declare -a FRAMEWORKS=(
  "KilatRS:${TARGET_DIR}/bench_kilat:4101"
  "Axum:${TARGET_DIR}/bench_axum:4102"
  "ActixWeb:${TARGET_DIR}/bench_actix:4103"
)
declare -a ENDPOINTS=(
  "GET /|/|none"
  "GET /json|/json|none"
  "GET /id/:id?name=|/id/123?name=kilat|none"
  "POST /json|/json|post.lua"
)

wait_for_server() {
  local port="$1"
  for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:${port}/" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "Server on port $port did not start in time"
  return 1
}

run_wrk() {
  local url="$1"
  local lua="$2"
  if [[ "$lua" == "none" ]]; then
    wrk -t"$THREADS" -c"$CONNS" -d"$DURATION" "$url"
  else
    wrk -t"$THREADS" -c"$CONNS" -d"$DURATION" -s "$lua" "$url"
  fi
}

RESULTS_FILE=$(mktemp)
trap 'rm -f "$RESULTS_FILE"' EXIT

for entry in "${FRAMEWORKS[@]}"; do
  IFS=":" read -r name bin port <<< "$entry"
  echo ""
  echo "🚀 Starting $name on port $port..."
  PORT="$port" "$bin" >/dev/null 2>&1 &
  PID=$!
  trap 'kill "$PID" >/dev/null 2>&1 || true; rm -f "$RESULTS_FILE"' EXIT

  wait_for_server "$port"
  wrk -t2 -c16 -d1s "http://127.0.0.1:${port}/" >/dev/null 2>&1

  for ep in "${ENDPOINTS[@]}"; do
    IFS="|" read -r label path lua <<< "$ep"
    out=$(run_wrk "http://127.0.0.1:${port}${path}" "$lua")
    rps=$(echo "$out" | awk '/Requests\/sec:/ {print $2}')
    lat=$(echo "$out" | awk '/Latency/ {print $2; exit}')
    printf "  %-22s -> %10s req/s  (avg latency: %s)\n" "$label" "$rps" "$lat"
    echo "$name|$label|$rps|$lat" >> "$RESULTS_FILE"
  done

  kill "$PID" >/dev/null 2>&1 || true
  wait "$PID" >/dev/null 2>&1 || true
done

echo ""
echo "📊 Summary (Requests/sec - higher is better):"
echo "========================================================================"
printf "%-24s %15s %15s %15s\n" "Endpoint" "KilatRS" "Axum" "ActixWeb"
echo "------------------------------------------------------------------------"
for ep in "${ENDPOINTS[@]}"; do
  IFS="|" read -r label _ _ <<< "$ep"
  r_kilat=$(awk -F'|' -v l="$label" '$1=="KilatRS" && $2==l {printf "%.0f req/s", $3}' "$RESULTS_FILE")
  r_axum=$(awk -F'|' -v l="$label" '$1=="Axum" && $2==l {printf "%.0f req/s", $3}' "$RESULTS_FILE")
  r_actix=$(awk -F'|' -v l="$label" '$1=="ActixWeb" && $2==l {printf "%.0f req/s", $3}' "$RESULTS_FILE")
  printf "%-24s %15s %15s %15s\n" "$label" "${r_kilat:-N/A}" "${r_axum:-N/A}" "${r_actix:-N/A}"
done
echo "========================================================================"
