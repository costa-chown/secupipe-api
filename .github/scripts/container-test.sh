#!/usr/bin/env bash
# Startet das Container-Image mit einer frischen Postgres und prüft, ob die API sauber hochkommt.
#
#   .github/scripts/container-test.sh secupipe-api:local
set -euo pipefail

image=${1:?Image angeben, z. B. secupipe-api:local}
net=secupipe-test-$$
db=$net-db
api=$net-api
port=${TEST_PORT:-18090}

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    echo "--- Log der API ---"
    docker logs "$api" 2>&1 | tail -50 || true
  fi
  docker rm -f "$api" "$db" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

fail() { echo "::error::$*" >&2; exit 1; }

# läuft als nonroot und ohne Shell im Image
user=$(docker image inspect -f '{{.Config.User}}' "$image")
[ -n "$user" ] && [ "$user" != root ] && [ "$user" != 0 ] || fail "Image läuft als root (USER=$user)"
if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "Image enthält eine Shell"
fi

docker network create "$net" >/dev/null
docker run -d --name "$db" --network "$net" \
  -e POSTGRES_USER=secupipe -e POSTGRES_PASSWORD=secupipe -e POSTGRES_DB=secupipe postgres:17 >/dev/null
# Über TCP prüfen: Beim ersten Start läuft kurz ein Einrichtungs-Server, der nur am Unix-Socket lauscht und
# danach neu startet. pg_isready ohne -h meldet ihn schon als bereit, die API bekäme dann »connection refused«.
ready() { docker exec "$db" pg_isready -h 127.0.0.1 -U secupipe -d secupipe >/dev/null 2>&1; }
for _ in $(seq 1 60); do
  ready && break
  sleep 1
done
ready || fail "Postgres startet nicht"

docker run -d --name "$api" --network "$net" -p "127.0.0.1:$port:8090" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e DATABASE_URL="postgres://secupipe:secupipe@$db:5432/secupipe?sslmode=disable" \
  -e SCAN_INTERVAL=0 "$image" >/dev/null

base=http://127.0.0.1:$port
for _ in $(seq 1 30); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/healthz")" = 200 ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$api")" = true ] || fail "Container ist beendet"
  sleep 1
done

check() { # erwarteter Status, Methode, Pfad
  got=$(curl -s -o /dev/null -w '%{http_code}' -X "$2" "$base$3")
  [ "$got" = "$1" ] || fail "$2 $3: erwartet $1, erhalten $got"
  echo "ok  $2 $3 -> $got"
}
check 200 GET /healthz
check 401 GET /v1/me
check 401 GET /v1/findings
check 401 POST /v1/ci/sboms
check 404 GET /nicht-vorhanden

# Migrationen wurden angewendet
tables=$(docker exec "$db" psql -U secupipe -tAc "select count(*) from information_schema.tables where table_name in ('tenants','sboms','findings','web_sessions')")
[ "$tables" = 4 ] || fail "Migrationen fehlen ($tables von 4 Tabellen)"
echo "ok  Migrationen angewendet"
echo "Container-Test bestanden: $image (USER $user)"
