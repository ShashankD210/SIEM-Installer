#!/usr/bin/env bash
# Extract and structurally validate the Compose YAML embedded in install-siem.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
awk '/^services:$/ { copying=1 } copying { if ($0 == "EOF") exit; print }' "$ROOT/install-siem.sh" > "$tmp"
[[ -s "$tmp" ]] || { echo "Compose template was not found." >&2; exit 1; }
command -v ruby >/dev/null 2>&1 || { echo "Ruby is required for YAML validation in CI." >&2; exit 1; }
ruby - "$tmp" <<'RUBY'
require "yaml"
compose = YAML.safe_load_file(ARGV.fetch(0))
services = compose.fetch("services")
cortex_image = services.fetch("cortex").fetch("image")
thehive_image = services.fetch("thehive").fetch("image")
abort "Cortex must use the maintained pinned 3.1.8 patch" unless cortex_image == "thehiveproject/cortex:3.1.8"
abort "TheHive must use the maintained pinned 5.8.4 patch" unless thehive_image == "strangebee/thehive:5.8.4"
%w[cassandra elasticsearch cortex thehive].each do |name|
  service = services.fetch(name)
  abort "#{name} has no healthcheck" unless service.key?("healthcheck")
end
%w[cassandra elasticsearch cortex].each do |name|
  abort "thehive does not wait for #{name} health" unless services.fetch("thehive").fetch("depends_on").fetch(name).fetch("condition") == "service_healthy"
end
abort "Cortex must wait for Elasticsearch health" unless services.fetch("cortex").fetch("depends_on").fetch("elasticsearch").fetch("condition") == "service_healthy"
thehive_check = services.fetch("thehive").fetch("healthcheck").fetch("test").join(" ")
abort "TheHive check must use its unauthenticated public readiness endpoint" unless thehive_check.include?("/api/v1/status/public")
cortex_env = services.fetch("cortex").fetch("environment").join(" ")
abort "Cortex must use the internal Elasticsearch service" unless cortex_env.include?("es_uri=http://elasticsearch:9200")
cortex_check = services.fetch("cortex").fetch("healthcheck").fetch("test").join(" ")
abort "Cortex liveness probe must accept authenticated UI responses and reject server errors" unless cortex_check.include?("127.0.0.1:9001/") && cortex_check.include?("grep -Eq") && cortex_check.include?("401|403")
cortex_ports = services.fetch("cortex").fetch("ports").join(" ")
thehive_ports = services.fetch("thehive").fetch("ports").join(" ")
abort "Cortex must bind to loopback" unless cortex_ports.include?("127.0.0.1:9001")
abort "TheHive must bind to loopback" unless thehive_ports.include?("127.0.0.1:9000")
puts "Compose YAML, health endpoints, loopback bindings and dependencies validated."
RUBY
