# Architecture

## Components and network boundaries

- **Wazuh Manager** processes agent events and rules.
- **Wazuh Indexer** stores and indexes events; its API commonly listens on HTTPS port `9200`.
- **Wazuh Dashboard** is the browser UI and commonly listens on HTTPS port `443`. Do not use the Indexer API port as the Dashboard URL.
- **Suricata** captures traffic on the explicitly selected host interface and writes EVE JSON to `/var/log/suricata/eve.json`.
- **TheHive + Cortex** are optional and run in a Docker Compose network with Cassandra and Elasticsearch. Host ports `9000` and `9001` bind to `127.0.0.1` only and use HTTP internally. Put them behind an authenticated TLS reverse proxy for remote operator access.
- **SIEM monitoring dashboard** runs as the dedicated `siem-dashboard` service account, binds to `127.0.0.1:9800`, and reads selected logs through read-only ACLs. It does not receive Docker socket access; container inventory is read from a restricted snapshot refreshed by a separate root-owned oneshot service.

## Data flow

1. Suricata inspects the configured interface.
2. Alerts and events are written to `/var/log/suricata/eve.json`.
3. The Wazuh agent reads EVE JSON and forwards events to Wazuh for correlation and alerting.
4. Wazuh Indexer stores events; Wazuh Dashboard presents them to operators.
5. The optional case-management stack receives cases/observables through its internal Docker network.
6. The local monitoring dashboard presents health, selected telemetry, and bounded log tails. It is not a replacement for the Wazuh Dashboard or a secured remote-access gateway.

## Compose startup and health

The generated Compose file selects TheHive `5.8.4`, Cortex `3.1.8`, Cassandra `4.1`, and Elasticsearch `7.17.23`, and defines health checks for all four services. TheHive 5.8.4 and Cortex 3.1.8 are selected to stay on maintained/compatible product lines; check the upstream compatibility matrix before changing them. Dependency conditions gate dependent service startup on healthy backing services. TheHive uses its public `/api/v1/status/public` endpoint. Cortex is configured with `es_uri=http://elasticsearch:9200`; its API requires authentication, so the unauthenticated HTTP probe establishes listener liveness only, not analyzer readiness. Verify application login, Cortex integration, alert ingestion, and data persistence after deployment. Production deployments should resolve the selected image tags to approved immutable digests, scan images, and rehearse upgrades. The single Elasticsearch instance is a resource-conscious lab/single-host profile; StrangeBee recommends separate Elasticsearch instances for TheHive and Cortex in production.

Elasticsearch security is disabled in the current single-host Compose configuration. Its port is not published on the host and it is intended to be reachable only by the Compose network peers. Do not publish that port or attach untrusted containers to this network. For multi-host or untrusted-container environments, enable authentication/TLS and rework the service configuration before deployment.

Cortex analyzer execution is not fully provisioned by this installer. Cortex requires a separate container-execution backend to run analyzers. The current stack deliberately does not mount the host Docker socket into Cortex because that socket grants root-equivalent control over the host. Design and review an isolated execution service or dedicated worker host before enabling analyzer execution.

## Common file locations

| Path | Purpose |
|---|---|
| `/etc/siem-installer/` | Installer state and protected credentials |
| `/opt/case-management/` | Generated Compose project and Docker volumes metadata |
| `/var/log/suricata/eve.json` | Suricata events |
| `/var/ossec/` | Wazuh data and configuration |
| `/opt/siem-dashboard/` | Root-owned dashboard application and virtual environment |
| `/run/siem-dashboard/docker-status` | Read-only container inventory snapshot |
