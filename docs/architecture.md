# Architecture

## Components

```
┌──────────────────────────────────────────────┐
│                    SIEM TOOL                  │
├─────────────┬────────────────────────────────┤
│  Wazuh      │  Suricata (IDS)                │
│  - Indexer  │  - ET Open rules               │
│  - Server   │  - eve.json → Wazuh            │
│  - Dashboard│                                │
├─────────────┴────────────────────────────────┤
│  TheHive + Cortex (optional case management) │
│  - Cassandra                                 │
│  - Elasticsearch                             │
└──────────────────────────────────────────────┘
```

## Data Flow

1. Suricata inspects network traffic on the configured interface.
2. Alerts and events are written to `/var/log/suricata/eve.json`.
3. Wazuh agent forwards `eve.json` into Wazuh for correlation and alerting.
4. Wazuh Dashboard provides unified visualization.

## File Locations

| Path | Purpose |
|------|---------|
| `/etc/siem-installer/` | Installer state |
| `/opt/case-management/` | TheHive + Cortex data |
| `/var/log/suricata/eve.json` | Suricata events |
| `/var/ossec/` | Wazuh data and config |
