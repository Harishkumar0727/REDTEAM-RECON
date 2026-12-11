# RED TEAM RECON — Future Scope

1. **Read-Only Telemetry Collectors:** Optional authorized `osquery`, Linux `systemd`/`dpkg`/`rpm`, or Windows WMI/CIM read-only collectors emitting the identical `rtr.observation.v2` ingestion contract.
2. **Live CVE / NVD / OSV Feed Sync:** Scheduled offline-cache synchronization against NVD JSON 2.0, OSV.dev, and distro security trackers (Debian Security Tracker, Ubuntu USN, Red Hat CSAF) for automatic backport resolution.
3. **PostgreSQL & Role-Based Access Control (RBAC):** Migrating SQLAlchemy engine URL to PostgreSQL with OIDC/SSO authentication and per-assessment analyst permissions.
4. **Multi-Host Network Path Modeling:** Combining passive host routing tables and optional authorized firewall rule exports to model lateral segment adjacency edges accurately.
5. **Automated Webhook / SIEM Integration:** Pushing high-priority `CorrelatedFinding` and `AssetCoverageRecord` gap alerts to Slack, Teams, Jira, or OpenSearch/Elastic SIEM.
