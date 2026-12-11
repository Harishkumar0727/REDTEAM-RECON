"""Phase 3 tests: epochs, prereleases, distro backports, NVD/OSV/KEV/EPSS sync, quarantine, and outage safety."""

from datetime import datetime, timezone
import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.intelligence.version_utils import compare_versions
from app.main import app
from app.models.db_models import Advisory
from app.services.threat_intel_service import sync_threat_feed


def _make_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    initialize_database(db, target_engine=engine)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), TestingSessionLocal


def test_version_comparisons_epochs_prereleases_and_distro_suffixes():
    # Prerelease < final release
    assert compare_versions("1.2.3-rc1", "1.2.3") == -1
    assert compare_versions("1.2.3~beta2", "1.2.3") == -1
    assert compare_versions("1.2.3-alpha", "1.2.3-rc1") == -1
    # Epochs take precedence when include_epoch=True
    assert compare_versions("1:9.2p1-2+deb12u3", "9.8p1") == 1
    # Distro revisions compare accurately within same upstream core
    assert compare_versions("9.6p1-3ubuntu13.3", "9.6p1-3ubuntu13.1") == 1
    assert compare_versions("9.2p1-2+deb12u3", "9.2p1-2+deb12u2") == 1


def test_feed_sync_provenance_quarantine_outage_and_distro_backport_reevaluation():
    client, SessionLocal = _make_client()
    try:
        # 1. Ingest Ubuntu 24.04 endpoint with nginx 1.24.0 and openssh-server 9.6p1-3ubuntu13.3
        obs_payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P3-UBUNTU-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Linux)",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "identity": {
                "asset_uid": "11223344-5566-7788-99aa-bbccddeeff00",
                "agent_uid": "22334455-6677-8899-aabb-ccddeeff0011",
                "hostname": "UBU-APP-01",
                "device_type": "Server",
                "department": "IT Infrastructure",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "High",
            },
            "operating_system": {
                "family": "Linux",
                "name": "Ubuntu",
                "version": "24.04",
                "build": "6.8.0-45-generic",
                "architecture": "x86_64",
                "uptime_hours": 100,
            },
            "hardware": {
                "manufacturer": "QEMU",
                "model": "Standard PC",
                "cpu": "EPYC",
                "cpu_cores": 4,
                "ram_gb": 16,
                "storage_gb": 120,
                "chassis": "Server",
            },
            "network_interfaces": [
                {
                    "name": "eth0",
                    "ip_address": "10.60.0.12",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "52:54:00:11:22:33",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "installed_software": [
                {
                    "name": "nginx",
                    "vendor": "Ubuntu Developers",
                    "version": "1.24.0-2ubuntu7",
                    "ecosystem": "OS Package",
                    "install_path": "/var/lib/dpkg",
                },
                {
                    "name": "openssh-server",
                    "vendor": "Ubuntu Developers",
                    "version": "9.6p1-3ubuntu13.3",
                    "ecosystem": "OS Package",
                    "install_path": "/var/lib/dpkg",
                },
            ],
            "running_processes": [],
            "system_services": [],
            "local_network_observations": [],
            "security_configuration": [
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"}
            ],
            "access_policy": {
                "privilege_model": "POSIX",
                "mfa_enforced": "Unknown",
                "remote_admin_policy": "SSH key-only",
                "notes": "",
            },
            "collection_metadata": {
                "collection_status": "Complete",
                "collector_mode": "ENDPOINT_AGENT",
                "is_synthetic": False,
                "category_statuses": {
                    "operating_system": "Complete",
                    "hardware": "Complete",
                    "network_interfaces": "Complete",
                    "installed_software": "Complete",
                    "running_processes": "Empty",
                    "system_services": "Empty",
                    "security_configuration": "Complete",
                    "access_policy": "Complete",
                },
            },
        }
        r_ing = client.post("/api/v1/ingest", json=obs_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r_ing.status_code == 201

        # Before vendor patch sync, Linux OS package openssh-server is NEEDS_VERIFICATION (never confirmed vulnerable)
        vulns_before = client.get("/api/v1/vulnerabilities").json()["data"]
        ssh_before = [v for v in vulns_before if v["referenceId"] == "CVE-2024-6387"]
        assert len(ssh_before) == 1
        assert ssh_before[0]["applicabilityStatus"] == "NEEDS_VERIFICATION"

        # 2. Sync pinned NVD feed (with 1 valid CVE for nginx + 1 malformed record quarantined)
        nvd_fixture = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-7347",
                        "vulnStatus": "Analyzed",
                        "published": "2024-08-14T15:00:00Z",
                        "lastModified": "2024-08-15T10:00:00Z",
                        "descriptions": [{"lang": "en", "value": "nginx mp4 module memory over-read"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "baseSeverity": "HIGH",
                                    "cvssData": {
                                        "version": "3.1",
                                        "baseScore": 7.5,
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                                    },
                                }
                            ]
                        },
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                                "versionStartIncluding": "1.20.0",
                                                "versionEndExcluding": "1.27.1",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
                {"bad_record": "missing_cve_id"},
            ]
        }
        sync_nvd = client.post("/api/v1/threat-feeds/NVD/sync", json={"fixturePayload": nvd_fixture})
        assert sync_nvd.status_code == 200
        assert sync_nvd.json()["data"]["recordsUpserted"] == 1
        assert sync_nvd.json()["data"]["recordsQuarantined"] == 1
        assert sync_nvd.json()["data"]["assetsReevaluated"] == 1

        # 3. Sync CISA KEV + FIRST EPSS
        client.post(
            "/api/v1/threat-feeds/CISA_KEV/sync",
            json={
                "fixturePayload": {
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-7347",
                            "vulnerabilityName": "nginx over-read",
                            "shortDescription": "KEV test item",
                            "dateAdded": "2024-09-01",
                            "dueDate": "2024-09-22",
                        }
                    ]
                }
            },
        )
        client.post(
            "/api/v1/threat-feeds/FIRST_EPSS/sync",
            json={"fixturePayload": {"data": [{"cve": "CVE-2024-7347", "epss": "0.7421", "percentile": "0.96"}]}},
        )

        # Verify nginx finding now has CVSS 7.5, EPSS 0.7421, and isKev=True
        vulns_mid = client.get("/api/v1/vulnerabilities").json()["data"]
        nginx_f = [v for v in vulns_mid if v["referenceId"] == "CVE-2024-7347"]
        assert len(nginx_f) == 1
        assert nginx_f[0]["isKev"] is True
        assert abs(nginx_f[0]["epssScore"] - 0.7421) < 1e-4

        # 4. Sync VENDOR_ADVISORY marking CVE-2024-6387 Fixed in Ubuntu 24.04 >= 9.6p1-3ubuntu13.3
        #    AND verify re-evaluation resolves the false positive for openssh-server!
        client.post(
            "/api/v1/threat-feeds/VENDOR_ADVISORY/sync",
            json={
                "fixturePayload": {
                    "patches": [
                        {
                            "advisory_id": "CVE-2024-6387",
                            "distro": "ubuntu:24.04",
                            "package_name": "openssh-server",
                            "status": "Fixed",
                            "fixed_version": "9.6p1-3ubuntu13.3",
                            "advisory_ref": "USN-6859-1",
                            "notes": "Ubuntu 24.04 backport fix in 9.6p1-3ubuntu13.3.",
                        }
                    ]
                }
            },
        )
        vulns_after_vendor = client.get("/api/v1/vulnerabilities").json()["data"]
        assert not any(v["referenceId"] == "CVE-2024-6387" for v in vulns_after_vendor)

        # 5. Simulate feed outage -> marks Error but MUST NOT erase existing advisories
        with SessionLocal() as db:
            def fail_transport(_req):
                raise httpx.ConnectError("upstream offline")

            mock_http = httpx.Client(transport=httpx.MockTransport(fail_transport))
            out_res = sync_threat_feed(db, source_id="NVD", http_client=mock_http, sleep_fn=lambda _: None)
            assert out_res["status"] == "Failed"
            assert db.get(Advisory, "CVE-2024-7347") is not None

        # 6. Conditional 304 Not Modified via ETag
        with SessionLocal() as db:
            def etag_transport(req: httpx.Request) -> httpx.Response:
                if req.headers.get("If-None-Match") == '"v1-etag"':
                    return httpx.Response(304)
                return httpx.Response(200, json={"vulns": []}, headers={"ETag": '"v1-etag"'})

            mock_http = httpx.Client(transport=httpx.MockTransport(etag_transport))
            r1 = sync_threat_feed(db, source_id="OSV", http_client=mock_http)
            r2 = sync_threat_feed(db, source_id="OSV", http_client=mock_http)
            assert r1["status"] == "Succeeded"
            assert r2.get("notModified") is True

        # 7. Verify Advisory detail endpoint provenance
        adv_detail = client.get("/api/v1/advisories/CVE-2024-7347").json()["data"]
        assert adv_detail["isKev"] is True
        assert adv_detail["sourcePayloadHash"]
        assert len(adv_detail["affectedProducts"]) == 1

        # 8. Advisory withdrawal clears active finding
        nvd_withdraw = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-7347",
                        "vulnStatus": "Rejected",
                        "descriptions": [{"lang": "en", "value": "Withdrawn"}],
                    }
                }
            ]
        }
        client.post("/api/v1/threat-feeds/NVD/sync", json={"fixturePayload": nvd_withdraw})
        vulns_final = client.get("/api/v1/vulnerabilities").json()["data"]
        assert not any(v["referenceId"] == "CVE-2024-7347" for v in vulns_final)
    finally:
        app.dependency_overrides.clear()
