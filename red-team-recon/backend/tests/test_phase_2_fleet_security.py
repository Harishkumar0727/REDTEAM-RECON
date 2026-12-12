"""Phase 2 security tests: enrollment, Ed25519 signatures, replay, rotation, revocation, heartbeats, and limits."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

AGENT_DIR = Path(__file__).resolve().parents[2] / "agents" / "rtr-agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from rtr_agent.collectors.base import CommandOutput
from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.config import AgentConfig
from rtr_agent.crypto import generate_ed25519_keypair, sign_payload_dict
from rtr_agent.normalizer import bundle_to_v3_signed_payload

from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.models.db_models import AgentEnrollment, Assessment, AssessmentScope
from app.main import app


def _make_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_connection, _connection_record):
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    initialize_database(db, target_engine=engine)
    db.add(
        Assessment(
            id="ASM-SECOND",
            organization_id="ORG-NEXORA",
            name="Secondary Tenant Assessment",
            objective="Test cross-assessment isolation for enrolled endpoint agents.",
            status="Active",
            start_date="2026-12-11",
            end_date="2026-12-31",
            responsible_analyst="Test Admin",
            is_synthetic=False,
        )
    )
    db.flush()
    db.add(
        AssessmentScope(
            assessment_id="ASM-SECOND",
            departments_json=["IT Infrastructure"],
            segment_ids_json=["SEG-CORP-WS"],
            excluded_notes="",
            authorized_boundary="10.0.0.0/8",
        )
    )
    db.commit()
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), TestingSessionLocal


def _linux_fixture_bundle():
    files = {
        "/etc/os-release": 'NAME="Ubuntu"\nVERSION_ID="24.04"\n',
        "/proc/uptime": "1200 10\n",
        "/proc/cpuinfo": "processor\t: 0\nmodel name\t: Xeon\n",
        "/proc/meminfo": "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n",
    }

    def runner(argv: list[str], _t: float) -> CommandOutput:
        if argv[0] == "uname":
            return CommandOutput(0, "6.8.0 x86_64", "")
        if argv[0] == "dpkg-query":
            return CommandOutput(0, "curl\t8.3.0\tUbuntu\n", "")
        if argv[0] == "ip":
            return CommandOutput(0, '[{"ifname":"eth0","operstate":"UP","address":"52:54:00:aa:bb:11","addr_info":[{"family":"inet","local":"10.50.0.10","prefixlen":24}]}]', "")
        if argv[0] == "ss":
            return CommandOutput(0, "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n", "")
        if argv[0] == "systemctl":
            return CommandOutput(0, "ssh.service loaded active running OpenSSH\n", "")
        if argv[0] == "ps":
            return CommandOutput(0, "1 root Ss 0.0 1024 systemd\n", "")
        if argv[0] == "ufw":
            return CommandOutput(0, "Status: active\n", "")
        return CommandOutput(127, "", "", not_found=True)

    return LinuxCollector(runner=runner, file_reader=files.get, hostname_override="FLEET-LIN-01").collect_all()


def test_enrollment_signed_v3_replay_rotation_revocation_and_liveness():
    client, SessionLocal = _make_client()
    try:
        # 1. Issue one-time enrollment token & confirm plaintext is NOT in DB
        tok_resp = client.post(
            "/api/v1/agents/enrollment-tokens",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "ttlMinutes": 30},
        )
        assert tok_resp.status_code == 201
        tok_data = tok_resp.json()["data"]
        plaintext_token = tok_data["enrollmentToken"]
        with SessionLocal() as db:
            enr = db.get(AgentEnrollment, tok_data["enrollmentId"])
            assert enr is not None
            assert enr.token_hash != plaintext_token

        # 2. Complete enrollment with Ed25519 keypair
        priv1, pub1 = generate_ed25519_keypair()
        asset_uid = "eeeeeeee-1111-2222-3333-444444444444"
        enroll_resp = client.post(
            "/api/v1/agents/enroll",
            json={
                "enrollmentToken": plaintext_token,
                "assetUid": asset_uid,
                "hostname": "FLEET-LIN-01",
                "osFamily": "Linux",
                "osName": "Ubuntu 24.04",
                "agentVersion": "0.2.0",
                "publicKeyPem": pub1,
            },
        )
        assert enroll_resp.status_code == 201, enroll_resp.text
        enr_out = enroll_resp.json()["data"]
        agent_id = enr_out["agentId"]
        key1_id = enr_out["keyId"]

        # Token cannot be reused
        reuse_resp = client.post(
            "/api/v1/agents/enroll",
            json={
                "enrollmentToken": plaintext_token,
                "assetUid": "ffffffff-1111-2222-3333-444444444444",
                "hostname": "REUSE-HOST",
                "osFamily": "Linux",
                "osName": "Ubuntu 24.04",
                "agentVersion": "0.2.0",
                "publicKeyPem": pub1,
            },
        )
        assert reuse_resp.status_code == 401

        # 3. Signed heartbeat (must NOT set lastTelemetryAt!)
        hb_unsigned = {
            "agent_id": agent_id,
            "agent_version": "0.2.0",
            "os_name": "Ubuntu 24.04",
            "policy_version": 1,
            "collector_statuses": {"operating_system": "Complete"},
            "queue_depth": 0,
            "sent_at": datetime.now(timezone.utc).isoformat(),
            "nonce": "hb-nonce-1234567890",
        }
        hb_body = {
            **hb_unsigned,
            "integrity": {"key_id": key1_id, "signature": sign_payload_dict(priv1, hb_unsigned)},
        }
        hb_resp = client.post(f"/api/v1/agents/{agent_id}/heartbeat", json=hb_body)
        assert hb_resp.status_code == 200
        assert hb_resp.json()["data"]["liveness"] == "online"
        assert hb_resp.json()["data"]["lastHeartbeatAt"] is not None
        assert hb_resp.json()["data"]["lastTelemetryAt"] is None

        # 4. Signed v3 ingestion (without any X-Ingestion-Token!)
        cfg = AgentConfig(
            assessment_id="ASM-INTERNAL-BASELINE",
            asset_uid=asset_uid,
            enrolled_agent_id=agent_id,
            active_key_id=key1_id,
            sequence_number=0,
        )
        bundle = _linux_fixture_bundle()
        v3_payload = bundle_to_v3_signed_payload(bundle, cfg, priv1, sequence_number=1, nonce="nonce-unique-00001")
        ing1 = client.post("/api/v1/agents/ingest", json=v3_payload)
        assert ing1.status_code == 201, ing1.text
        assert ing1.json()["data"]["duplicate"] is False

        # Safe idempotent retry with exact same submission_id + payload returns duplicate=True
        ing_retry = client.post("/api/v1/agents/ingest", json=v3_payload)
        assert ing_retry.status_code == 201
        assert ing_retry.json()["data"]["duplicate"] is True

        # 5. Tampered signature rejected (401)
        tampered = json.loads(json.dumps(v3_payload))
        tampered["submission_id"] = "SUB-TAMPERED-0001"
        tampered["sequence_number"] = 2
        tampered["nonce"] = "nonce-unique-00002"
        assert client.post("/api/v1/agents/ingest", json=tampered).status_code == 401

        # 6. Replay nonce rejected (409)
        replayed = bundle_to_v3_signed_payload(bundle, cfg, priv1, sequence_number=2, nonce="nonce-unique-00001")
        assert client.post("/api/v1/agents/ingest", json=replayed).status_code == 409

        # 7. Sequence rollback rejected (409)
        rollback = bundle_to_v3_signed_payload(bundle, cfg, priv1, sequence_number=1, nonce="nonce-unique-00003")
        assert client.post("/api/v1/agents/ingest", json=rollback).status_code == 409

        # 8. Cross-assessment scope isolation rejected (403)
        cfg_other = AgentConfig(
            assessment_id="ASM-SECOND",
            asset_uid=asset_uid,
            enrolled_agent_id=agent_id,
            active_key_id=key1_id,
        )
        cross_scope = bundle_to_v3_signed_payload(bundle, cfg_other, priv1, sequence_number=2, nonce="nonce-unique-00004")
        assert client.post("/api/v1/agents/ingest", json=cross_scope).status_code == 403

        # 9. Key rotation: old key rejected (401), new key accepted (201)
        priv2, pub2 = generate_ed25519_keypair()
        rot_resp = client.post(
            f"/api/v1/agents/{agent_id}/rotate-key",
            json={"newPublicKeyPem": pub2, "actor": "Admin"},
        )
        assert rot_resp.status_code == 200
        key2_id = rot_resp.json()["data"]["keyId"]

        old_key_payload = bundle_to_v3_signed_payload(bundle, cfg, priv1, sequence_number=2, nonce="nonce-unique-00005")
        assert client.post("/api/v1/agents/ingest", json=old_key_payload).status_code == 401

        cfg.active_key_id = key2_id
        new_key_payload = bundle_to_v3_signed_payload(bundle, cfg, priv2, sequence_number=2, nonce="nonce-unique-00006")
        assert client.post("/api/v1/agents/ingest", json=new_key_payload).status_code == 201

        # 10. Revocation: immediate 403 on ingest & heartbeat; detail shows revoked
        rev_resp = client.post(
            f"/api/v1/agents/{agent_id}/revoke",
            json={"actor": "Admin", "reason": "Decommissioned host"},
        )
        assert rev_resp.status_code == 200
        after_rev = bundle_to_v3_signed_payload(bundle, cfg, priv2, sequence_number=3, nonce="nonce-unique-00007")
        assert client.post("/api/v1/agents/ingest", json=after_rev).status_code == 403
        assert client.post(f"/api/v1/agents/{agent_id}/heartbeat", json=hb_body).status_code == 403

        detail = client.get(f"/api/v1/agents/{agent_id}").json()["data"]
        assert detail["livenessStatus"] == "revoked"
        assert detail["lastTelemetryAt"] is not None

        # 11. Oversized payload rejected (> 2 MiB -> 413)
        huge_body = b'{"pad":"' + (b"A" * (2 * 1024 * 1024 + 50)) + b'"}'
        assert client.post("/api/v1/agents/ingest", content=huge_body).status_code == 413

        # 12. Expired enrollment token rejected (401)
        exp_resp = client.post(
            "/api/v1/agents/enrollment-tokens",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "ttlMinutes": 1},
        )
        exp_id = exp_resp.json()["data"]["enrollmentId"]
        exp_tok = exp_resp.json()["data"]["enrollmentToken"]
        with SessionLocal() as db:
            row = db.get(AgentEnrollment, exp_id)
            assert row is not None
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            db.commit()
        assert (
            client.post(
                "/api/v1/agents/enroll",
                json={
                    "enrollmentToken": exp_tok,
                    "assetUid": "99999999-1111-2222-3333-444444444444",
                    "hostname": "EXP-HOST",
                    "osFamily": "Linux",
                    "osName": "Ubuntu",
                    "agentVersion": "0.2.0",
                    "publicKeyPem": pub2,
                },
            ).status_code
            == 401
        )
    finally:
        app.dependency_overrides.clear()
