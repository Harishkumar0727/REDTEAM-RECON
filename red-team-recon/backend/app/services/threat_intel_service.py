"""Threat intelligence feed synchronization (NVD, OSV, CISA KEV, FIRST EPSS, Vendor trackers)."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import time
from typing import Any, Callable
import uuid

from fastapi import HTTPException
import httpx
from sqlalchemy.orm import Session

from app.intelligence.engine import run_recon_intelligence_for_asset
from app.models.db_models import (
    Advisory,
    AdvisorySource,
    AffectedProduct,
    Asset,
    FeedSyncRun,
    FixedVersion,
    SoftwareObservation,
    VendorPatchStatus,
    VersionRange,
)
from app.services.audit_service import record_audit

PARSER_VERSION = "1.0.0"


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    u = _utc(dt)
    return u.isoformat().replace("+00:00", "Z") if u else None


def _parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        return _utc(datetime.fromisoformat(val.replace("Z", "+00:00")))
    except ValueError:
        return None


def _hash_payload(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _upsert_advisory_core(
    db: Session,
    *,
    adv_id: str,
    cve_id: str | None,
    source_id: str,
    source_advisory_id: str,
    title: str,
    description: str,
    severity: str,
    cvss_version: str | None,
    cvss_score: float | None,
    cvss_vector: str | None,
    status: str,
    published_at: datetime | None,
    modified_at: datetime | None,
    reference_url: str,
    raw_payload: dict,
    now: datetime,
) -> Advisory:
    row = db.get(Advisory, adv_id)
    p_hash = _hash_payload(raw_payload)
    if row is None:
        row = Advisory(
            id=adv_id,
            cve_id=cve_id,
            source_id=source_id,
            source_advisory_id=source_advisory_id,
            title=title[:300],
            description=description,
            severity=severity.upper(),
            cvss_version=cvss_version,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            status=status,
            published_at=published_at,
            modified_at=modified_at,
            fetched_at=now,
            last_verified_at=now,
            source_payload_hash=p_hash,
            parser_version=PARSER_VERSION,
            reference_url=reference_url[:300],
            raw_payload_json=raw_payload,
        )
        db.add(row)
        db.flush()
    else:
        row.source_id = source_id
        row.source_advisory_id = source_advisory_id
        row.title = title[:300]
        row.description = description
        row.severity = severity.upper()
        row.cvss_version = cvss_version or row.cvss_version
        row.cvss_score = cvss_score if cvss_score is not None else row.cvss_score
        row.cvss_vector = cvss_vector or row.cvss_vector
        row.status = status
        row.published_at = published_at or row.published_at
        row.modified_at = modified_at or row.modified_at
        row.last_verified_at = now
        row.source_payload_hash = p_hash
        row.parser_version = PARSER_VERSION
        row.reference_url = reference_url[:300] or row.reference_url
        row.raw_payload_json = raw_payload
    return row


def _replace_products_and_ranges(
    db: Session,
    advisory_id: str,
    products_spec: list[dict],
) -> None:
    db.query(FixedVersion).filter(FixedVersion.advisory_id == advisory_id).delete()
    db.query(VersionRange).filter(VersionRange.advisory_id == advisory_id).delete()
    db.query(AffectedProduct).filter(AffectedProduct.advisory_id == advisory_id).delete()
    db.flush()

    for spec in products_spec:
        pid = f"APRD-{uuid.uuid4().hex[:12].upper()}"
        prod = AffectedProduct(
            id=pid,
            advisory_id=advisory_id,
            ecosystem=str(spec.get("ecosystem") or "OS Package")[:64],
            vendor=str(spec.get("vendor") or "Unknown")[:120],
            product=str(spec.get("product") or spec.get("package_name") or "Unknown")[:160],
            package_name=str(spec.get("package_name") or spec.get("product") or "unknown")[:160],
            purl=spec.get("purl"),
            cpe_uri=spec.get("cpe_uri"),
            aliases_json=list(spec.get("aliases") or []),
        )
        db.add(prod)
        db.flush()
        for rng in spec.get("ranges") or []:
            db.add(
                VersionRange(
                    id=f"VRNG-{uuid.uuid4().hex[:12].upper()}",
                    affected_product_id=pid,
                    advisory_id=advisory_id,
                    range_type=str(rng.get("range_type") or "ECOSYSTEM")[:32],
                    introduced=rng.get("introduced"),
                    fixed=rng.get("fixed"),
                    last_affected=rng.get("last_affected"),
                    branch_train=rng.get("branch_train"),
                )
            )
        for fx in spec.get("fixed_versions") or []:
            ver = fx["version"] if isinstance(fx, dict) else str(fx)
            train = fx.get("branch_train") if isinstance(fx, dict) else None
            note = fx.get("source_note", "") if isinstance(fx, dict) else ""
            db.add(
                FixedVersion(
                    id=f"FVER-{uuid.uuid4().hex[:12].upper()}",
                    affected_product_id=pid,
                    advisory_id=advisory_id,
                    version=str(ver)[:64],
                    branch_train=train,
                    source_note=str(note)[:240],
                )
            )
    db.flush()


def _ingest_nvd_payload(db: Session, payload: dict, now: datetime) -> tuple[int, int, int, list[str]]:
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("NVD payload missing 'vulnerabilities' list.")
    fetched = len(vulns)
    upserted = 0
    quarantined = 0
    changed_ids: list[str] = []

    for item in vulns:
        try:
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict) or not cve.get("id"):
                raise ValueError("Missing cve.id")
            cve_id = str(cve["id"]).strip()
            vuln_status = str(cve.get("vulnStatus") or "Analyzed")
            status_val = "Withdrawn" if vuln_status.lower() in ("rejected", "withdrawn") else "Active"
            descs = cve.get("descriptions") or []
            desc_text = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "") or (
                descs[0].get("value", "") if descs else ""
            )

            cvss_score: float | None = None
            cvss_ver: str | None = None
            cvss_vec: str | None = None
            severity = "MEDIUM"
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                mlist = metrics.get(key)
                if isinstance(mlist, list) and mlist:
                    cv = mlist[0].get("cvssData") or {}
                    cvss_score = float(cv["baseScore"]) if cv.get("baseScore") is not None else None
                    cvss_ver = str(cv.get("version") or "3.1")
                    cvss_vec = cv.get("vectorString")
                    severity = str(mlist[0].get("baseSeverity") or cv.get("baseSeverity") or severity).upper()
                    break

            products_spec: list[dict] = []
            for cfg in cve.get("configurations") or []:
                for node in cfg.get("nodes") or []:
                    for cpe in node.get("cpeMatch") or []:
                        if not cpe.get("vulnerable", True):
                            continue
                        crit = str(cpe.get("criteria") or "")
                        parts = crit.split(":")
                        if len(parts) < 5:
                            continue
                        vendor, prod_name = parts[3], parts[4]
                        rng = {
                            "range_type": "UPSTREAM",
                            "introduced": cpe.get("versionStartIncluding"),
                            "fixed": cpe.get("versionEndExcluding"),
                            "last_affected": cpe.get("versionEndIncluding"),
                        }
                        products_spec.append(
                            {
                                "ecosystem": "OS Package",
                                "vendor": vendor,
                                "product": prod_name,
                                "package_name": prod_name,
                                "cpe_uri": crit,
                                "aliases": [prod_name],
                                "ranges": [rng],
                                "fixed_versions": [{"version": rng["fixed"]}] if rng.get("fixed") else [],
                            }
                        )

            _upsert_advisory_core(
                db,
                adv_id=cve_id,
                cve_id=cve_id,
                source_id="NVD",
                source_advisory_id=cve_id,
                title=f"{cve_id}: {(desc_text or cve_id)[:120]}",
                description=desc_text or cve_id,
                severity=severity,
                cvss_version=cvss_ver,
                cvss_score=cvss_score,
                cvss_vector=cvss_vec,
                status=status_val,
                published_at=_parse_dt(cve.get("published")),
                modified_at=_parse_dt(cve.get("lastModified")),
                reference_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                raw_payload=item,
                now=now,
            )
            if products_spec:
                _replace_products_and_ranges(db, cve_id, products_spec)
            upserted += 1
            changed_ids.append(cve_id)
        except Exception:
            quarantined += 1
    return fetched, upserted, quarantined, changed_ids


def _ingest_osv_payload(db: Session, payload: dict, now: datetime) -> tuple[int, int, int, list[str]]:
    vulns = payload.get("vulns")
    if not isinstance(vulns, list):
        raise ValueError("OSV payload missing 'vulns' list.")
    fetched = len(vulns)
    upserted = 0
    quarantined = 0
    changed_ids: list[str] = []

    for item in vulns:
        try:
            if not isinstance(item, dict) or not item.get("id"):
                raise ValueError("Missing OSV id")
            osv_id = str(item["id"]).strip()
            aliases = [str(a) for a in (item.get("aliases") or [])]
            cve_id = next((a for a in aliases if a.upper().startswith("CVE-")), osv_id if osv_id.upper().startswith("CVE-") else None)
            adv_id = cve_id or osv_id
            status_val = "Withdrawn" if item.get("withdrawn") else "Active"

            sev = str((item.get("database_specific") or {}).get("severity") or "HIGH").upper()
            if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
                sev = "HIGH"

            products_spec: list[dict] = []
            for aff in item.get("affected") or []:
                pkg = aff.get("package") or {}
                eco = str(pkg.get("ecosystem") or "OS Package")
                pkg_name = str(pkg.get("name") or "")
                if not pkg_name:
                    continue
                ranges: list[dict] = []
                fixes: list[dict] = []
                for rng in aff.get("ranges") or []:
                    rtype = str(rng.get("type") or "ECOSYSTEM")
                    intro: str | None = None
                    fixed: str | None = None
                    last_aff: str | None = None
                    for ev in rng.get("events") or []:
                        if "introduced" in ev:
                            intro = None if ev["introduced"] == "0" else str(ev["introduced"])
                        if "fixed" in ev:
                            fixed = str(ev["fixed"])
                            fixes.append({"version": fixed, "source_note": f"OSV {osv_id}"})
                        if "last_affected" in ev:
                            last_aff = str(ev["last_affected"])
                    ranges.append({"range_type": rtype, "introduced": intro, "fixed": fixed, "last_affected": last_aff})
                products_spec.append(
                    {
                        "ecosystem": eco,
                        "vendor": eco.split(":", 1)[0],
                        "product": pkg_name,
                        "package_name": pkg_name,
                        "purl": pkg.get("purl"),
                        "aliases": [pkg_name, *aliases],
                        "ranges": ranges,
                        "fixed_versions": fixes,
                    }
                )

            _upsert_advisory_core(
                db,
                adv_id=adv_id,
                cve_id=cve_id,
                source_id="OSV",
                source_advisory_id=osv_id,
                title=str(item.get("summary") or adv_id),
                description=str(item.get("details") or item.get("summary") or adv_id),
                severity=sev,
                cvss_version=None,
                cvss_score=None,
                cvss_vector=None,
                status=status_val,
                published_at=_parse_dt(item.get("published")),
                modified_at=_parse_dt(item.get("modified")),
                reference_url=f"https://osv.dev/vulnerability/{osv_id}",
                raw_payload=item,
                now=now,
            )
            if products_spec:
                _replace_products_and_ranges(db, adv_id, products_spec)
            upserted += 1
            changed_ids.append(adv_id)
        except Exception:
            quarantined += 1
    return fetched, upserted, quarantined, changed_ids


def _ingest_kev_payload(db: Session, payload: dict, now: datetime) -> tuple[int, int, int, list[str]]:
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("CISA KEV payload missing 'vulnerabilities' list.")
    fetched = len(vulns)
    upserted = 0
    quarantined = 0
    changed_ids: list[str] = []

    for item in vulns:
        try:
            cve_id = str(item["cveID"]).strip()
            adv = db.get(Advisory, cve_id)
            if adv is None:
                adv = _upsert_advisory_core(
                    db,
                    adv_id=cve_id,
                    cve_id=cve_id,
                    source_id="CISA_KEV",
                    source_advisory_id=cve_id,
                    title=str(item.get("vulnerabilityName") or cve_id),
                    description=str(item.get("shortDescription") or cve_id),
                    severity="CRITICAL",
                    cvss_version=None,
                    cvss_score=None,
                    cvss_vector=None,
                    status="Active",
                    published_at=_parse_dt(item.get("dateAdded")),
                    modified_at=now,
                    reference_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    raw_payload=item,
                    now=now,
                )
            adv.is_kev = True
            adv.kev_due_date = str(item.get("dueDate") or "")[:32] or None
            adv.last_verified_at = now
            upserted += 1
            changed_ids.append(cve_id)
        except Exception:
            quarantined += 1
    return fetched, upserted, quarantined, changed_ids


def _ingest_epss_payload(db: Session, payload: dict, now: datetime) -> tuple[int, int, int, list[str]]:
    rows = payload.get("data")
    if not isinstance(rows, list):
        raise ValueError("FIRST EPSS payload missing 'data' list.")
    fetched = len(rows)
    upserted = 0
    quarantined = 0
    changed_ids: list[str] = []

    for item in rows:
        try:
            cve_id = str(item["cve"]).strip()
            epss_val = float(item["epss"])
            pct_val = float(item.get("percentile", 0.0))
            if not (0.0 <= epss_val <= 1.0):
                raise ValueError("EPSS out of range")
            adv = db.get(Advisory, cve_id)
            if adv is not None:
                adv.epss_score = epss_val
                adv.epss_percentile = pct_val
                adv.last_verified_at = now
                upserted += 1
                changed_ids.append(cve_id)
        except Exception:
            quarantined += 1
    return fetched, upserted, quarantined, changed_ids


def _ingest_vendor_patch_payload(db: Session, payload: dict, now: datetime) -> tuple[int, int, int, list[str]]:
    entries = payload.get("patches")
    if not isinstance(entries, list):
        raise ValueError("Vendor advisory payload missing 'patches' list.")
    fetched = len(entries)
    upserted = 0
    quarantined = 0
    changed_ids: list[str] = []

    for item in entries:
        try:
            adv_id = str(item["advisory_id"]).strip()
            distro = str(item["distro"]).strip().lower()
            pkg = str(item["package_name"]).strip().lower()
            st = str(item["status"]).strip()
            if st not in {"Fixed", "Affected", "NotAffected", "Unknown", "BackportPossible", "NeedsVerification"}:
                raise ValueError(f"Unsupported vendor patch status '{st}'")
            if db.get(Advisory, adv_id) is None:
                _upsert_advisory_core(
                    db,
                    adv_id=adv_id,
                    cve_id=adv_id if adv_id.startswith("CVE-") else None,
                    source_id="VENDOR_ADVISORY",
                    source_advisory_id=str(item.get("advisory_ref") or adv_id),
                    title=str(item.get("title") or adv_id),
                    description=str(item.get("notes") or adv_id),
                    severity=str(item.get("severity") or "HIGH"),
                    cvss_version=None,
                    cvss_score=None,
                    cvss_vector=None,
                    status="Active",
                    published_at=now,
                    modified_at=now,
                    reference_url="",
                    raw_payload=item,
                    now=now,
                )
            existing = (
                db.query(VendorPatchStatus)
                .filter(
                    VendorPatchStatus.advisory_id == adv_id,
                    VendorPatchStatus.distro == distro,
                    VendorPatchStatus.package_name == pkg,
                )
                .first()
            )
            if existing is None:
                existing = VendorPatchStatus(
                    id=f"VPS-{uuid.uuid4().hex[:12].upper()}",
                    advisory_id=adv_id,
                    distro=distro,
                    package_name=pkg,
                    status=st,
                    fixed_version=item.get("fixed_version"),
                    advisory_ref=str(item.get("advisory_ref") or ""),
                    notes=str(item.get("notes") or ""),
                    updated_at=now,
                )
                db.add(existing)
            else:
                existing.status = st
                existing.fixed_version = item.get("fixed_version")
                existing.advisory_ref = str(item.get("advisory_ref") or "")
                existing.notes = str(item.get("notes") or "")
                existing.updated_at = now
            upserted += 1
            changed_ids.append(adv_id)
        except Exception:
            quarantined += 1
    return fetched, upserted, quarantined, changed_ids


def reevaluate_assets_for_advisories(db: Session, advisory_ids: list[str]) -> int:
    """Re-evaluate current assets carrying packages associated with changed advisories."""
    if not advisory_ids:
        return 0
    prods = (
        db.query(AffectedProduct)
        .filter(AffectedProduct.advisory_id.in_(advisory_ids))
        .all()
    )
    vps = (
        db.query(VendorPatchStatus)
        .filter(VendorPatchStatus.advisory_id.in_(advisory_ids))
        .all()
    )
    pkg_names: set[str] = set()
    for p in prods:
        pkg_names.add(p.package_name.lower())
        pkg_names.add(p.product.lower())
        pkg_names.update(a.lower() for a in (p.aliases_json or []))
    for vp in vps:
        pkg_names.add(vp.package_name.lower())

    if not pkg_names:
        return 0

    candidate_asset_ids = {
        sw.asset_id
        for sw in db.query(SoftwareObservation).all()
        if sw.name.strip().lower() in pkg_names
    }
    count = 0
    for aid in candidate_asset_ids:
        asset = db.get(Asset, aid)
        if asset is not None:
            run_recon_intelligence_for_asset(db, asset)
            count += 1
    return count


def sync_threat_feed(
    db: Session,
    *,
    source_id: str,
    triggered_by: str = "Admin",
    fixture_payload: dict | None = None,
    http_client: httpx.Client | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict:
    """Synchronize an advisory source with conditional headers, retries, quarantining, and outage safety."""
    src = db.get(AdvisorySource, source_id)
    if src is None:
        raise HTTPException(status_code=404, detail=f"Advisory source '{source_id}' not found.")

    now = datetime.now(timezone.utc)
    run = FeedSyncRun(
        id=f"SYNC-{uuid.uuid4().hex[:12].upper()}",
        source_id=src.id,
        started_at=now,
        status="Running",
        triggered_by=triggered_by,
    )
    db.add(run)
    db.flush()

    payload_data: dict | None = fixture_payload
    not_modified = False

    if payload_data is None:
        headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "RED-TEAM-RECON/1.0"}
        if src.etag:
            headers["If-None-Match"] = src.etag
        if src.last_modified_header:
            headers["If-Modified-Since"] = src.last_modified_header

        owns_client = http_client is None
        client = http_client or httpx.Client(timeout=20.0)
        try:
            last_err = ""
            for attempt in range(1, 4):
                try:
                    resp = client.get(src.base_url, headers=headers)
                    if resp.status_code == 304:
                        not_modified = True
                        break
                    if resp.status_code == 429 or resp.status_code >= 500:
                        last_err = f"HTTP {resp.status_code}"
                        if attempt < 3:
                            sleep_fn(0.5 * (2 ** (attempt - 1)))
                        continue
                    resp.raise_for_status()
                    payload_data = resp.json()
                    if resp.headers.get("ETag"):
                        src.etag = resp.headers["ETag"]
                    if resp.headers.get("Last-Modified"):
                        src.last_modified_header = resp.headers["Last-Modified"]
                    break
                except (httpx.HTTPError, ValueError) as exc:
                    last_err = str(exc)
                    if attempt < 3:
                        sleep_fn(0.5 * (2 ** (attempt - 1)))
            if payload_data is None and not not_modified:
                raise RuntimeError(last_err or "Feed download failed")
        except Exception as exc:
            # Feed outage NEVER deletes existing intelligence!
            src.last_sync_at = now
            src.health_status = "Error"
            src.last_error = str(exc)[:500]
            run.status = "Failed"
            run.finished_at = datetime.now(timezone.utc)
            run.error_message = str(exc)[:500]
            record_audit(
                db,
                "THREAT_FEED_SYNC_FAILED",
                triggered_by,
                "GLOBAL",
                "Warning",
                f"Threat feed '{src.id}' sync failed ({exc}); existing advisory intelligence preserved.",
            )
            db.commit()
            return {
                "runId": run.id,
                "sourceId": src.id,
                "status": "Failed",
                "error": run.error_message,
                "recordsFetched": 0,
                "recordsUpserted": 0,
                "recordsQuarantined": 0,
                "assetsReevaluated": 0,
            }
        finally:
            if owns_client:
                client.close()

    if not_modified:
        src.last_sync_at = now
        src.last_success_at = now
        src.health_status = "Healthy"
        src.last_error = None
        run.status = "Succeeded"
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
        return {
            "runId": run.id,
            "sourceId": src.id,
            "status": "Succeeded",
            "notModified": True,
            "recordsFetched": 0,
            "recordsUpserted": 0,
            "recordsQuarantined": 0,
            "assetsReevaluated": 0,
        }

    assert payload_data is not None
    try:
        if src.id == "NVD":
            fetched, upserted, quarantined, changed = _ingest_nvd_payload(db, payload_data, now)
        elif src.id == "OSV":
            fetched, upserted, quarantined, changed = _ingest_osv_payload(db, payload_data, now)
        elif src.id == "CISA_KEV":
            fetched, upserted, quarantined, changed = _ingest_kev_payload(db, payload_data, now)
        elif src.id == "FIRST_EPSS":
            fetched, upserted, quarantined, changed = _ingest_epss_payload(db, payload_data, now)
        elif src.id == "VENDOR_ADVISORY":
            fetched, upserted, quarantined, changed = _ingest_vendor_patch_payload(db, payload_data, now)
        else:
            raise ValueError(f"Unsupported feed parser for source '{src.id}'")
    except Exception as exc:
        src.last_sync_at = now
        src.health_status = "Error"
        src.last_error = str(exc)[:500]
        run.status = "Failed"
        run.finished_at = datetime.now(timezone.utc)
        run.error_message = str(exc)[:500]
        db.commit()
        raise HTTPException(status_code=422, detail=f"Malformed feed payload for {src.id}: {exc}") from exc

    db.flush()
    reevaluated = reevaluate_assets_for_advisories(db, list(dict.fromkeys(changed)))
    src.last_sync_at = now
    src.last_success_at = now
    src.health_status = "Healthy" if quarantined == 0 else "Partial"
    src.last_error = f"{quarantined} malformed record(s) quarantined." if quarantined else None
    src.record_count = db.query(Advisory).filter(Advisory.source_id == src.id).count()

    run.status = "Succeeded" if quarantined == 0 else "Partial"
    run.finished_at = datetime.now(timezone.utc)
    run.records_fetched = fetched
    run.records_upserted = upserted
    run.records_quarantined = quarantined
    record_audit(
        db,
        "THREAT_FEED_SYNCED",
        triggered_by,
        "GLOBAL",
        "Success" if quarantined == 0 else "Warning",
        f"Synced {src.id}: fetched={fetched}, upserted={upserted}, quarantined={quarantined}, reevaluated_assets={reevaluated}.",
    )
    db.commit()
    return {
        "runId": run.id,
        "sourceId": src.id,
        "status": run.status,
        "recordsFetched": fetched,
        "recordsUpserted": upserted,
        "recordsQuarantined": quarantined,
        "assetsReevaluated": reevaluated,
    }


def list_threat_feeds_status(db: Session) -> dict:
    sources = db.query(AdvisorySource).order_by(AdvisorySource.id.asc()).all()
    now = datetime.now(timezone.utc)
    items: list[dict] = []
    for s in sources:
        last_ok = _utc(s.last_success_at)
        is_stale = (
            last_ok is None
            or (now - last_ok) > timedelta(hours=s.stale_after_hours)
        )
        effective_health = (
            "Error"
            if s.health_status == "Error"
            else "NeverSynced"
            if last_ok is None
            else "Stale"
            if is_stale
            else s.health_status
        )
        runs = (
            db.query(FeedSyncRun)
            .filter(FeedSyncRun.source_id == s.id)
            .order_by(FeedSyncRun.started_at.desc())
            .limit(5)
            .all()
        )
        items.append(
            {
                "id": s.id,
                "name": s.name,
                "baseUrl": s.base_url,
                "healthStatus": effective_health,
                "isStale": is_stale,
                "staleAfterHours": s.stale_after_hours,
                "lastSyncAt": _iso(s.last_sync_at),
                "lastSuccessAt": _iso(s.last_success_at),
                "recordCount": s.record_count,
                "lastError": s.last_error,
                "parserVersion": s.parser_version,
                "recentRuns": [
                    {
                        "id": r.id,
                        "startedAt": _iso(r.started_at),
                        "finishedAt": _iso(r.finished_at),
                        "status": r.status,
                        "recordsFetched": r.records_fetched,
                        "recordsUpserted": r.records_upserted,
                        "recordsQuarantined": r.records_quarantined,
                        "errorMessage": r.error_message,
                        "triggeredBy": r.triggered_by,
                    }
                    for r in runs
                ],
            }
        )
    total_adv = db.query(Advisory).count()
    kev_count = db.query(Advisory).filter(Advisory.is_kev.is_(True)).count()
    return {
        "sources": items,
        "totalAdvisories": total_adv,
        "kevCount": kev_count,
    }


def serialize_advisory(db: Session, adv: Advisory, include_details: bool = False) -> dict:
    data = {
        "id": adv.id,
        "cveId": adv.cve_id,
        "sourceId": adv.source_id,
        "sourceAdvisoryId": adv.source_advisory_id,
        "title": adv.title,
        "description": adv.description,
        "severity": adv.severity,
        "cvssVersion": adv.cvss_version,
        "cvssScore": adv.cvss_score,
        "cvssVector": adv.cvss_vector,
        "epssScore": adv.epss_score,
        "epssPercentile": adv.epss_percentile,
        "isKev": adv.is_kev,
        "kevDueDate": adv.kev_due_date,
        "status": adv.status,
        "publishedAt": _iso(adv.published_at),
        "modifiedAt": _iso(adv.modified_at),
        "fetchedAt": _iso(adv.fetched_at),
        "lastVerifiedAt": _iso(adv.last_verified_at),
        "sourcePayloadHash": adv.source_payload_hash,
        "parserVersion": adv.parser_version,
        "referenceUrl": adv.reference_url,
    }
    if include_details:
        prods = db.query(AffectedProduct).filter(AffectedProduct.advisory_id == adv.id).all()
        ranges = db.query(VersionRange).filter(VersionRange.advisory_id == adv.id).all()
        fixes = db.query(FixedVersion).filter(FixedVersion.advisory_id == adv.id).all()
        patches = db.query(VendorPatchStatus).filter(VendorPatchStatus.advisory_id == adv.id).all()
        data["affectedProducts"] = [
            {
                "id": p.id,
                "ecosystem": p.ecosystem,
                "vendor": p.vendor,
                "product": p.product,
                "packageName": p.package_name,
                "purl": p.purl,
                "cpeUri": p.cpe_uri,
                "aliases": p.aliases_json,
                "ranges": [
                    {
                        "rangeType": r.range_type,
                        "introduced": r.introduced,
                        "fixed": r.fixed,
                        "lastAffected": r.last_affected,
                        "branchTrain": r.branch_train,
                    }
                    for r in ranges
                    if r.affected_product_id == p.id
                ],
                "fixedVersions": [
                    {
                        "version": f.version,
                        "branchTrain": f.branch_train,
                        "sourceNote": f.source_note,
                    }
                    for f in fixes
                    if f.affected_product_id == p.id
                ],
            }
            for p in prods
        ]
        data["vendorPatchStatuses"] = [
            {
                "distro": vp.distro,
                "packageName": vp.package_name,
                "status": vp.status,
                "fixedVersion": vp.fixed_version,
                "advisoryRef": vp.advisory_ref,
                "notes": vp.notes,
                "updatedAt": _iso(vp.updated_at),
            }
            for vp in patches
        ]
    return data
