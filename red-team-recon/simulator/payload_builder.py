from simulator.generator import GeneratedEndpoint


def build_ingestion_payload(
    endpoint: GeneratedEndpoint,
    assessment_id: str,
) -> dict:
    """Build versioned rtr.observation.v2 JSON payload containing raw observations only."""
    return {
        "schema_version": "rtr.observation.v2",
        "submission_id": endpoint.submission_id,
        "assessment_id": assessment_id,
        "data_source": "Synthetic Agent Communication Simulator",
        "collected_at": endpoint.collected_at,
        "identity": {
            "asset_uid": endpoint.asset_uid,
            "agent_uid": endpoint.agent_uid,
            "hostname": endpoint.hostname,
            "device_type": endpoint.device_type,
            "department": endpoint.department,
            "segment_id": endpoint.segment_id,
            "business_criticality": endpoint.business_criticality,
        },
        "operating_system": endpoint.os_data,
        "hardware": endpoint.hardware_data,
        "network_interfaces": endpoint.interfaces,
        "installed_software": endpoint.software,
        "running_processes": endpoint.processes,
        "system_services": endpoint.services,
        "local_network_observations": endpoint.local_network,
        "security_configuration": endpoint.security_config,
        "access_policy": endpoint.access_policy,
        "collection_metadata": endpoint.collection_metadata,
    }
