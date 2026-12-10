from __future__ import annotations

import re
from typing import Any, Dict

from .generic_value_helpers import as_list, blocks_of, dig, flat_text, is_true
from .iam_policy_normalisation import TFContext
from .scalars_flow import exposure_kinds, exposure_rule, is_world, port_range

def tf_gcp_bucket(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if not is_true(b.get("uniform_bucket_level_access", False)):
        ctx.emit("OCC-GCP-GCS-002", r, "uniform_bucket_level_access not true")
    if not blocks_of(b, "logging"):
        ctx.emit("OCC-GCP-GCS-003", r, "No logging block")


def tf_gcp_bucket_iam(r: Dict[str, Any], ctx: TFContext) -> None:
    txt = flat_text(r["body"].get("members", r["body"].get("member", ""))) + flat_text(r["body"].get("policy_data", ""))
    for who in ("allUsers", "allAuthenticatedUsers"):
        if who in txt:
            ctx.emit("OCC-GCP-GCS-001", r, f"Member '{who}' granted access", who)


def tf_gcp_firewall(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if str(b.get("direction", "INGRESS")).upper() != "INGRESS" or is_true(b.get("disabled", False)):
        return
    if not any(is_world(c) for c in as_list(b.get("source_ranges"))):
        return
    for al in blocks_of(b, "allow"):
        proto = al.get("protocol", "tcp")
        ports = as_list(al.get("ports")) or ["*"]
        for p in ports:
            lo, hi = port_range(p)
            for kind, label in exposure_kinds(lo, hi, proto):
                rid, sev = exposure_rule("gcp", kind)
                ctx.emit(rid, r, f"Allows {label} from 0.0.0.0/0", f"{proto}:{p}", sev,
                         line=al.get("__line__") or None)


def tf_gcp_sql(r: Dict[str, Any], ctx: TFContext) -> None:
    ipc = dig(r["body"], "settings.ip_configuration") or {}
    if isinstance(ipc, list):
        ipc = ipc[0] if ipc else {}
    for net in blocks_of(ipc, "authorized_networks"):
        if is_world(net.get("value")):
            ctx.emit("OCC-GCP-SQL-001", r, "authorized_networks contains 0.0.0.0/0")
    if not (is_true(ipc.get("require_ssl", False)) or "ENCRYPTED_ONLY" in str(ipc.get("ssl_mode", ""))
            or "TRUSTED_CLIENT" in str(ipc.get("ssl_mode", ""))):
        ctx.emit("OCC-GCP-SQL-002", r, "SSL not required")
    if is_true(ipc.get("ipv4_enabled", True)):
        ctx.emit("OCC-GCP-SQL-003", r, "ipv4_enabled is true / default")


def tf_gcp_instance(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    for sa in blocks_of(b, "service_account"):
        scopes = flat_text(sa.get("scopes", ""))
        if "cloud-platform" in scopes and ("compute@developer" in flat_text(sa.get("email", "")) or not sa.get("email")):
            ctx.emit("OCC-GCP-VM-001", r, "Default compute SA with cloud-platform scope")
    md = b.get("metadata") or {}
    if isinstance(md, dict) and is_true(md.get("serial-port-enable", False)):
        ctx.emit("OCC-GCP-VM-002", r, "serial-port-enable = true")
    if is_true(b.get("can_ip_forward", False)):
        ctx.emit("OCC-GCP-VM-003", r, "can_ip_forward = true")
    if not blocks_of(b, "shielded_instance_config"):
        ctx.emit("OCC-GCP-VM-004", r, "No shielded_instance_config")


def tf_gcp_iam(r: Dict[str, Any], ctx: TFContext) -> None:
    role = str(r["body"].get("role", ""))
    if role in ("roles/owner", "roles/editor"):
        ctx.emit("OCC-GCP-IAM-001", r, f"Primitive role {role}", role)


def tf_gcp_gke(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if is_true(b.get("enable_legacy_abac", False)):
        ctx.emit("OCC-GCP-GKE-001", r, "enable_legacy_abac = true")
    if not blocks_of(b, "master_authorized_networks_config"):
        ctx.emit("OCC-GCP-GKE-002", r, "master_authorized_networks_config missing")


def tf_gcp_kms(r: Dict[str, Any], ctx: TFContext) -> None:
    rp = str(r["body"].get("rotation_period", ""))
    m = re.match(r"^(\d+)s$", rp)
    if not m or int(m.group(1)) > 7776000:
        ctx.emit("OCC-GCP-KMS-001", r, f"rotation_period = {rp or 'unset'}")
