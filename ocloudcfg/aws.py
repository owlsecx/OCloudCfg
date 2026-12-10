from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .generic_value_helpers import as_list, blocks_of, dig, flat_text, is_false, is_true
from .iam_policy_normalisation import TFContext, denies_insecure_transport, normalize_statements, policy_findings
from .scalars_flow import exposure_kinds, exposure_rule, is_world, mask, plausible_secret_value, port_range, secretish_name

_PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read", "website"}


def tf_aws_s3_bucket(r: Dict[str, Any], ctx: TFContext) -> None:
    b, n = r["body"], r["name"]
    acl = b.get("acl")
    if isinstance(acl, str) and acl.lower() in _PUBLIC_ACLS:
        ctx.emit("OCC-AWS-S3-001", r, f"Canned ACL '{acl}' exposes objects", f'acl = "{acl}"')
    enc_inline = bool(blocks_of(b, "server_side_encryption_configuration"))
    enc_sep = ctx.referenced("aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket", n)
    if not (enc_inline or enc_sep):
        ctx.emit("OCC-AWS-S3-002", r, "No encryption block or SSE configuration resource found")
    if not (blocks_of(b, "logging") or ctx.referenced("aws_s3_bucket_logging", "aws_s3_bucket", n)):
        ctx.emit("OCC-AWS-S3-003", r, "No logging block / aws_s3_bucket_logging resource")
    ver = dig(b, "versioning.enabled")
    if not (is_true(ver) or ctx.referenced("aws_s3_bucket_versioning", "aws_s3_bucket", n)):
        ctx.emit("OCC-AWS-S3-004", r, "Versioning not enabled")
    if not ctx.referenced("aws_s3_bucket_public_access_block", "aws_s3_bucket", n) \
            and not ctx.by_type.get("aws_s3_account_public_access_block"):
        ctx.emit("OCC-AWS-S3-006", r, "No bucket- or account-level public access block")
    if b.get("policy") is not None:
        _tf_bucket_policy(r, ctx, b.get("policy"))


def tf_aws_s3_bucket_acl(r: Dict[str, Any], ctx: TFContext) -> None:
    acl = r["body"].get("acl")
    if isinstance(acl, str) and acl.lower() in _PUBLIC_ACLS:
        ctx.emit("OCC-AWS-S3-001", r, f"Canned ACL '{acl}' exposes objects", f'acl = "{acl}"')
    txt = flat_text(r["body"])
    if "AllUsers" in txt or "AuthenticatedUsers" in txt:
        ctx.emit("OCC-AWS-S3-001", r, "ACL grant to AllUsers/AuthenticatedUsers group", "grantee uri")


def tf_aws_s3_public_access_block(r: Dict[str, Any], ctx: TFContext) -> None:
    keys = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    off = [k for k in keys if not is_true(r["body"].get(k, False))]
    if off:
        ctx.emit("OCC-AWS-S3-005", r, f"Not enabled: {', '.join(off)}", ", ".join(f"{k}=false" for k in off))


def _tf_bucket_policy(r: Dict[str, Any], ctx: TFContext, pol: Any) -> None:
    stmts = normalize_statements(pol)
    for rule, det, ev in policy_findings(stmts, "resource"):
        ctx.emit(rule, r, det, ev)
    if stmts and not denies_insecure_transport(stmts, flat_text(pol)):
        ctx.emit("OCC-AWS-S3-008", r, "No Deny on aws:SecureTransport=false")


def tf_aws_s3_bucket_policy(r: Dict[str, Any], ctx: TFContext) -> None:
    _tf_bucket_policy(r, ctx, r["body"].get("policy"))


def _tf_sg_rule(r: Dict[str, Any], ctx: TFContext, rule: Dict[str, Any], direction: str,
                cidrs: List[Any], line: Optional[int] = None) -> None:
    world = [c for c in cidrs if is_world(c)]
    if not world:
        return
    if direction == "egress":
        lo, hi = port_range(rule.get("from_port"), rule.get("to_port"))
        if exposure_kinds(lo, hi, rule.get("protocol"))[:1] == [("all", "all ports/protocols")]:
            ctx.emit("OCC-AWS-SG-006", r, "Egress to 0.0.0.0/0 on all ports", "egress all", line=line)
        return
    lo, hi = port_range(rule.get("from_port", rule.get("from_port_range")), rule.get("to_port"))
    proto = rule.get("protocol", rule.get("ip_protocol", "tcp"))
    for kind, label in exposure_kinds(lo, hi, proto):
        rid, sev = exposure_rule("aws", kind)
        ctx.emit(rid, r, f"Ingress {label} open to {', '.join(map(str, world))}",
                 f"cidr={world[0]} ports={lo}-{hi} proto={proto}", sev, line=line)
    if not rule.get("description"):
        ctx.emit("OCC-AWS-SG-007", r, "Internet-facing rule without description", line=line)


def tf_aws_security_group(r: Dict[str, Any], ctx: TFContext) -> None:
    for direction in ("ingress", "egress"):
        for rule in blocks_of(r["body"], direction):
            cidrs = as_list(rule.get("cidr_blocks")) + as_list(rule.get("ipv6_cidr_blocks"))
            _tf_sg_rule(r, ctx, rule, direction, cidrs, rule.get("__line__") or None)


def tf_aws_security_group_rule(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    cidrs = as_list(b.get("cidr_blocks")) + as_list(b.get("ipv6_cidr_blocks"))
    _tf_sg_rule(r, ctx, b, str(b.get("type", "ingress")).lower(), cidrs)


def tf_aws_vpc_sg_ingress(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    _tf_sg_rule(r, ctx, b, "ingress", [b.get("cidr_ipv4"), b.get("cidr_ipv6")])


def tf_aws_network_acl_rule(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if is_true(b.get("egress", False)) or str(b.get("rule_action", "")).lower() != "allow":
        return
    if is_world(b.get("cidr_block")) or is_world(b.get("ipv6_cidr_block")):
        lo, hi = port_range(b.get("from_port"), b.get("to_port"))
        kinds = [k for k, _ in exposure_kinds(lo, hi, b.get("protocol"))]
        if set(kinds) & {"all", "ssh", "rdp"}:
            ctx.emit("OCC-AWS-VPC-002", r, f"NACL allows {lo}-{hi} from the internet")


def tf_aws_ebs_volume(r: Dict[str, Any], ctx: TFContext) -> None:
    if not is_true(r["body"].get("encrypted", False)) and not ctx.by_type.get("aws_ebs_encryption_by_default"):
        ctx.emit("OCC-AWS-EC2-001", r, "encrypted is not true", "encrypted = false/absent")


def tf_aws_instance(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    default_enc = bool(ctx.by_type.get("aws_ebs_encryption_by_default"))
    for key in ("root_block_device", "ebs_block_device"):
        for dev in blocks_of(b, key):
            if not is_true(dev.get("encrypted", False)) and not default_enc:
                ctx.emit("OCC-AWS-EC2-001", r, f"{key} not encrypted", line=dev.get("__line__") or None)
    if str(dig(b, "metadata_options.http_tokens", "optional")).lower() != "required" \
            and b.get("launch_template") is None:
        ctx.emit("OCC-AWS-EC2-002", r, "metadata_options.http_tokens is not 'required'")
    if is_true(b.get("associate_public_ip_address", False)):
        ctx.emit("OCC-AWS-EC2-003", r, "associate_public_ip_address = true")
    ud = b.get("user_data")
    if isinstance(ud, str) and re.search(r"(password|secret|token|aws_secret_access_key)\s*[=:]\s*\S{4,}", ud, re.I):
        ctx.emit("OCC-AWS-EC2-004", r, "Credential-like assignment inside user_data")


def tf_aws_launch_template(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if str(dig(b, "metadata_options.http_tokens", "optional")).lower() != "required":
        ctx.emit("OCC-AWS-EC2-002", r, "Launch template does not require IMDSv2")
    for bd in blocks_of(b, "block_device_mappings"):
        if not is_true(dig(bd, "ebs.encrypted", False)):
            ctx.emit("OCC-AWS-EC2-001", r, "Launch template EBS mapping not encrypted")


def tf_aws_vpc(r: Dict[str, Any], ctx: TFContext) -> None:
    if not ctx.referenced("aws_flow_log", "aws_vpc", r["name"]):
        ctx.emit("OCC-AWS-VPC-001", r, "No aws_flow_log references this VPC")


def tf_aws_db(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if is_true(b.get("publicly_accessible", False)):
        ctx.emit("OCC-AWS-RDS-001", r, "publicly_accessible = true", "publicly_accessible = true")
    if r["type"] != "aws_rds_cluster_instance" and not is_true(b.get("storage_encrypted", False)) \
            and not str(b.get("engine_mode", "")).lower() == "serverless":
        ctx.emit("OCC-AWS-RDS-002", r, "storage_encrypted is not true")
    brp = b.get("backup_retention_period")
    if brp is not None and str(brp).strip() in ("0", "0.0"):
        ctx.emit("OCC-AWS-RDS-003", r, "backup_retention_period = 0")
    if r["type"] != "aws_rds_cluster_instance" and not is_true(b.get("deletion_protection", False)):
        ctx.emit("OCC-AWS-RDS-004", r, "deletion_protection not enabled")
    pw = b.get("password", b.get("master_password"))
    if plausible_secret_value(pw):
        ctx.emit("OCC-AWS-RDS-005", r, "Literal master password", f"password = {mask(pw)}")
    if is_false(b.get("auto_minor_version_upgrade", True)):
        ctx.emit("OCC-AWS-RDS-006", r, "auto_minor_version_upgrade = false")


def tf_aws_encrypted_store(r: Dict[str, Any], ctx: TFContext) -> None:
    b, t = r["body"], r["type"]
    if t == "aws_redshift_cluster":
        if not is_true(b.get("encrypted", False)):
            ctx.emit("OCC-AWS-DATA-001", r, "Redshift cluster not encrypted")
        if is_true(b.get("publicly_accessible", False)):
            ctx.emit("OCC-AWS-DATA-002", r, "Redshift publicly_accessible = true")
    elif t in ("aws_elasticsearch_domain", "aws_opensearch_domain"):
        if not is_true(dig(b, "encrypt_at_rest.enabled", False)):
            ctx.emit("OCC-AWS-DATA-001", r, "encrypt_at_rest not enabled")
        if not b.get("vpc_options"):
            ctx.emit("OCC-AWS-DATA-002", r, "Domain not deployed in a VPC (public endpoint)")
    elif t == "aws_dynamodb_table":
        if not is_true(dig(b, "server_side_encryption.enabled", False)):
            ctx.emit("OCC-AWS-DATA-001", r, "No customer-managed SSE (AWS-owned key only)", severity="low")
    elif t == "aws_efs_file_system":
        if not is_true(b.get("encrypted", False)):
            ctx.emit("OCC-AWS-DATA-001", r, "EFS not encrypted")
    elif t in ("aws_sqs_queue", "aws_sns_topic"):
        if not b.get("kms_master_key_id") and not is_true(b.get("sqs_managed_sse_enabled", False)):
            ctx.emit("OCC-AWS-DATA-003", r, "No KMS encryption configured")


def tf_aws_iam_policy(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if r["type"] == "aws_iam_policy_document":
        stmts = normalize_statements({"statement": blocks_of(b, "statement")})
    else:
        stmts = normalize_statements(b.get("policy"))
    for rule, det, ev in policy_findings(stmts, "identity"):
        ctx.emit(rule, r, det, ev)
    if r["type"] in ("aws_iam_user_policy", "aws_iam_user_policy_attachment"):
        ctx.emit("OCC-AWS-IAM-005", r, "Policy bound directly to an IAM user")
    if r["type"].endswith("_attachment") or r["type"] == "aws_iam_policy_attachment":
        if "AdministratorAccess" in flat_text(b.get("policy_arn", "")):
            ctx.emit("OCC-AWS-IAM-006", r, "arn:aws:iam::aws:policy/AdministratorAccess attached")


def tf_aws_iam_role(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    for rule, det, ev in policy_findings(normalize_statements(b.get("assume_role_policy")), "trust"):
        ctx.emit(rule, r, det, ev)
    for ip in blocks_of(b, "inline_policy"):
        for rule, det, ev in policy_findings(normalize_statements(ip.get("policy")), "identity"):
            ctx.emit(rule, r, det, ev)
    if "AdministratorAccess" in flat_text(b.get("managed_policy_arns", "")):
        ctx.emit("OCC-AWS-IAM-006", r, "AdministratorAccess in managed_policy_arns")


def tf_aws_password_policy(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    try:
        ln = int(b.get("minimum_password_length", 0) or 0)
        reuse = int(b.get("password_reuse_prevention", 0) or 0)
    except (TypeError, ValueError):
        return
    if ln < 14 or reuse < 24:
        ctx.emit("OCC-AWS-IAM-007", r, f"min length {ln}, reuse prevention {reuse}")


def tf_aws_cloudtrail(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if not is_true(b.get("is_multi_region_trail", False)):
        ctx.emit("OCC-AWS-LOG-001", r, "is_multi_region_trail not true")
    if not is_true(b.get("enable_log_file_validation", False)):
        ctx.emit("OCC-AWS-LOG-002", r, "enable_log_file_validation not true")
    if not b.get("kms_key_id"):
        ctx.emit("OCC-AWS-LOG-003", r, "kms_key_id not set")


def tf_aws_kms_key(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if str(b.get("customer_master_key_spec", "SYMMETRIC_DEFAULT")).upper() == "SYMMETRIC_DEFAULT" \
            and not is_true(b.get("enable_key_rotation", False)):
        ctx.emit("OCC-AWS-KMS-001", r, "enable_key_rotation not true")
    if b.get("policy") is not None:
        for rule, det, ev in policy_findings(normalize_statements(b.get("policy")), "resource"):
            ctx.emit("OCC-AWS-IAM-004" if rule == "OCC-AWS-S3-007" else rule, r,
                     "KMS key policy open to any principal", ev)


def tf_aws_lb(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if r["type"] in ("aws_lb_listener", "aws_alb_listener"):
        if str(b.get("protocol", "")).upper() == "HTTP" and "redirect" not in flat_text(b.get("default_action")):
            ctx.emit("OCC-AWS-ELB-001", r, "HTTP listener without redirect to HTTPS")
    elif r["type"] in ("aws_lb", "aws_alb", "aws_elb"):
        if not is_true(dig(b, "access_logs.enabled", bool(dig(b, "access_logs.bucket")))):
            ctx.emit("OCC-AWS-LOG-004", r, "access_logs not enabled")
        for lst in blocks_of(b, "listener"):
            if str(lst.get("lb_protocol", "")).lower() == "http":
                ctx.emit("OCC-AWS-ELB-001", r, "Classic ELB HTTP listener")


def tf_aws_cloudfront(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    for key in ("default_cache_behavior", "ordered_cache_behavior"):
        for cb in blocks_of(b, key):
            if str(cb.get("viewer_protocol_policy", "")).lower() == "allow-all":
                ctx.emit("OCC-AWS-ELB-002", r, f"{key}.viewer_protocol_policy = allow-all")


def tf_aws_eks(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    vpc = (blocks_of(b, "vpc_config") or [{}])[0]
    if is_true(vpc.get("endpoint_public_access", True)):
        cidrs = as_list(vpc.get("public_access_cidrs")) or ["0.0.0.0/0"]
        if any(is_world(c) for c in cidrs):
            ctx.emit("OCC-AWS-EKS-001", r, "Public endpoint reachable from 0.0.0.0/0")
    if not b.get("enabled_cluster_log_types"):
        ctx.emit("OCC-AWS-EKS-002", r, "enabled_cluster_log_types empty")


def tf_aws_ecr(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if str(b.get("image_tag_mutability", "MUTABLE")).upper() == "MUTABLE":
        ctx.emit("OCC-AWS-ECR-001", r, "image_tag_mutability = MUTABLE")
    if not is_true(dig(b, "image_scanning_configuration.scan_on_push", False)):
        ctx.emit("OCC-AWS-ECR-002", r, "scan_on_push not enabled")


def tf_aws_lambda(r: Dict[str, Any], ctx: TFContext) -> None:
    env = dig(r["body"], "environment.variables", {})
    if isinstance(env, dict):
        for k, v in env.items():
            if secretish_name(k) and plausible_secret_value(v):
                ctx.emit("OCC-AWS-LMB-001", r, f"Env var {k} holds a literal", f"{k} = {mask(v)}")


def tf_aws_access_key(r: Dict[str, Any], ctx: TFContext) -> None:
    ctx.emit("OCC-AWS-IAM-008", r, "aws_iam_access_key creates a long-lived credential")
