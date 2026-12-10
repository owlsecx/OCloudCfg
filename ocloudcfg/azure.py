from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import __version__
from .ansi_colour_system import C
from .aws import tf_aws_access_key, tf_aws_cloudfront, tf_aws_cloudtrail, tf_aws_db, tf_aws_ebs_volume, tf_aws_ecr, tf_aws_eks, tf_aws_encrypted_store, tf_aws_iam_policy, tf_aws_iam_role, tf_aws_instance, tf_aws_kms_key, tf_aws_lambda, tf_aws_launch_template, tf_aws_lb, tf_aws_network_acl_rule, tf_aws_password_policy, tf_aws_s3_bucket, tf_aws_s3_bucket_acl, tf_aws_s3_bucket_policy, tf_aws_s3_public_access_block, tf_aws_security_group, tf_aws_security_group_rule, tf_aws_vpc, tf_aws_vpc_sg_ingress
from .configuration import CONFIG
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .gcp import tf_gcp_bucket, tf_gcp_bucket_iam, tf_gcp_firewall, tf_gcp_gke, tf_gcp_iam, tf_gcp_instance, tf_gcp_kms, tf_gcp_sql
from .generic_value_helpers import as_list, blocks_of, dig, flat_text, is_false, is_true
from .grammar import parse_hcl, tfjson_blocks
from .iam_policy_normalisation import TFContext, _line_for, denies_insecure_transport, normalize_statements, policy_findings
from .parser_meta import HCLBlock, LineIndex, finding
from .scalars_flow import _SECRET_NAME_EXCL, exposure_kinds, exposure_rule, is_world, mask, parse_structured, plausible_secret_value, port_range, secretish_name
from .ui_primitives import progress_bar, stamp

def _az_rule(r: Dict[str, Any], ctx: TFContext, rule: Dict[str, Any], line: Optional[int] = None) -> None:
    if str(rule.get("direction", "")).lower() != "inbound" or str(rule.get("access", "")).lower() != "allow":
        return
    srcs = as_list(rule.get("source_address_prefix")) + as_list(rule.get("source_address_prefixes"))
    if not any(is_world(s) for s in srcs):
        return
    ports = as_list(rule.get("destination_port_range")) + as_list(rule.get("destination_port_ranges"))
    for p in ports or ["*"]:
        lo, hi = port_range(p)
        for kind, label in exposure_kinds(lo, hi, rule.get("protocol", "*")):
            rid, sev = exposure_rule("azure", kind)
            ctx.emit(rid, r, f"Inbound {label} allowed from {srcs[0]}", f"port={p}", sev, line=line)


def tf_az_nsg(r: Dict[str, Any], ctx: TFContext) -> None:
    if r["type"] == "azurerm_network_security_rule":
        _az_rule(r, ctx, r["body"])
    else:
        for rule in blocks_of(r["body"], "security_rule"):
            _az_rule(r, ctx, rule, rule.get("__line__") or None)


def tf_az_storage(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    https = b.get("https_traffic_only_enabled", b.get("enable_https_traffic_only", True))
    if is_false(https):
        ctx.emit("OCC-AZ-ST-001", r, "HTTPS-only disabled")
    tls = str(b.get("min_tls_version", "TLS1_2"))
    if tls in ("TLS1_0", "TLS1_1"):
        ctx.emit("OCC-AZ-ST-002", r, f"min_tls_version = {tls}")
    if is_true(b.get("allow_nested_items_to_be_public", b.get("allow_blob_public_access", False))):
        ctx.emit("OCC-AZ-ST-003", r, "Public blob access allowed")
    if str(dig(b, "network_rules.default_action", "Allow")).lower() == "allow":
        ctx.emit("OCC-AZ-ST-005", r, "network_rules.default_action = Allow / unset")


def tf_az_container(r: Dict[str, Any], ctx: TFContext) -> None:
    t = str(r["body"].get("container_access_type", "private")).lower()
    if t in ("blob", "container"):
        ctx.emit("OCC-AZ-ST-004", r, f"container_access_type = {t}")


def tf_az_sql(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if r["type"].endswith("firewall_rule"):
        if str(b.get("start_ip_address")) == "0.0.0.0" and str(b.get("end_ip_address")) == "255.255.255.255":
            ctx.emit("OCC-AZ-SQL-001", r, "0.0.0.0 – 255.255.255.255 allowed")
        return
    if is_true(b.get("public_network_access_enabled", True)):
        ctx.emit("OCC-AZ-SQL-002", r, "public_network_access_enabled true / default")
    pw = b.get("administrator_login_password")
    if plausible_secret_value(pw):
        ctx.emit("OCC-AWS-RDS-005", r, "Literal SQL admin password", mask(pw))


def tf_az_keyvault(r: Dict[str, Any], ctx: TFContext) -> None:
    if not is_true(r["body"].get("purge_protection_enabled", False)):
        ctx.emit("OCC-AZ-KV-001", r, "purge_protection_enabled not true")


def tf_az_aks(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    rbac = b.get("role_based_access_control_enabled", dig(b, "role_based_access_control.enabled", True))
    if is_false(rbac):
        ctx.emit("OCC-AZ-AKS-001", r, "RBAC disabled")


def tf_az_vm(r: Dict[str, Any], ctx: TFContext) -> None:
    b = r["body"]
    if is_false(b.get("disable_password_authentication", True)):
        ctx.emit("OCC-AZ-VM-001", r, "disable_password_authentication = false")
    pw = b.get("admin_password")
    if plausible_secret_value(pw):
        ctx.emit("OCC-TF-002", r, "Literal admin_password on VM", mask(pw))


TF_CHECKS: Dict[str, Any] = {
    "aws_s3_bucket": tf_aws_s3_bucket,
    "aws_s3_bucket_acl": tf_aws_s3_bucket_acl,
    "aws_s3_bucket_public_access_block": tf_aws_s3_public_access_block,
    "aws_s3_account_public_access_block": tf_aws_s3_public_access_block,
    "aws_s3_bucket_policy": tf_aws_s3_bucket_policy,
    "aws_security_group": tf_aws_security_group,
    "aws_security_group_rule": tf_aws_security_group_rule,
    "aws_vpc_security_group_ingress_rule": tf_aws_vpc_sg_ingress,
    "aws_network_acl_rule": tf_aws_network_acl_rule,
    "aws_ebs_volume": tf_aws_ebs_volume,
    "aws_instance": tf_aws_instance,
    "aws_launch_template": tf_aws_launch_template,
    "aws_vpc": tf_aws_vpc,
    "aws_db_instance": tf_aws_db, "aws_rds_cluster": tf_aws_db, "aws_rds_cluster_instance": tf_aws_db,
    "aws_redshift_cluster": tf_aws_encrypted_store, "aws_elasticsearch_domain": tf_aws_encrypted_store,
    "aws_opensearch_domain": tf_aws_encrypted_store, "aws_dynamodb_table": tf_aws_encrypted_store,
    "aws_efs_file_system": tf_aws_encrypted_store, "aws_sqs_queue": tf_aws_encrypted_store,
    "aws_sns_topic": tf_aws_encrypted_store,
    "aws_iam_policy": tf_aws_iam_policy, "aws_iam_role_policy": tf_aws_iam_policy,
    "aws_iam_user_policy": tf_aws_iam_policy, "aws_iam_group_policy": tf_aws_iam_policy,
    "aws_iam_policy_document": tf_aws_iam_policy,
    "aws_iam_user_policy_attachment": tf_aws_iam_policy, "aws_iam_role_policy_attachment": tf_aws_iam_policy,
    "aws_iam_group_policy_attachment": tf_aws_iam_policy, "aws_iam_policy_attachment": tf_aws_iam_policy,
    "aws_iam_role": tf_aws_iam_role,
    "aws_iam_account_password_policy": tf_aws_password_policy,
    "aws_iam_access_key": tf_aws_access_key,
    "aws_cloudtrail": tf_aws_cloudtrail,
    "aws_kms_key": tf_aws_kms_key,
    "aws_lb": tf_aws_lb, "aws_alb": tf_aws_lb, "aws_elb": tf_aws_lb,
    "aws_lb_listener": tf_aws_lb, "aws_alb_listener": tf_aws_lb,
    "aws_cloudfront_distribution": tf_aws_cloudfront,
    "aws_eks_cluster": tf_aws_eks,
    "aws_ecr_repository": tf_aws_ecr,
    "aws_lambda_function": tf_aws_lambda,
    "google_storage_bucket": tf_gcp_bucket,
    "google_storage_bucket_iam_member": tf_gcp_bucket_iam,
    "google_storage_bucket_iam_binding": tf_gcp_bucket_iam,
    "google_storage_bucket_iam_policy": tf_gcp_bucket_iam,
    "google_storage_bucket_access_control": lambda r, c: tf_gcp_bucket_iam(
        {**r, "body": {"member": r["body"].get("entity", "")}}, c),
    "google_compute_firewall": tf_gcp_firewall,
    "google_sql_database_instance": tf_gcp_sql,
    "google_compute_instance": tf_gcp_instance,
    "google_project_iam_member": tf_gcp_iam, "google_project_iam_binding": tf_gcp_iam,
    "google_container_cluster": tf_gcp_gke,
    "google_kms_crypto_key": tf_gcp_kms,
    "azurerm_network_security_group": tf_az_nsg, "azurerm_network_security_rule": tf_az_nsg,
    "azurerm_storage_account": tf_az_storage,
    "azurerm_storage_container": tf_az_container,
    "azurerm_sql_server": tf_az_sql, "azurerm_mssql_server": tf_az_sql,
    "azurerm_sql_firewall_rule": tf_az_sql, "azurerm_mssql_firewall_rule": tf_az_sql,
    "azurerm_key_vault": tf_az_keyvault,
    "azurerm_kubernetes_cluster": tf_az_aks,
    "azurerm_linux_virtual_machine": tf_az_vm, "azurerm_virtual_machine": tf_az_vm,
}


def _tf_generic(ctx: TFContext, blocks: List[Tuple[str, str, HCLBlock]]) -> None:
    """Variables, locals, providers and backend checks."""
    for path, text, blk in blocks:
        name = blk.labels[0] if blk.labels else blk.type
        line = blk.line or _line_for(text, f'"{name}"')
        r = {"type": blk.type, "name": name, "file": path, "line": line, "body": blk.body}
        if blk.type == "variable":
            default = blk.body.get("default")
            if secretish_name(name):
                if plausible_secret_value(default):
                    ctx.emit("OCC-TF-001", r, f"variable '{name}' default is a literal secret",
                             f"default = {mask(default)}")
                if not is_true(blk.body.get("sensitive", False)):
                    ctx.emit("OCC-TF-004", r, f"variable '{name}' lacks sensitive = true")
        elif blk.type == "locals":
            for k, v in blk.body.items():
                if k.startswith("__"):
                    continue
                if secretish_name(k) and plausible_secret_value(v):
                    r2 = dict(r, name=k, line=_line_for(text, f"{k} ") or line)
                    ctx.emit("OCC-TF-002", r2, f"local '{k}' holds a literal secret", f"{k} = {mask(v)}")
        elif blk.type == "provider":
            for k in ("access_key", "secret_key", "token", "client_secret", "credentials", "password"):
                v = blk.body.get(k)
                if plausible_secret_value(v) and not str(v).endswith(".json"):
                    ctx.emit("OCC-TF-003", r, f"provider '{name}' sets {k} literally", f"{k} = {mask(v)}")
        elif blk.type == "terraform":
            for be in blocks_of(blk.body, "backend"):
                labels = be.get("__labels__") or []
                if labels and labels[0] == "s3" and not is_true(be.get("encrypt", False)):
                    ctx.emit("OCC-TF-005", dict(r, name="backend.s3"), "S3 backend encrypt not true")


def audit_terraform(files: List[Tuple[str, str]]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Audit a list of (path, text) Terraform files as one configuration."""
    ctx = TFContext()
    generic: List[Tuple[str, str, HCLBlock]] = []
    stats = {"files": 0, "resources": 0, "parse_errors": 0, "types": {}}
    for path, text in files:
        stats["files"] += 1
        blocks: List[HCLBlock] = []
        errors: List[str] = []
        if path.endswith(".json"):
            try:
                blocks = tfjson_blocks(json.loads(text))
            except ValueError as e:
                errors = [f"invalid JSON: {e}"]
        else:
            _, blocks, errors = parse_hcl(text)
        if errors:
            stats["parse_errors"] += len(errors)
            ctx.findings.append(finding("OCC-META-001", path, "parser", 0,
                                        f"{len(errors)} construct(s) skipped: {errors[0]}", "", "terraform"))
        for blk in blocks:
            if blk.type in ("resource", "data") and len(blk.labels) >= 2:
                rtype, rname = blk.labels[0], blk.labels[1]
                line = blk.line or _line_for(text, f'"{rname}"')
                ctx.add({"type": rtype, "name": rname, "file": path, "line": line,
                         "body": blk.body, "kind": blk.type})
            elif blk.type in ("variable", "locals", "provider", "terraform"):
                generic.append((path, text, blk))
    ctx.finalize()
    for r in ctx.resources:
        stats["types"][r["type"]] = stats["types"].get(r["type"], 0) + 1
        fn = TF_CHECKS.get(r["type"])
        if fn is None:
            continue
        if r["kind"] == "data" and r["type"] != "aws_iam_policy_document":
            continue
        try:
            fn(r, ctx)
        except Exception as e:  # a single odd resource must never kill the scan
            ctx.findings.append(finding("OCC-META-001", r["file"], f"{r['type']}.{r['name']}", r["line"],
                                        f"check error: {e}", "", "terraform"))
    _tf_generic(ctx, generic)
    stats["resources"] = len(ctx.resources)
    return ctx.findings, stats


def is_cfn_doc(doc: Any) -> bool:
    if not isinstance(doc, dict):
        return False
    if "AWSTemplateFormatVersion" in doc:
        return True
    res = doc.get("Resources")
    return isinstance(res, dict) and any(isinstance(v, dict) and str(v.get("Type", "")).startswith(("AWS::", "Custom::"))
                                         for v in res.values())


def _cfn_bool(v: Any, default: bool = False) -> bool:
    if v is None:
        return default
    if isinstance(v, dict):          # intrinsic → cannot resolve statically
        return default
    return is_true(v)


def audit_cfn_doc(doc: Dict[str, Any], path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    resources = doc.get("Resources") if isinstance(doc.get("Resources"), dict) else {}
    lines = getattr(resources, "lines", {})

    def emit(rule: str, lid: str, rtype: str, detail: str = "", evidence: str = "",
             sev: Optional[str] = None) -> None:
        ln = lines.get(lid) or _line_for(text, f"{lid}:", f'"{lid}"')
        out.append(finding(rule, path, f"{rtype}/{lid}", ln, detail, evidence, "cloudformation", sev))

    # Parameters with secret defaults
    params = doc.get("Parameters") if isinstance(doc.get("Parameters"), dict) else {}
    for pname, p in params.items():
        if not isinstance(p, dict) or not secretish_name(pname):
            continue
        noecho = _cfn_bool(p.get("NoEcho"))
        if plausible_secret_value(p.get("Default")) or not noecho:
            ln = getattr(params, "lines", {}).get(pname) or _line_for(text, f"{pname}:", f'"{pname}"')
            det = "Default holds a literal secret" if p.get("Default") else "NoEcho is not true"
            out.append(finding("OCC-CFN-001", path, f"Parameter/{pname}", ln, det,
                               mask(p.get("Default", "")), "cloudformation"))

    bucket_policy_targets = set()
    for lid, res in resources.items():
        if isinstance(res, dict) and res.get("Type") == "AWS::S3::BucketPolicy":
            bucket_policy_targets.add(flat_text(res.get("Properties", {}).get("Bucket")))

    for lid, res in resources.items():
        if not isinstance(res, dict):
            continue
        t = str(res.get("Type", ""))
        pr = res.get("Properties") if isinstance(res.get("Properties"), dict) else {}
        try:
            if t == "AWS::S3::Bucket":
                acl = str(pr.get("AccessControl", ""))
                if acl in ("PublicRead", "PublicReadWrite", "AuthenticatedRead"):
                    emit("OCC-AWS-S3-001", lid, t, f"AccessControl: {acl}", acl)
                if not pr.get("BucketEncryption"):
                    emit("OCC-AWS-S3-002", lid, t, "No BucketEncryption")
                if not pr.get("LoggingConfiguration"):
                    emit("OCC-AWS-S3-003", lid, t, "No LoggingConfiguration")
                if str(dig(pr, "VersioningConfiguration.Status", "")) != "Enabled":
                    emit("OCC-AWS-S3-004", lid, t, "Versioning not Enabled")
                pab = pr.get("PublicAccessBlockConfiguration")
                if not isinstance(pab, dict):
                    emit("OCC-AWS-S3-006", lid, t, "No PublicAccessBlockConfiguration")
                else:
                    off = [k for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls",
                                       "RestrictPublicBuckets") if not _cfn_bool(pab.get(k))]
                    if off:
                        emit("OCC-AWS-S3-005", lid, t, f"Not enabled: {', '.join(off)}")
            elif t == "AWS::S3::BucketPolicy":
                stmts = normalize_statements(pr.get("PolicyDocument"))
                for rule, det, ev in policy_findings(stmts, "resource"):
                    emit(rule, lid, t, det, ev)
                if stmts and not denies_insecure_transport(stmts, flat_text(pr.get("PolicyDocument"))):
                    emit("OCC-AWS-S3-008", lid, t, "No Deny on aws:SecureTransport=false")
            elif t in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"):
                rules: List[Tuple[str, Dict[str, Any]]] = []
                if t == "AWS::EC2::SecurityGroup":
                    rules += [("ingress", x) for x in as_list(pr.get("SecurityGroupIngress")) if isinstance(x, dict)]
                    rules += [("egress", x) for x in as_list(pr.get("SecurityGroupEgress")) if isinstance(x, dict)]
                else:
                    rules.append(("ingress" if t.endswith("Ingress") else "egress", pr))
                for direction, rl in rules:
                    cidrs = [rl.get("CidrIp"), rl.get("CidrIpv6")]
                    world = [c for c in cidrs if is_world(c)]
                    if not world:
                        continue
                    lo, hi = port_range(rl.get("FromPort"), rl.get("ToPort"))
                    proto = rl.get("IpProtocol", "tcp")
                    if direction == "egress":
                        if str(proto) == "-1":
                            emit("OCC-AWS-SG-006", lid, t, "Egress all to 0.0.0.0/0")
                        continue
                    for kind, label in exposure_kinds(lo, hi, proto):
                        rid, sev = exposure_rule("aws", kind)
                        emit(rid, lid, t, f"Ingress {label} open to {world[0]}",
                             f"CidrIp={world[0]} {lo}-{hi}/{proto}", sev)
                    if not rl.get("Description"):
                        emit("OCC-AWS-SG-007", lid, t, "Internet-facing rule without Description")
            elif t == "AWS::EC2::Volume":
                if not _cfn_bool(pr.get("Encrypted")):
                    emit("OCC-AWS-EC2-001", lid, t, "Encrypted is not true")
            elif t == "AWS::EC2::Instance":
                for bdm in as_list(pr.get("BlockDeviceMappings")):
                    if isinstance(bdm, dict) and isinstance(bdm.get("Ebs"), dict) \
                            and not _cfn_bool(bdm["Ebs"].get("Encrypted")):
                        emit("OCC-AWS-EC2-001", lid, t, f"{bdm.get('DeviceName', 'device')} not encrypted")
                for ni in as_list(pr.get("NetworkInterfaces")):
                    if isinstance(ni, dict) and _cfn_bool(ni.get("AssociatePublicIpAddress")):
                        emit("OCC-AWS-EC2-003", lid, t, "AssociatePublicIpAddress: true")
            elif t == "AWS::EC2::LaunchTemplate":
                if str(dig(pr, "LaunchTemplateData.MetadataOptions.HttpTokens", "optional")) != "required":
                    emit("OCC-AWS-EC2-002", lid, t, "HttpTokens not required")
            elif t in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
                if _cfn_bool(pr.get("PubliclyAccessible")):
                    emit("OCC-AWS-RDS-001", lid, t, "PubliclyAccessible: true", "PubliclyAccessible: true")
                if not _cfn_bool(pr.get("StorageEncrypted")) and not pr.get("DBClusterIdentifier"):
                    emit("OCC-AWS-RDS-002", lid, t, "StorageEncrypted is not true")
                if str(pr.get("BackupRetentionPeriod", "")) == "0":
                    emit("OCC-AWS-RDS-003", lid, t, "BackupRetentionPeriod: 0")
                if not _cfn_bool(pr.get("DeletionProtection")):
                    emit("OCC-AWS-RDS-004", lid, t, "DeletionProtection not true")
                pw = pr.get("MasterUserPassword")
                if plausible_secret_value(pw):
                    emit("OCC-AWS-RDS-005", lid, t, "Literal MasterUserPassword", mask(pw))
            elif t in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role",
                       "AWS::IAM::User", "AWS::IAM::Group"):
                docs = [pr.get("PolicyDocument")] if pr.get("PolicyDocument") else []
                docs += [p.get("PolicyDocument") for p in as_list(pr.get("Policies")) if isinstance(p, dict)]
                for d in docs:
                    for rule, det, ev in policy_findings(normalize_statements(d), "identity"):
                        emit(rule, lid, t, det, ev)
                if t == "AWS::IAM::Role":
                    for rule, det, ev in policy_findings(normalize_statements(pr.get("AssumeRolePolicyDocument")), "trust"):
                        emit(rule, lid, t, det, ev)
                if t == "AWS::IAM::User" and (pr.get("Policies") or pr.get("ManagedPolicyArns")):
                    emit("OCC-AWS-IAM-005", lid, t, "Policies attached directly to user")
                if "AdministratorAccess" in flat_text(pr.get("ManagedPolicyArns", "")):
                    emit("OCC-AWS-IAM-006", lid, t, "AdministratorAccess attached")
            elif t == "AWS::IAM::AccessKey":
                emit("OCC-AWS-IAM-008", lid, t, "Long-lived access key")
            elif t == "AWS::CloudTrail::Trail":
                if not _cfn_bool(pr.get("IsMultiRegionTrail")):
                    emit("OCC-AWS-LOG-001", lid, t, "IsMultiRegionTrail not true")
                if not _cfn_bool(pr.get("EnableLogFileValidation")):
                    emit("OCC-AWS-LOG-002", lid, t, "EnableLogFileValidation not true")
                if not pr.get("KMSKeyId"):
                    emit("OCC-AWS-LOG-003", lid, t, "KMSKeyId not set")
            elif t == "AWS::KMS::Key":
                if str(pr.get("KeySpec", "SYMMETRIC_DEFAULT")) == "SYMMETRIC_DEFAULT" and not _cfn_bool(pr.get("EnableKeyRotation")):
                    emit("OCC-AWS-KMS-001", lid, t, "EnableKeyRotation not true")
            elif t == "AWS::ElasticLoadBalancingV2::Listener":
                if str(pr.get("Protocol", "")).upper() == "HTTP" and "redirect" not in flat_text(pr.get("DefaultActions")).lower():
                    emit("OCC-AWS-ELB-001", lid, t, "HTTP listener without redirect")
            elif t == "AWS::CloudFront::Distribution":
                if "allow-all" in flat_text(dig(pr, "DistributionConfig", {})):
                    emit("OCC-AWS-ELB-002", lid, t, "ViewerProtocolPolicy allow-all")
            elif t == "AWS::EKS::Cluster":
                vpc = pr.get("ResourcesVpcConfig") or {}
                if isinstance(vpc, dict) and _cfn_bool(vpc.get("EndpointPublicAccess"), True):
                    cidrs = as_list(vpc.get("PublicAccessCidrs")) or ["0.0.0.0/0"]
                    if any(is_world(c) for c in cidrs):
                        emit("OCC-AWS-EKS-001", lid, t, "Public endpoint open to 0.0.0.0/0")
            elif t == "AWS::Lambda::Function":
                env = dig(pr, "Environment.Variables", {})
                if isinstance(env, dict):
                    for k, v in env.items():
                        if secretish_name(k) and plausible_secret_value(v):
                            emit("OCC-AWS-LMB-001", lid, t, f"Env var {k} holds a literal", f"{k}={mask(v)}")
            elif t in ("AWS::SQS::Queue", "AWS::SNS::Topic"):
                if not pr.get("KmsMasterKeyId") and not _cfn_bool(pr.get("SqsManagedSseEnabled")):
                    emit("OCC-AWS-DATA-003", lid, t, "No KMS encryption")
            elif t in ("AWS::Redshift::Cluster",):
                if not _cfn_bool(pr.get("Encrypted")):
                    emit("OCC-AWS-DATA-001", lid, t, "Encrypted not true")
                if _cfn_bool(pr.get("PubliclyAccessible")):
                    emit("OCC-AWS-DATA-002", lid, t, "PubliclyAccessible: true")
            elif t in ("AWS::EFS::FileSystem",):
                if not _cfn_bool(pr.get("Encrypted")):
                    emit("OCC-AWS-DATA-001", lid, t, "Encrypted not true")
            elif t == "AWS::ECR::Repository":
                if str(pr.get("ImageTagMutability", "MUTABLE")) == "MUTABLE":
                    emit("OCC-AWS-ECR-001", lid, t, "ImageTagMutability MUTABLE")
                if not _cfn_bool(dig(pr, "ImageScanningConfiguration.ScanOnPush")):
                    emit("OCC-AWS-ECR-002", lid, t, "ScanOnPush not true")
            elif t == "AWS::EC2::VPC":
                if not any(isinstance(r2, dict) and r2.get("Type") == "AWS::EC2::FlowLog"
                           for r2 in resources.values()):
                    emit("OCC-AWS-VPC-001", lid, t, "No AWS::EC2::FlowLog in template")
        except Exception as e:
            emit("OCC-META-001", lid, t, f"check error: {e}")
    return out


_WORKLOAD_PATHS: Dict[str, str] = {
    "Pod": "spec", "Deployment": "spec.template.spec", "StatefulSet": "spec.template.spec",
    "DaemonSet": "spec.template.spec", "ReplicaSet": "spec.template.spec",
    "ReplicationController": "spec.template.spec", "Job": "spec.template.spec",
    "CronJob": "spec.jobTemplate.spec.template.spec", "PodTemplate": "template.spec",
}


_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
                   "NET_RAW", "SYS_RAWIO", "BPF", "PERFMON", "SYS_BOOT", "MAC_ADMIN"}


_SENSITIVE_HOSTPATHS = ("/", "/etc", "/proc", "/sys", "/root", "/var/run/docker.sock",
                        "/run/containerd/containerd.sock", "/var/lib/kubelet", "/var/run/crio/crio.sock",
                        "/boot", "/dev", "/var/lib/docker", "/home")


def is_k8s_doc(doc: Any) -> bool:
    return isinstance(doc, dict) and "apiVersion" in doc and "kind" in doc


def k8s_docs(doc: Any) -> List[Dict[str, Any]]:
    """Expand `kind: List` wrappers."""
    if is_k8s_doc(doc) and str(doc.get("kind")).endswith("List") and isinstance(doc.get("items"), list):
        return [d for d in doc["items"] if is_k8s_doc(d)]
    return [doc] if is_k8s_doc(doc) else []


def _image_tag_bad(image: str) -> bool:
    if not image or "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def audit_k8s_doc(doc: Dict[str, Any], path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    kind = str(doc.get("kind", ""))
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name = str(meta.get("name", "?"))
    ns = meta.get("namespace")
    rname = f"{kind}/{name}"
    base_line = getattr(doc, "line", 0) or _line_for(text, f"name: {name}")

    def emit(rule: str, detail: str = "", evidence: str = "", sev: Optional[str] = None, ln: int = 0) -> None:
        out.append(finding(rule, path, rname, ln or base_line, detail, evidence, "kubernetes", sev))

    if kind in ("Role", "ClusterRole"):
        for rule in as_list(doc.get("rules")):
            if not isinstance(rule, dict):
                continue
            verbs = [str(v) for v in as_list(rule.get("verbs"))]
            res = [str(v) for v in as_list(rule.get("resources"))]
            if "*" in verbs and "*" in res:
                emit("OCC-K8S-021", "verbs: ['*'] on resources: ['*']", "rules[*]")
            elif "secrets" in res and set(verbs) & {"get", "list", "watch", "*"}:
                emit("OCC-K8S-023", f"verbs {verbs} on secrets")
        return out
    if kind in ("RoleBinding", "ClusterRoleBinding"):
        if str(dig(doc, "roleRef.name", "")) == "cluster-admin":
            subj = ", ".join(str(s.get("name")) for s in as_list(doc.get("subjects")) if isinstance(s, dict))
            emit("OCC-K8S-022", f"cluster-admin bound to {subj or '?'}")
        return out
    if kind == "Secret":
        if doc.get("data") or doc.get("stringData"):
            keys = list((doc.get("data") or {}).keys()) + list((doc.get("stringData") or {}).keys())
            emit("OCC-K8S-025", f"Secret carries keys: {', '.join(map(str, keys[:6]))}")
        return out
    if kind == "Service":
        st = str(dig(doc, "spec.type", "ClusterIP"))
        if st in ("NodePort", "LoadBalancer") and not dig(doc, "spec.loadBalancerSourceRanges"):
            emit("OCC-K8S-026", f"type: {st}")
        return out
    spec_path = _WORKLOAD_PATHS.get(kind)
    if not spec_path:
        return out
    spec = dig(doc, spec_path)
    if not isinstance(spec, dict):
        return out
    if ns in (None, "", "default") and kind != "PodTemplate":
        emit("OCC-K8S-024", f"namespace: {ns or '(unset → default)'}")
    for key, rule in (("hostNetwork", "OCC-K8S-002"), ("hostPID", "OCC-K8S-003"), ("hostIPC", "OCC-K8S-004")):
        if is_true(spec.get(key, False)):
            emit(rule, f"{key}: true", f"{key}: true", ln=getattr(spec, "lines", {}).get(key, 0))
    if not is_false(spec.get("automountServiceAccountToken", True)):
        emit("OCC-K8S-013", "automountServiceAccountToken not false")
    sa = spec.get("serviceAccountName") or spec.get("serviceAccount")
    if not sa or sa == "default":
        emit("OCC-K8S-014", f"serviceAccountName: {sa or '(unset → default)'}")
    for vol in as_list(spec.get("volumes")):
        if isinstance(vol, dict) and isinstance(vol.get("hostPath"), dict):
            hp = str(vol["hostPath"].get("path", ""))
            norm = hp.rstrip("/") or "/"
            if any(norm == s or (s != "/" and norm.startswith(s + "/")) for s in _SENSITIVE_HOSTPATHS) \
                    or norm.endswith(".sock"):
                emit("OCC-K8S-012", f"hostPath {hp} (volume {vol.get('name')})", hp)
            else:
                emit("OCC-K8S-011", f"hostPath {hp} (volume {vol.get('name')})", hp)
    psc = spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {}
    pod_nonroot = is_true(psc.get("runAsNonRoot", False))
    pod_uid = psc.get("runAsUser")
    pod_seccomp = dig(psc, "seccompProfile.type")
    for sysctl in as_list(psc.get("sysctls")):
        if isinstance(sysctl, dict) and str(sysctl.get("name", "")).startswith(("kernel.", "vm.", "net.core")):
            emit("OCC-K8S-027", f"unsafe sysctl {sysctl.get('name')}")
    containers: List[Tuple[str, Dict[str, Any]]] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in as_list(spec.get(key)):
            if isinstance(c, dict):
                containers.append((key, c))
    for key, c in containers:
        cname = str(c.get("name", "?"))
        cl = getattr(c, "line", 0) or base_line

        def cemit(rule: str, detail: str, ev: str = "", sev: Optional[str] = None) -> None:
            emit(rule, f"[{cname}] {detail}", ev, sev, cl)

        sc = c.get("securityContext")
        if not isinstance(sc, dict):
            cemit("OCC-K8S-007", "securityContext missing")
            sc = {}
        if is_true(sc.get("privileged", False)):
            cemit("OCC-K8S-001", "privileged: true", "privileged: true")
        if not is_false(sc.get("allowPrivilegeEscalation", True)):
            cemit("OCC-K8S-008", "allowPrivilegeEscalation not false")
        uid = sc.get("runAsUser", pod_uid)
        if uid is not None and str(uid).strip() == "0":
            cemit("OCC-K8S-005", "runAsUser: 0", "runAsUser: 0")
        elif not (is_true(sc.get("runAsNonRoot", pod_nonroot)) or (uid is not None and str(uid) not in ("0", ""))):
            cemit("OCC-K8S-006", "runAsNonRoot not true and no non-zero runAsUser")
        if is_false(sc.get("runAsNonRoot", True)):
            cemit("OCC-K8S-005", "runAsNonRoot: false (explicitly allows root)", "runAsNonRoot: false")
        if not is_true(sc.get("readOnlyRootFilesystem", False)):
            cemit("OCC-K8S-018", "readOnlyRootFilesystem not true")
        caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
        added = {str(x).upper().replace("CAP_", "") for x in as_list(caps.get("add"))}
        bad = sorted(added & _DANGEROUS_CAPS)
        if bad:
            cemit("OCC-K8S-009", f"capabilities.add: {bad}", ",".join(bad))
        if "ALL" not in {str(x).upper() for x in as_list(caps.get("drop"))}:
            cemit("OCC-K8S-010", "capabilities.drop lacks ALL")
        if not (dig(sc, "seccompProfile.type") or pod_seccomp):
            cemit("OCC-K8S-019", "seccompProfile not set")
        if str(sc.get("procMount", "Default")) != "Default":
            cemit("OCC-K8S-027", f"procMount: {sc.get('procMount')}")
        lim = dig(c, "resources.limits")
        if not (isinstance(lim, dict) and lim.get("cpu") and lim.get("memory")):
            cemit("OCC-K8S-015", "resources.limits.cpu/memory missing")
        img = str(c.get("image", ""))
        if _image_tag_bad(img):
            cemit("OCC-K8S-016", f"image: {img or '(none)'}", img)
        for env in as_list(c.get("env")):
            if isinstance(env, dict) and secretish_name(str(env.get("name", ""))) \
                    and "value" in env and plausible_secret_value(env.get("value")):
                cemit("OCC-K8S-017", f"env {env.get('name')} has literal value", mask(env.get("value")))
        for port in as_list(c.get("ports")):
            if isinstance(port, dict) and port.get("hostPort"):
                cemit("OCC-K8S-020", f"hostPort {port.get('hostPort')}")
    return out


def audit_dockerfile(path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    joined = re.sub(r"\\\n", " ", text)
    user_seen: Optional[str] = None
    stage_names: set = set()
    for ln_no, raw in enumerate(joined.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        ins = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        def emit(rule: str, detail: str, ev: str = "") -> None:
            out.append(finding(rule, path, "Dockerfile", ln_no, detail, ev or line[:120], "dockerfile"))

        if ins == "FROM":
            toks = [t for t in arg.split() if not t.startswith("--")]
            img = toks[0] if toks else ""
            if len(toks) >= 3 and toks[1].lower() == "as":
                stage_names.add(toks[2].lower())
            if img.lower() not in stage_names and img.lower() != "scratch" and _image_tag_bad(img):
                emit("OCC-DKR-001", f"FROM {img}")
            user_seen = None
        elif ins == "USER":
            user_seen = arg.strip()
        elif ins in ("ENV", "ARG"):
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*[= ]\s*(\"[^\"]*\"|'[^']*'|\S+)", arg):
                k, v = m.group(1), m.group(2).strip("\"'")
                if secretish_name(k) and plausible_secret_value(v):
                    emit("OCC-DKR-003", f"{ins} {k} holds a literal", f"{k}={mask(v)}")
        elif ins == "RUN":
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", arg):
                emit("OCC-DKR-004", "curl/wget piped into a shell")
        elif ins == "ADD":
            if re.search(r"https?://", arg):
                emit("OCC-DKR-005", "ADD fetches a remote URL")
        elif ins == "EXPOSE":
            if re.search(r"\b22(/tcp)?\b", arg):
                emit("OCC-DKR-006", "EXPOSE 22")
    if text.strip() and (user_seen is None or user_seen.split(":")[0] in ("root", "0")):
        out.append(finding("OCC-DKR-002", path, "Dockerfile", 0,
                           "Final stage has no non-root USER", user_seen or "(none)", "dockerfile"))
    return out


SECRET_PATTERNS: List[Tuple[str, str, "re.Pattern[str]"]] = [
    ("OCC-SEC-001", "AWS access key ID", re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16})\b")),
    ("OCC-SEC-002", "AWS secret access key",
     re.compile(r"(?i)aws.{0,20}(?:secret|private).{0,20}[=:]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?")),
    ("OCC-SEC-003", "private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----")),
    ("OCC-SEC-004", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("OCC-SEC-004", "Slack token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("OCC-SEC-004", "Stripe live key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b")),
    ("OCC-SEC-004", "Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("OCC-SEC-004", "GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("OCC-SEC-004", "SendGrid key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b")),
    ("OCC-SEC-004", "HashiCorp Vault/TFC token", re.compile(r"\b(hvs\.[A-Za-z0-9_\-]{24,}|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{60,})\b")),
    ("OCC-SEC-006", "GCP service-account key", re.compile(r"\"type\"\s*:\s*\"service_account\"[\s\S]{0,400}\"private_key\"")),
    ("OCC-SEC-007", "Azure storage connection string",
     re.compile(r"(?i)(DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,})")),
    ("OCC-SEC-008", "JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
]


_ASSIGN_RE = re.compile(
    r"""(?ix)(?P<key>[A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)[A-Za-z0-9_.\-]*)
        ["']?\s*(?:=|:)\s*(?P<q>["'])(?P<val>[^"'\n]{4,})(?P=q)""")


def scan_secrets(path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: set = set()
    idx = LineIndex(text)
    for rule, label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            ln = idx.line(m.start())
            key = (rule, ln)
            if key in seen:
                continue
            seen.add(key)
            val = m.group(1) if m.groups() and m.group(1) else m.group(0)
            out.append(finding(rule, path, label, ln, f"{label} detected", mask(val), "secrets"))
    for m in _ASSIGN_RE.finditer(text):
        k, v = m.group("key"), m.group("val")
        if _SECRET_NAME_EXCL.search(k) or not plausible_secret_value(v) or re.match(r"^(var|local)\.", v):
            continue
        ln = idx.line(m.start())
        if any(s[1] == ln for s in seen):
            continue
        seen.add(("OCC-SEC-005", ln))
        out.append(finding("OCC-SEC-005", path, k, ln, f"'{k}' assigned a literal value", f"{k} = {mask(v)}", "secrets"))
    return out


SCANNERS = ("tf", "cfn", "k8s", "docker", "secrets")


_IAC_EXT = (".tf", ".tf.json", ".yaml", ".yml", ".json", ".template", ".tfvars", ".hcl")


_IGNORE_DIRECTIVE = re.compile(r"ocloudcfg:ignore(?:=([A-Za-z0-9_,\-\*]+))?", re.I)


def classify_file(p: Path, text: Optional[str] = None) -> str:
    """Return 'tf' | 'cfn' | 'k8s' | 'docker' | 'struct' | 'other'."""
    name = p.name.lower()
    if name.endswith(".tf") or name.endswith(".tf.json"):
        return "tf"
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile") \
            or name == "containerfile":
        return "docker"
    if name.endswith((".yaml", ".yml", ".json", ".template")):
        head = (text or "")[:20000]
        if re.search(r"AWSTemplateFormatVersion|[\"']?Type[\"']?\s*:\s*[\"']?AWS::", head):
            return "cfn"
        if re.search(r"(?m)^\s*[\"']?apiVersion[\"']?\s*:", head) and re.search(r"(?m)^\s*[\"']?kind[\"']?\s*:", head):
            return "k8s"
        return "struct"
    if name.endswith((".tfvars", ".hcl", ".env", ".properties", ".ini", ".cfg", ".conf", ".sh")):
        return "other"
    return "skip"


def discover(root: Path) -> List[Path]:
    skip = set(CONFIG.get("skip_dirs", []))
    if root.is_file():
        return [root]
    found: List[Path] = []
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=bool(CONFIG.get("follow_symlinks"))):
            dirnames[:] = [d for d in dirnames if d not in skip]
            for fn in filenames:
                found.append(Path(dirpath) / fn)
                if len(found) > 50000:
                    return found
    except OSError:
        pass
    return sorted(found)


def read_text(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > int(CONFIG.get("max_file_kb", 4096)) * 1024:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def inline_ignores(text: str) -> Tuple[bool, Dict[int, set]]:
    """Map line → {rule ids or '*'} from `# ocloudcfg:ignore=RULE` comments."""
    per_line: Dict[int, set] = {}
    whole = False
    for i, ln in enumerate(text.split("\n"), 1):
        if "ocloudcfg:" not in ln.lower():
            continue
        if "ocloudcfg:ignore-file" in ln.lower():
            whole = True
            continue
        m = _IGNORE_DIRECTIVE.search(ln)
        if m:
            ids = {x.strip().upper() for x in (m.group(1) or "*").split(",") if x.strip()}
            per_line.setdefault(i, set()).update(ids)
            per_line.setdefault(i + 1, set()).update(ids)
    return whole, per_line


def ignore_match(f: Dict[str, Any], patterns: Iterable[str]) -> bool:
    """Patterns: RULE, RULE:resource-glob, resource-glob, file:glob."""
    for pat in patterns:
        pat = str(pat).strip()
        if not pat:
            continue
        if pat.lower().startswith("file:"):
            if fnmatch.fnmatch(f["file"], pat[5:]) or fnmatch.fnmatch(Path(f["file"]).name, pat[5:]):
                return True
            continue
        if ":" in pat and pat.upper().startswith("OCC-"):
            rid, res = pat.split(":", 1)
            if fnmatch.fnmatch(f["rule"], rid.upper()) and fnmatch.fnmatch(f["resource"], res):
                return True
            continue
        if pat.upper().startswith("OCC-"):
            if fnmatch.fnmatch(f["rule"], pat.upper()):
                return True
            continue
        if fnmatch.fnmatch(f["resource"], pat) or f["resource"].endswith("." + pat) \
                or f["resource"].endswith("/" + pat):
            return True
    return False


def _letter(score: float) -> str:
    for th, g in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")):
        if score >= th:
            return g
    return "F"


def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]], units: int) -> Tuple[float, str, Dict[str, Any]]:
    """Density-aware score: penalties per rule are capped and normalised
    against the number of audited units (resources / workloads / files)."""
    per_rule: Dict[str, int] = {}
    for f in findings:
        per_rule[f["rule"]] = per_rule.get(f["rule"], 0) + 1
    raw = 0.0
    for f in findings:
        n = per_rule[f["rule"]]
        raw += _SEV_PENALTY.get(f["severity"], 0) / (1 + 0.35 * (n - 1))
    scale = 1.0 + max(0, units - 5) / 25.0
    score = max(0.0, 100.0 - raw / scale)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    g = _letter(score)
    if counts["critical"] and g in ("A+", "A", "B", "C"):
        g = "D"
    elif counts["high"] >= 3 and g in ("A+", "A", "B"):
        g = "C"
    return round(score, 1), g, counts


def scan(path: str, scanners: Optional[Iterable[str]] = None,
         ignore: Optional[List[str]] = None, min_severity: Optional[str] = None,
         progress: bool = False) -> Dict[str, Any]:
    """Run every selected scanner against a file or directory tree."""
    t0 = time.time()
    root = Path(path).expanduser()
    use = set(scanners or SCANNERS)
    packs = set(CONFIG.get("packs", []))
    patterns = list(CONFIG.get("ignore", [])) + list(ignore or [])
    floor = min_severity or CONFIG.get("min_severity", "low")
    report: Dict[str, Any] = {
        "tool": "OCloudCfg", "version": __version__, "target": str(root.resolve() if root.exists() else root),
        "started": stamp(), "scanners": sorted(use), "findings": [], "suppressed": 0,
        "files": {"tf": 0, "cfn": 0, "k8s": 0, "docker": 0, "secrets": 0, "skipped": 0},
        "units": 0, "errors": [], "stats": {},
    }
    if not root.exists():
        report["errors"].append(f"Path not found: {root}")
        report["score"], report["grade"], report["counts"] = 100.0, "-", {s: 0 for s in SEVERITIES}
        return report
    files = discover(root)
    tf_groups: Dict[str, List[Tuple[str, str]]] = {}
    raw: List[Dict[str, Any]] = []
    texts: Dict[str, str] = {}
    for idx, p in enumerate(files, 1):
        if progress and (idx % 25 == 0 or idx == len(files)) and sys.stdout.isatty():
            print("\r" + progress_bar(idx, len(files), label=p.name[:30].ljust(30)), end="", flush=True)
        kind_guess = classify_file(p, "")
        if kind_guess == "skip":
            continue
        text = read_text(p)
        if text is None:
            report["files"]["skipped"] += 1
            continue
        kind = classify_file(p, text)
        sp = str(p)
        texts[sp] = text
        try:
            if "secrets" in use and kind != "skip":
                report["files"]["secrets"] += 1
                raw += scan_secrets(sp, text)
            if kind == "tf" and "tf" in use:
                tf_groups.setdefault(str(p.parent), []).append((sp, text))
            elif kind in ("cfn", "k8s", "struct") and ({"cfn", "k8s"} & use):
                docs, errs = parse_structured(text, p.name)
                hit = False
                for d in docs:
                    if "cfn" in use and is_cfn_doc(d):
                        hit = True
                        report["files"]["cfn"] += 1
                        res = d.get("Resources") or {}
                        report["units"] += len(res) if isinstance(res, dict) else 0
                        raw += audit_cfn_doc(d, sp, text)
                    elif "k8s" in use:
                        for kd in k8s_docs(d):
                            hit = True
                            report["units"] += 1
                            raw += audit_k8s_doc(kd, sp, text)
                if hit and kind == "k8s":
                    report["files"]["k8s"] += 1
                if hit and errs:
                    raw.append(finding("OCC-META-001", sp, "parser", 0,
                                       f"{len(errs)} line(s) skipped: {errs[0]}", "", "yaml"))
            elif kind == "docker" and "docker" in use:
                report["files"]["docker"] += 1
                report["units"] += 1
                raw += audit_dockerfile(sp, text)
        except Exception as e:  # never crash on a single file
            report["errors"].append(f"{sp}: {e}")
    if progress and sys.stdout.isatty():
        print()
    if "tf" in use:
        for d, group in sorted(tf_groups.items()):
            try:
                fs, st = audit_terraform(group)
                raw += fs
                report["files"]["tf"] += st["files"]
                report["units"] += st["resources"]
                for t, n in st["types"].items():
                    report["stats"][t] = report["stats"].get(t, 0) + n
            except Exception as e:
                report["errors"].append(f"terraform {d}: {e}")
    # ── policy engine: packs, severity floor, ignores, dedupe ──
    ignore_cache: Dict[str, Tuple[bool, Dict[int, set]]] = {}
    final: List[Dict[str, Any]] = []
    seen: set = set()
    for f in raw:
        if f["pack"] not in packs and f["rule"] != "OCC-META-001":
            continue
        if not sev_at_least(f["severity"], floor) and f["rule"] != "OCC-META-001":
            continue
        key = (f["rule"], f["file"], f["resource"], f["line"], f["detail"])
        if key in seen:
            continue
        seen.add(key)
        if f["file"] not in ignore_cache:
            ignore_cache[f["file"]] = inline_ignores(texts.get(f["file"], ""))
        whole, per_line = ignore_cache[f["file"]]
        ids = per_line.get(f["line"], set())
        if whole or "*" in ids or f["rule"] in ids or ignore_match(f, patterns):
            report["suppressed"] += 1
            continue
        final.append(f)
    final.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["file"], f["line"], f["rule"]))
    try:
        base = root if root.is_dir() else root.parent
        for f in final:
            try:
                f["relpath"] = str(Path(f["file"]).relative_to(base))
            except ValueError:
                f["relpath"] = f["file"]
    except OSError:
        pass
    report["findings"] = final
    scored = [f for f in final if f["rule"] != "OCC-META-001"]
    report["score"], report["grade"], report["counts"] = compute_score(scored, max(1, report["units"]))
    report["by_pack"] = {}
    for f in scored:
        report["by_pack"][f["pack"]] = report["by_pack"].get(f["pack"], 0) + 1
    report["elapsed"] = round(time.time() - t0, 2)
    return report
