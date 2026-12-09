"""Terraform HCL (.tf) and Plan/State JSON (`terraform show -json`) infrastructure parser."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge
from archsim.parsers.base import enrich_architecture

# Maps Terraform resource types to canonical (AssetType, vendor)
TERRAFORM_RESOURCE_MAP: dict[str, tuple[AssetType, str]] = {
    # AWS
    "aws_wafv2_web_acl": (AssetType.WAF, "aws_waf"),
    "aws_waf_web_acl": (AssetType.WAF, "aws_waf"),
    "aws_cloudfront_distribution": (AssetType.CDN, "aws_cloudfront"),
    "aws_lb": (AssetType.LOAD_BALANCER, "aws_alb"),
    "aws_alb": (AssetType.LOAD_BALANCER, "aws_alb"),
    "aws_elb": (AssetType.LOAD_BALANCER, "aws_elb"),
    "aws_api_gateway_rest_api": (AssetType.API_GATEWAY, "aws_apigw"),
    "aws_apigatewayv2_api": (AssetType.API_GATEWAY, "aws_apigw"),
    "aws_eks_cluster": (AssetType.KUBERNETES, "aws_eks"),
    "aws_ecs_cluster": (AssetType.MICROSERVICE, "aws_ecs"),
    "aws_ecs_service": (AssetType.MICROSERVICE, "aws_ecs"),
    "aws_instance": (AssetType.VM_SERVER, "aws_ec2"),
    "aws_launch_template": (AssetType.VM_SERVER, "aws_ec2"),
    "aws_lambda_function": (AssetType.SERVERLESS, "aws_lambda"),
    "aws_db_instance": (AssetType.DATABASE, "aws_rds"),
    "aws_rds_cluster": (AssetType.DATABASE, "aws_aurora"),
    "aws_dynamodb_table": (AssetType.DATABASE, "aws_dynamodb"),
    "aws_elasticache_cluster": (AssetType.CACHE, "aws_elasticache"),
    "aws_elasticache_replication_group": (AssetType.CACHE, "aws_elasticache"),
    "aws_s3_bucket": (AssetType.OBJECT_STORAGE, "aws_s3"),
    "aws_redshift_cluster": (AssetType.DATA_WAREHOUSE, "aws_redshift"),
    "aws_iam_role": (AssetType.IAM, "aws_iam"),
    "aws_iam_user": (AssetType.IAM, "aws_iam"),
    "aws_iam_policy": (AssetType.IAM, "aws_iam"),
    "aws_secretsmanager_secret": (AssetType.SECRETS_MANAGER, "aws_secretsmanager"),
    "aws_ecr_repository": (AssetType.CONTAINER_REGISTRY, "aws_ecr"),
    "aws_vpn_gateway": (AssetType.VPN, "aws_vpn"),
    "aws_ec2_client_vpn_endpoint": (AssetType.VPN, "aws_client_vpn"),
    "aws_networkfirewall_firewall": (AssetType.FIREWALL, "aws_network_firewall"),
    "aws_route53_zone": (AssetType.DNS, "aws_route53"),
    "aws_directory_service_directory": (AssetType.ACTIVE_DIRECTORY, "aws_managed_ad"),
    "aws_cognito_user_pool": (AssetType.IDP_SSO, "aws_cognito"),
    "aws_codepipeline": (AssetType.CICD, "aws_codepipeline"),
    "aws_codebuild_project": (AssetType.CICD, "aws_codebuild"),
    "aws_ses_domain_identity": (AssetType.EMAIL_GATEWAY, "aws_ses"),
    # Azure
    "azurerm_kubernetes_cluster": (AssetType.KUBERNETES, "azure_aks"),
    "azurerm_application_gateway": (AssetType.WAF, "azure_appgw"),
    "azurerm_mssql_database": (AssetType.DATABASE, "azure_sql"),
    "azurerm_postgresql_flexible_server": (AssetType.DATABASE, "azure_postgres"),
    "azurerm_redis_cache": (AssetType.CACHE, "azure_redis"),
    "azurerm_storage_account": (AssetType.OBJECT_STORAGE, "azure_blob"),
    "azurerm_key_vault": (AssetType.SECRETS_MANAGER, "azure_keyvault"),
    "azurerm_container_registry": (AssetType.CONTAINER_REGISTRY, "azure_acr"),
    "azurerm_virtual_machine": (AssetType.VM_SERVER, "azure_vm"),
    "azurerm_linux_virtual_machine": (AssetType.VM_SERVER, "azure_vm"),
    "azurerm_firewall": (AssetType.FIREWALL, "azure_firewall"),
    "azurerm_bastion_host": (AssetType.BASTION, "azure_bastion"),
    # GCP
    "google_container_cluster": (AssetType.KUBERNETES, "gcp_gke"),
    "google_sql_database_instance": (AssetType.DATABASE, "gcp_cloudsql"),
    "google_redis_instance": (AssetType.CACHE, "gcp_memorystore"),
    "google_storage_bucket": (AssetType.OBJECT_STORAGE, "gcp_gcs"),
    "google_secret_manager_secret": (AssetType.SECRETS_MANAGER, "gcp_secrets"),
    "google_artifact_registry_repository": (AssetType.CONTAINER_REGISTRY, "gcp_artifact_registry"),
    "google_compute_instance": (AssetType.VM_SERVER, "gcp_gce"),
    "google_cloud_run_service": (AssetType.SERVERLESS, "gcp_cloudrun"),
    "google_bigquery_dataset": (AssetType.DATA_WAREHOUSE, "gcp_bigquery"),
    # SaaS / Security / Identity providers
    "okta_app_oauth": (AssetType.IDP_SSO, "okta"),
    "okta_app_saml": (AssetType.IDP_SSO, "okta"),
    "okta_group": (AssetType.IDP_SSO, "okta"),
    "cloudflare_record": (AssetType.CDN, "cloudflare"),
    "cloudflare_ruleset": (AssetType.WAF, "cloudflare"),
    "github_repository": (AssetType.GIT_REPO, "github"),
    "github_actions_secret": (AssetType.CICD, "github_actions"),
    "crowdstrike_host_group": (AssetType.EDR, "crowdstrike_falcon"),
}

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_HEREDOC_MARKER_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")
_BLOCK_KINDS = {"resource", "variable", "locals", "module"}
_MAX_MODULE_DEPTH = 5


@dataclass
class _HclBlock:
    kind: str
    labels: list[str]
    body: str


def _is_heredoc_start(text: str, idx: int) -> tuple[str, bool, int] | None:
    if text[idx : idx + 2] != "<<":
        return None
    strip_indent = text[idx + 2 : idx + 3] == "-"
    pos = idx + (3 if strip_indent else 2)
    m = _HEREDOC_MARKER_RE.match(text, pos)
    if not m:
        return None
    return m.group(1), strip_indent, m.end()


def _advance_heredoc(text: str, start_idx: int, marker: str, strip_indent: bool) -> int:
    pos = start_idx
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        line_end = nl if nl != -1 else n
        line = text[pos:line_end]
        candidate = line.strip() if strip_indent else line.rstrip("\r")
        if candidate == marker:
            return line_end + 1 if nl != -1 else n
        if nl == -1:
            return n
        pos = nl + 1
    return n


def _advance_quoted_string(text: str, start_idx: int) -> int:
    """Advance past a double-quoted HCL string starting at `start_idx`, handling escapes & ${...}."""
    i = start_idx + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if text[i : i + 3] in ("$${", "%%{"):
            i += 3
            continue
        if text[i : i + 2] in ("${", "%{"):
            i = _find_matching_brace(text, i + 1) + 1
            continue
        if ch == '"':
            return i + 1
        i += 1
    return n


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index of matching '}' for '{' at `open_idx`, or `len(text)` if unclosed."""
    i = open_idx + 1
    n = len(text)
    depth = 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == '"':
            i = _advance_quoted_string(text, i)
            continue
        if ch == "<" and (hd := _is_heredoc_start(text, i)) is not None:
            marker, strip_indent, body_start = hd
            i = _advance_heredoc(text, body_start, marker, strip_indent)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def _strip_hcl_comments(text: str) -> str:
    """Strip #, //, and /* ... */ HCL comments while preserving quoted strings and heredocs."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            end = _advance_quoted_string(text, i)
            out.append(text[i:end])
            i = end
        elif ch == "<" and (hd := _is_heredoc_start(text, i)) is not None:
            marker, strip_indent, body_start = hd
            end = _advance_heredoc(text, body_start, marker, strip_indent)
            out.append(text[i:end])
            i = end
        elif ch == "#":
            nl = text.find("\n", i)
            end = nl if nl != -1 else n
            out.append(" " * (end - i))
            i = end
        elif text[i : i + 2] == "//":
            nl = text.find("\n", i)
            end = nl if nl != -1 else n
            out.append(" " * (end - i))
            i = end
        elif text[i : i + 2] == "/*":
            end = text.find("*/", i + 2)
            stop = end + 2 if end != -1 else n
            for c in text[i:stop]:
                out.append("\n" if c == "\n" else " ")
            i = stop
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _skip_ws(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] in " \t\r\n":
        i += 1
    return i


def _iter_hcl_blocks(clean_text: str) -> list[_HclBlock]:
    """Scan only top-level (depth 0) HCL blocks so nested blocks are never misparsed."""
    blocks: list[_HclBlock] = []
    i = 0
    n = len(clean_text)
    while i < n:
        i = _skip_ws(clean_text, i)
        if i >= n:
            break
        m = _IDENT_RE.match(clean_text, i)
        if not m:
            if clean_text[i] == '"':
                i = _advance_quoted_string(clean_text, i)
            elif clean_text[i] == "{":
                i = _find_matching_brace(clean_text, i) + 1
            else:
                i += 1
            continue

        kind = m.group(0)
        i = m.end()
        labels: list[str] = []
        valid_block = False

        while i < n:
            while i < n and clean_text[i] in " \t":
                i += 1
            if i >= n:
                break
            ch = clean_text[i]
            if ch == "{":
                valid_block = True
                break
            if ch in "\r\n=":
                break
            if ch == '"':
                end = _advance_quoted_string(clean_text, i)
                labels.append(clean_text[i + 1 : end - 1])
                i = end
            else:
                lm = _IDENT_RE.match(clean_text, i)
                if lm:
                    labels.append(lm.group(0))
                    i = lm.end()
                else:
                    break

        if not valid_block:
            nl = clean_text.find("\n", i)
            i = nl + 1 if nl != -1 else n
            continue

        close_idx = _find_matching_brace(clean_text, i)
        if kind in _BLOCK_KINDS:
            blocks.append(_HclBlock(kind=kind, labels=labels, body=clean_text[i + 1 : close_idx]))
        i = close_idx + 1
    return blocks


def _capture_attr_expr(body: str, start_idx: int, stop_on_comma: bool = False) -> tuple[str, int]:
    """Capture a depth-0 HCL expression value after '=' up to newline/semicolon (or comma) at depth 0."""
    i = start_idx
    n = len(body)
    while i < n and body[i] in " \t":
        i += 1

    expr_start = i
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    last_sig_char = ""

    while i < n:
        ch = body[i]
        if ch == '"':
            i = _advance_quoted_string(body, i)
            last_sig_char = '"'
            continue
        if ch == "<" and (hd := _is_heredoc_start(body, i)) is not None:
            marker, strip_indent, body_start = hd
            i = _advance_heredoc(body, body_start, marker, strip_indent)
            return body[expr_start:i].strip(), i
        if ch == "(":
            paren_depth += 1
            last_sig_char = ch
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            last_sig_char = ch
        elif ch == "[":
            bracket_depth += 1
            last_sig_char = ch
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            last_sig_char = ch
        elif ch == "{":
            brace_depth += 1
            last_sig_char = ch
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
            last_sig_char = ch
        elif paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            if ch == ";" or (stop_on_comma and ch == ","):
                return body[expr_start:i].strip(), i + 1
            if ch == "\n":
                # Keep consuming if trailing operator/punctuation continues the expression
                if last_sig_char in ("", ",", "?", ":", "+", "-", "*", "/", "&", "|", "=", "!", "<", ">", "."):
                    i += 1
                    continue
                return body[expr_start:i].strip(), i + 1
            elif ch not in " \t\r":
                last_sig_char = ch
        elif ch not in " \t\r\n":
            last_sig_char = ch
        i += 1
    return body[expr_start:n].strip(), n


def _parse_top_level_attrs(body: str) -> dict[str, str]:
    """Extract only depth-0 `key = expr` attributes from a block body, skipping nested blocks."""
    attrs: dict[str, str] = {}
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] in " \t\r\n,;":
            i += 1
        if i >= n:
            break

        if body[i] == '"':
            end = _advance_quoted_string(body, i)
            key = body[i + 1 : end - 1]
            i = end
        else:
            m = _IDENT_RE.match(body, i)
            if not m:
                if body[i] == "{":
                    i = _find_matching_brace(body, i) + 1
                else:
                    i += 1
                continue
            key = m.group(0)
            i = m.end()

        while i < n and body[i] in " \t":
            i += 1

        if i < n and body[i] == "=" and body[i : i + 2] not in ("==", "=>"):
            expr, i = _capture_attr_expr(body, i + 1)
            attrs[key] = expr
            continue

        # Otherwise it's a nested block header (e.g. `vpc_config { ... }`) — skip its brace body
        while i < n and body[i] not in "{\n":
            if body[i] == '"':
                i = _advance_quoted_string(body, i)
            else:
                i += 1
        if i < n and body[i] == "{":
            i = _find_matching_brace(body, i) + 1
        else:
            i += 1
    return attrs


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        balanced = True
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == '"':
                i = _advance_quoted_string(s, i)
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    balanced = False
                    break
            i += 1
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_depth0_args(text: str) -> list[str]:
    args: list[str] = []
    start = 0
    i = 0
    n = len(text)
    p = b = c = 0
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _advance_quoted_string(text, i)
            continue
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif ch == "," and p == 0 and b == 0 and c == 0:
            args.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        args.append(tail)
    return args


def _find_depth0_ternary(expr: str) -> tuple[str, str, str] | None:
    i = 0
    n = len(expr)
    p = b = c = 0
    q_idx = -1
    while i < n:
        ch = expr[i]
        if ch == '"':
            i = _advance_quoted_string(expr, i)
            continue
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif ch == "?" and p == 0 and b == 0 and c == 0:
            q_idx = i
            break
        i += 1
    if q_idx == -1:
        return None

    i = q_idx + 1
    t_depth = 0
    p = b = c = 0
    while i < n:
        ch = expr[i]
        if ch == '"':
            i = _advance_quoted_string(expr, i)
            continue
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif p == 0 and b == 0 and c == 0:
            if ch == "?":
                t_depth += 1
            elif ch == ":":
                if t_depth == 0:
                    return expr[:q_idx].strip(), expr[q_idx + 1 : i].strip(), expr[i + 1 :].strip()
                t_depth -= 1
        i += 1
    return None


def _find_depth0_eq(expr: str) -> tuple[str, str, str] | None:
    i = 0
    n = len(expr)
    p = b = c = 0
    while i < n:
        ch = expr[i]
        if ch == '"':
            i = _advance_quoted_string(expr, i)
            continue
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
        elif ch == "[":
            b += 1
        elif ch == "]":
            b = max(0, b - 1)
        elif ch == "{":
            c += 1
        elif ch == "}":
            c = max(0, c - 1)
        elif p == 0 and b == 0 and c == 0 and expr[i : i + 2] in ("==", "!="):
            op = expr[i : i + 2]
            return expr[:i].strip(), op, expr[i + 2 :].strip()
        i += 1
    return None


def _is_truthy(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("false", "0", "", "null", "none"):
            return False
        return True
    return bool(val)


def _interpolate_string(raw_inner: str, variables: dict[str, Any], locals_map: dict[str, Any]) -> str:
    out: list[str] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw_inner[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
            continue
        if raw_inner[i : i + 3] == "$${":
            out.append("${")
            i += 3
            continue
        if raw_inner[i : i + 3] == "%%{":
            out.append("%{")
            i += 3
            continue
        if raw_inner[i : i + 2] == "${":
            close = _find_matching_brace(raw_inner, i + 1)
            if close < n:
                inner_expr = raw_inner[i + 2 : close].strip()
                resolved = _resolve_expr(inner_expr, variables, locals_map)
                if isinstance(resolved, bool):
                    out.append("true" if resolved else "false")
                elif isinstance(resolved, (int, float)):
                    out.append(str(resolved))
                elif isinstance(resolved, str) and resolved != inner_expr:
                    out.append(resolved)
                else:
                    out.append(raw_inner[i : close + 1])
                i = close + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _format_scalar(val: Any) -> str | None:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float, str)):
        return str(val)
    return None


def _parse_hcl_map(expr: str, variables: dict[str, Any], locals_map: dict[str, Any]) -> dict[str, str]:
    s = _strip_outer_parens(expr)
    if s.startswith("var."):
        val = variables.get(s[4:])
        return {str(k): s_val for k, v in val.items() if (s_val := _format_scalar(v)) is not None} if isinstance(val, dict) else {}
    if s.startswith("local."):
        val = locals_map.get(s[6:])
        return {str(k): s_val for k, v in val.items() if (s_val := _format_scalar(v)) is not None} if isinstance(val, dict) else {}
    if s.startswith("merge(") and s.endswith(")"):
        merged: dict[str, str] = {}
        for arg in _split_depth0_args(s[6:-1]):
            merged.update(_parse_hcl_map(arg, variables, locals_map))
        return merged

    if not (s.startswith("{") and s.endswith("}")):
        return {}

    inner = s[1:-1]
    result: dict[str, str] = {}
    i = 0
    n = len(inner)
    while i < n:
        while i < n and inner[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if inner[i] == '"':
            end = _advance_quoted_string(inner, i)
            raw_key = inner[i + 1 : end - 1]
            key = _interpolate_string(raw_key, variables, locals_map)
            i = end
        else:
            km = _IDENT_RE.match(inner, i)
            if not km:
                i += 1
                continue
            key = km.group(0)
            i = km.end()

        while i < n and inner[i] in " \t":
            i += 1
        if i < n and (inner[i] == "=" or inner[i] == ":" or inner[i : i + 2] == "=>"):
            sep_len = 2 if inner[i : i + 2] == "=>" else 1
            val_expr, i = _capture_attr_expr(inner, i + sep_len, stop_on_comma=True)
            if val_expr.endswith(","):
                val_expr = val_expr[:-1].strip()
            resolved = _resolve_expr(val_expr, variables, locals_map)
            if (scalar := _format_scalar(resolved)) is not None:
                result[key] = scalar
        else:
            nl = inner.find("\n", i)
            i = nl + 1 if nl != -1 else n
    return result


def _resolve_expr(expr: str, variables: dict[str, Any], locals_map: dict[str, Any]) -> Any:
    s = _strip_outer_parens(expr)
    if not s:
        return s

    if (tern := _find_depth0_ternary(s)) is not None:
        cond_e, true_e, false_e = tern
        cond_val = _resolve_expr(cond_e, variables, locals_map)
        return _resolve_expr(true_e if _is_truthy(cond_val) else false_e, variables, locals_map)

    if (eq_parts := _find_depth0_eq(s)) is not None:
        lhs_e, op, rhs_e = eq_parts
        lhs = _resolve_expr(lhs_e, variables, locals_map)
        rhs = _resolve_expr(rhs_e, variables, locals_map)
        return (lhs == rhs) if op == "==" else (lhs != rhs)

    if s.startswith("!") and not s.startswith("!="):
        return not _is_truthy(_resolve_expr(s[1:], variables, locals_map))

    if s == "true":
        return True
    if s == "false":
        return False
    if s == "null":
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)

    if s.startswith("var.") and re.fullmatch(r"var\.[A-Za-z_][A-Za-z0-9_-]*", s):
        vname = s[4:]
        return variables[vname] if vname in variables else s
    if s.startswith("local.") and re.fullmatch(r"local\.[A-Za-z_][A-Za-z0-9_-]*", s):
        lname = s[6:]
        return locals_map[lname] if lname in locals_map else s

    if s[0] == '"' and _advance_quoted_string(s, 0) == len(s):
        return _interpolate_string(s[1:-1], variables, locals_map)

    if s.startswith("<<") and (hd := _is_heredoc_start(s, 0)) is not None:
        marker, strip_indent, body_start = hd
        end = _advance_heredoc(s, body_start, marker, strip_indent)
        # Extract lines excluding terminator line
        body_lines = s[body_start:end].splitlines()
        if body_lines and (body_lines[-1].strip() if strip_indent else body_lines[-1].rstrip("\r")) == marker:
            body_lines = body_lines[:-1]
        return "\n".join(body_lines)

    if (s.startswith("{") and s.endswith("}")) or (s.startswith("merge(") and s.endswith(")")):
        return _parse_hcl_map(s, variables, locals_map)

    return s


def _resolve_asset_mapping(rtype: str, rname: str) -> tuple[AssetType, str] | None:
    mapping = TERRAFORM_RESOURCE_MAP.get(rtype)
    if not mapping:
        lowered = f"{rtype}_{rname}".lower()
        if "bastion" in lowered or "jump" in lowered:
            mapping = (AssetType.BASTION, "openssh")
        elif "edr" in lowered or "falcon" in lowered:
            mapping = (AssetType.EDR, "edr")
        elif "siem" in lowered or "splunk" in lowered:
            mapping = (AssetType.SIEM, "siem")
        else:
            return None

    asset_type, vendor = mapping
    if asset_type == AssetType.VM_SERVER and any(k in rname.lower() for k in ("bastion", "jump", "ssh")):
        asset_type = AssetType.BASTION
        vendor = "openssh"
    return asset_type, vendor


_MODULE_TOKEN_RULES: list[tuple[frozenset[str], AssetType, str]] = [
    (frozenset({"secrets", "manager"}), AssetType.SECRETS_MANAGER, "aws_secretsmanager"),
    (frozenset({"secret", "manager"}), AssetType.SECRETS_MANAGER, "gcp_secrets"),
    (frozenset({"secretsmanager"}), AssetType.SECRETS_MANAGER, "aws_secretsmanager"),
    (frozenset({"key", "vault"}), AssetType.SECRETS_MANAGER, "azure_keyvault"),
    (frozenset({"keyvault"}), AssetType.SECRETS_MANAGER, "azure_keyvault"),
    (frozenset({"waf"}), AssetType.WAF, "aws_waf"),
    (frozenset({"wafv2"}), AssetType.WAF, "aws_waf"),
    (frozenset({"cloudfront"}), AssetType.CDN, "aws_cloudfront"),
    (frozenset({"cdn"}), AssetType.CDN, "cdn"),
    (frozenset({"alb"}), AssetType.LOAD_BALANCER, "aws_alb"),
    (frozenset({"nlb"}), AssetType.LOAD_BALANCER, "aws_nlb"),
    (frozenset({"elb"}), AssetType.LOAD_BALANCER, "aws_elb"),
    (frozenset({"load", "balancer"}), AssetType.LOAD_BALANCER, "load_balancer"),
    (frozenset({"apigateway"}), AssetType.API_GATEWAY, "aws_apigw"),
    (frozenset({"apigw"}), AssetType.API_GATEWAY, "aws_apigw"),
    (frozenset({"api", "gateway"}), AssetType.API_GATEWAY, "api_gateway"),
    (frozenset({"eks"}), AssetType.KUBERNETES, "aws_eks"),
    (frozenset({"aks"}), AssetType.KUBERNETES, "azure_aks"),
    (frozenset({"gke"}), AssetType.KUBERNETES, "gcp_gke"),
    (frozenset({"kubernetes"}), AssetType.KUBERNETES, "kubernetes"),
    (frozenset({"k8s"}), AssetType.KUBERNETES, "kubernetes"),
    (frozenset({"ecs"}), AssetType.MICROSERVICE, "aws_ecs"),
    (frozenset({"lambda"}), AssetType.SERVERLESS, "aws_lambda"),
    (frozenset({"cloud", "run"}), AssetType.SERVERLESS, "gcp_cloudrun"),
    (frozenset({"cloudrun"}), AssetType.SERVERLESS, "gcp_cloudrun"),
    (frozenset({"bastion"}), AssetType.BASTION, "openssh"),
    (frozenset({"jumpbox"}), AssetType.BASTION, "openssh"),
    (frozenset({"rds"}), AssetType.DATABASE, "aws_rds"),
    (frozenset({"aurora"}), AssetType.DATABASE, "aws_aurora"),
    (frozenset({"postgres"}), AssetType.DATABASE, "postgres"),
    (frozenset({"postgresql"}), AssetType.DATABASE, "postgres"),
    (frozenset({"mysql"}), AssetType.DATABASE, "mysql"),
    (frozenset({"cloudsql"}), AssetType.DATABASE, "gcp_cloudsql"),
    (frozenset({"dynamodb"}), AssetType.DATABASE, "aws_dynamodb"),
    (frozenset({"database"}), AssetType.DATABASE, "database"),
    (frozenset({"elasticache"}), AssetType.CACHE, "aws_elasticache"),
    (frozenset({"redis"}), AssetType.CACHE, "redis"),
    (frozenset({"memorystore"}), AssetType.CACHE, "gcp_memorystore"),
    (frozenset({"s3", "bucket"}), AssetType.OBJECT_STORAGE, "aws_s3"),
    (frozenset({"s3"}), AssetType.OBJECT_STORAGE, "aws_s3"),
    (frozenset({"storage", "bucket"}), AssetType.OBJECT_STORAGE, "gcp_gcs"),
    (frozenset({"storage", "account"}), AssetType.OBJECT_STORAGE, "azure_blob"),
    (frozenset({"gcs"}), AssetType.OBJECT_STORAGE, "gcp_gcs"),
    (frozenset({"redshift"}), AssetType.DATA_WAREHOUSE, "aws_redshift"),
    (frozenset({"bigquery"}), AssetType.DATA_WAREHOUSE, "gcp_bigquery"),
    (frozenset({"iam"}), AssetType.IAM, "aws_iam"),
    (frozenset({"ecr"}), AssetType.CONTAINER_REGISTRY, "aws_ecr"),
    (frozenset({"acr"}), AssetType.CONTAINER_REGISTRY, "azure_acr"),
    (frozenset({"artifact", "registry"}), AssetType.CONTAINER_REGISTRY, "gcp_artifact_registry"),
    (frozenset({"container", "registry"}), AssetType.CONTAINER_REGISTRY, "container_registry"),
    (frozenset({"vpn"}), AssetType.VPN, "vpn"),
    (frozenset({"firewall"}), AssetType.FIREWALL, "firewall"),
    (frozenset({"networkfirewall"}), AssetType.FIREWALL, "aws_network_firewall"),
    (frozenset({"route53"}), AssetType.DNS, "aws_route53"),
    (frozenset({"dns"}), AssetType.DNS, "dns"),
    (frozenset({"cognito"}), AssetType.IDP_SSO, "aws_cognito"),
    (frozenset({"okta"}), AssetType.IDP_SSO, "okta"),
    (frozenset({"sso"}), AssetType.IDP_SSO, "idp_sso"),
    (frozenset({"codepipeline"}), AssetType.CICD, "aws_codepipeline"),
    (frozenset({"codebuild"}), AssetType.CICD, "aws_codebuild"),
    (frozenset({"cicd"}), AssetType.CICD, "cicd"),
    (frozenset({"edr"}), AssetType.EDR, "edr"),
    (frozenset({"crowdstrike"}), AssetType.EDR, "crowdstrike_falcon"),
    (frozenset({"siem"}), AssetType.SIEM, "siem"),
    (frozenset({"splunk"}), AssetType.SIEM, "splunk"),
    (frozenset({"ec2", "instance"}), AssetType.VM_SERVER, "aws_ec2"),
    (frozenset({"compute", "instance"}), AssetType.VM_SERVER, "gcp_gce"),
]


def _match_token_rules(tokens: set[str]) -> tuple[AssetType, str] | None:
    for required, asset_type, vendor in _MODULE_TOKEN_RULES:
        if required.issubset(tokens):
            return asset_type, vendor
    return None


def _resolve_module_mapping(source: str, mname: str) -> tuple[AssetType, str] | None:
    """Match module source/name safely, avoiding submodule/helper false positives."""
    root_part, _, sub_part = source.partition("//")
    # 3-segment Terraform Registry source: <namespace>/<name>/<provider>
    if re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", root_part.strip()):
        registry_mod_name = root_part.strip().split("/")[1]
        tokens = {t for t in re.split(r"[/\\._:\s-]+", registry_mod_name.lower()) if t}
        return _match_token_rules(tokens)

    if sub_part:
        sub_tokens = {t for t in re.split(r"[/\\._:\s-]+", sub_part.lower()) if t}
        if (matched := _match_token_rules(sub_tokens)) is not None:
            return matched

    src_tokens = {t for t in re.split(r"[/\\._:\s-]+", root_part.lower()) if t}
    if (matched := _match_token_rules(src_tokens)) is not None:
        return matched
    name_tokens = {t for t in re.split(r"[/\\._:\s-]+", mname.lower()) if t}
    return _match_token_rules(name_tokens)


def _resolve_exposure(
    default_exposure: Literal["public", "internal", "restricted"],
    internal_val: Any = None,
    public_val: Any = None,
) -> Literal["public", "internal", "restricted"]:
    if internal_val is True:
        return "internal"
    if public_val is True:
        return "public"
    return default_exposure


def _sanitize_id_part(value: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", value.lower()).strip("_") or "res"


def _make_component_id(
    rtype: str,
    rname: str,
    used_ids: set[str],
    module_prefix: str = "",
    index: Any = None,
) -> str:
    parts: list[str] = []
    if module_prefix:
        parts.append(_sanitize_id_part(module_prefix))
    parts.append(_sanitize_id_part(rtype))
    parts.append(_sanitize_id_part(rname))
    if index is not None:
        parts.append(_sanitize_id_part(str(index)))

    base = "_".join(p for p in parts if p)
    candidate = base
    suffix = 2
    while candidate in used_ids:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate


def _extract_tags_and_env(raw_tags: dict[str, Any]) -> tuple[dict[str, str], str | None]:
    tags: dict[str, str] = {}
    env_val: str | None = None
    for k, v in raw_tags.items():
        if (scalar := _format_scalar(v)) is None:
            continue
        ks = str(k)
        tags[ks] = scalar
        low = ks.lower()
        if low == "env":
            env_val = scalar
        elif low == "environment" and env_val is None:
            env_val = scalar
    if env_val is not None and "env" not in tags:
        tags["env"] = env_val
    return tags, env_val


def _add_tf_ref(ref_map: dict[str, list[str]], ref_key: str, comp_id: str) -> None:
    bucket = ref_map.setdefault(ref_key, [])
    if comp_id not in bucket:
        bucket.append(comp_id)


def _body_references_tf_ref(body: str, tf_ref: str) -> bool:
    pattern = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(tf_ref)}(?![A-Za-z0-9_-])")
    return bool(pattern.search(body))


def _extract_reference_text(text: str) -> str:
    """Keep code outside literal strings/heredocs and only `${...}` interpolations inside them."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            end = _advance_quoted_string(text, i)
            inner_start = i + 1
            inner_end = end - 1 if end <= n and text[end - 1 : end] == '"' else end
            j = inner_start
            out.append(" ")
            while j < inner_end:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j : j + 3] in ("$${", "%%{"):
                    j += 3
                    continue
                if text[j : j + 2] == "${":
                    close = _find_matching_brace(text, j + 1)
                    if close < inner_end:
                        out.append(_extract_reference_text(text[j + 2 : close]))
                        out.append(" ")
                        j = close + 1
                        continue
                j += 1
            out.append(" ")
            i = end
        elif ch == "<" and (hd := _is_heredoc_start(text, i)) is not None:
            marker, strip_indent, body_start = hd
            end = _advance_heredoc(text, body_start, marker, strip_indent)
            j = body_start
            out.append(" ")
            while j < end:
                if text[j : j + 3] in ("$${", "%%{"):
                    j += 3
                    continue
                if text[j : j + 2] == "${":
                    close = _find_matching_brace(text, j + 1)
                    if close < end:
                        out.append(_extract_reference_text(text[j + 2 : close]))
                        out.append(" ")
                        j = close + 1
                        continue
                j += 1
            out.append(" ")
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _expand_local_refs(body_ref_text: str, local_ref_exprs: dict[str, str]) -> str:
    """Iteratively expand referenced `local.<name>` expressions so multi-hop edges survive."""
    chunks = [body_ref_text]
    expanded: set[str] = set()
    frontier = body_ref_text
    for _ in range(5):
        next_chunks: list[str] = []
        for lname, raw_ref_expr in local_ref_exprs.items():
            if lname in expanded:
                continue
            if re.search(rf"\blocal\.{re.escape(lname)}(?![A-Za-z0-9_-])", frontier):
                expanded.add(lname)
                next_chunks.append(raw_ref_expr)
        if not next_chunks:
            break
        frontier = "\n".join(next_chunks)
        chunks.extend(next_chunks)
    return "\n".join(chunks)


def _read_tf_dir(mod_dir: Path) -> str:
    tf_files = sorted(mod_dir.glob("*.tf"))
    return "\n\n".join(f.read_text(encoding="utf-8") for f in tf_files)


def _is_count_zero(attrs: dict[str, str], variables: dict[str, Any], locals_map: dict[str, Any]) -> bool:
    if "count" not in attrs:
        return False
    val = _resolve_expr(attrs["count"], variables, locals_map)
    return isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0


def _parse_hcl_unit(
    text: str,
    *,
    base_dir: Path | None,
    variable_overrides: dict[str, Any],
    module_prefix: str,
    used_ids: set[str],
    visited_dirs: set[Path],
    depth: int,
) -> tuple[list[InfraComponent], list[InfraEdge], list[str], list[str]]:
    clean = _strip_hcl_comments(text)
    blocks = _iter_hcl_blocks(clean)

    # 1. Resolve variables (defaults + parent overrides)
    variables: dict[str, Any] = {}
    for blk in blocks:
        if blk.kind == "variable" and blk.labels:
            vname = blk.labels[0]
            vattrs = _parse_top_level_attrs(blk.body)
            if "default" in vattrs:
                variables[vname] = _resolve_expr(vattrs["default"], variables, {})
    variables.update(variable_overrides)

    # 2. Collect and iteratively resolve locals
    local_raw_exprs: dict[str, str] = {}
    for blk in blocks:
        if blk.kind == "locals":
            local_raw_exprs.update(_parse_top_level_attrs(blk.body))

    local_ref_exprs = {k: _extract_reference_text(v) for k, v in local_raw_exprs.items()}

    locals_map: dict[str, Any] = {}
    for _ in range(5):
        changed = False
        for lname, lexpr in local_raw_exprs.items():
            resolved = _resolve_expr(lexpr, variables, locals_map)
            if locals_map.get(lname) != resolved:
                locals_map[lname] = resolved
                changed = True
        if not changed:
            break

    components: list[InfraComponent] = []
    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    warnings: list[str] = []
    envs: list[str] = []
    ref_map: dict[str, list[str]] = {}
    block_bodies: dict[str, str] = {}

    def _record_env(env_val: str | None) -> None:
        if env_val and env_val not in envs:
            envs.append(env_val)

    def _add_edge(src: str, dst: str) -> None:
        if src != dst and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edges.append(InfraEdge(source=src, target=dst, protocol="iac_ref"))

    # 3. Parse resources
    for blk in blocks:
        if blk.kind != "resource" or len(blk.labels) < 2:
            continue
        rtype, rname = blk.labels[0], blk.labels[1]
        attrs = _parse_top_level_attrs(blk.body)
        if _is_count_zero(attrs, variables, locals_map):
            continue

        mapping = _resolve_asset_mapping(rtype, rname)
        if not mapping:
            continue
        asset_type, vendor = mapping
        meta = ASSET_CATALOG[asset_type]

        comp_id = _make_component_id(rtype, rname, used_ids, module_prefix=module_prefix)
        internal_val = _resolve_expr(attrs["internal"], variables, locals_map) if "internal" in attrs else None
        public_val = (
            _resolve_expr(attrs["publicly_accessible"], variables, locals_map)
            if "publicly_accessible" in attrs
            else None
        )
        exposure = _resolve_exposure(meta.default_exposure, internal_val, public_val)

        raw_tags: dict[str, Any] = {}
        if "tags" in attrs:
            resolved_tags = _resolve_expr(attrs["tags"], variables, locals_map)
            if isinstance(resolved_tags, dict):
                raw_tags = resolved_tags
        tags, env_val = _extract_tags_and_env(raw_tags)
        _record_env(env_val)

        display_name: str | None = None
        for attr_key in ("name", "bucket", "identifier", "label", "cluster_name"):
            if attr_key in attrs:
                val = _format_scalar(_resolve_expr(attrs[attr_key], variables, locals_map))
                if val:
                    display_name = val
                    break

        comp = InfraComponent(
            id=comp_id,
            name=f"{display_name or rname} ({rtype})",
            type=asset_type,
            zone=meta.default_zone,
            vendor=vendor,
            exposure=exposure,
            tags=tags,
            metadata={"terraform_type": rtype, "terraform_name": rname},
        )
        components.append(comp)
        tf_ref = f"{rtype}.{rname}"
        _add_tf_ref(ref_map, tf_ref, comp.id)
        block_bodies[comp.id] = _expand_local_refs(_extract_reference_text(blk.body), local_ref_exprs)

    # 4. Parse module blocks (local directory expansion + remote module inference)
    local_mod_children: list[tuple[list[str], str]] = []
    for blk in blocks:
        if blk.kind != "module" or not blk.labels:
            continue
        mname = blk.labels[0]
        attrs = _parse_top_level_attrs(blk.body)
        if _is_count_zero(attrs, variables, locals_map):
            continue

        raw_source = _resolve_expr(attrs["source"], variables, locals_map) if "source" in attrs else ""
        source = str(raw_source) if raw_source else ""
        mod_ref = f"module.{mname}"
        expanded_body = _expand_local_refs(_extract_reference_text(blk.body), local_ref_exprs)

        if base_dir is not None and (source.startswith("./") or source.startswith("../")):
            mod_dir = (base_dir / source).resolve()
            if mod_dir in visited_dirs or depth >= _MAX_MODULE_DEPTH:
                warnings.append(f"Skipped local module '{mname}' ({source}): cycle or max depth reached.")
                continue
            if mod_dir.is_dir():
                tf_text = _read_tf_dir(mod_dir)
                if tf_text.strip():
                    mod_overrides: dict[str, Any] = {}
                    for k, vexpr in attrs.items():
                        if k not in ("source", "version", "count", "for_each", "providers", "depends_on"):
                            mod_overrides[k] = _resolve_expr(vexpr, variables, locals_map)
                    child_prefix = f"{module_prefix}_{mname}" if module_prefix else mname
                    c_comps, c_edges, c_warns, c_envs = _parse_hcl_unit(
                        tf_text,
                        base_dir=mod_dir,
                        variable_overrides=mod_overrides,
                        module_prefix=child_prefix,
                        used_ids=used_ids,
                        visited_dirs=visited_dirs | {mod_dir},
                        depth=depth + 1,
                    )
                    components.extend(c_comps)
                    edges.extend(c_edges)
                    for e in c_edges:
                        seen_edges.add((e.source, e.target))
                    warnings.extend(c_warns)
                    for e_val in c_envs:
                        _record_env(e_val)
                    child_ids = [c.id for c in c_comps]
                    for cid in child_ids:
                        _add_tf_ref(ref_map, mod_ref, cid)
                    local_mod_children.append((child_ids, expanded_body))
                    continue
                warnings.append(f"Local module '{mname}' directory '{source}' contains no .tf files.")
            else:
                warnings.append(f"Local module '{mname}' path '{source}' not found; falling back to heuristic.")

        mod_mapping = _resolve_module_mapping(source, mname)
        if not mod_mapping:
            continue
        asset_type, vendor = mod_mapping
        meta = ASSET_CATALOG[asset_type]
        comp_id = _make_component_id("module", mname, used_ids, module_prefix=module_prefix)

        internal_val = _resolve_expr(attrs["internal"], variables, locals_map) if "internal" in attrs else None
        public_val = (
            _resolve_expr(attrs["publicly_accessible"], variables, locals_map)
            if "publicly_accessible" in attrs
            else None
        )
        exposure = _resolve_exposure(meta.default_exposure, internal_val, public_val)

        raw_tags = {}
        if "tags" in attrs:
            resolved_tags = _resolve_expr(attrs["tags"], variables, locals_map)
            if isinstance(resolved_tags, dict):
                raw_tags = resolved_tags
        tags, env_val = _extract_tags_and_env(raw_tags)
        _record_env(env_val)

        comp = InfraComponent(
            id=comp_id,
            name=f"{mname} (module)",
            type=asset_type,
            zone=meta.default_zone,
            vendor=vendor,
            exposure=exposure,
            tags=tags,
            metadata={"terraform_type": "module", "terraform_name": mname, "module_source": source},
        )
        components.append(comp)
        _add_tf_ref(ref_map, mod_ref, comp.id)
        block_bodies[comp.id] = expanded_body

    # 5. Infer edges from boundary-safe cross-resource & module references
    for comp_id, body in block_bodies.items():
        for tf_ref, target_ids in ref_map.items():
            if _body_references_tf_ref(body, tf_ref):
                for target_id in target_ids:
                    _add_edge(comp_id, target_id)

    for child_ids, mod_body in local_mod_children:
        for tf_ref, target_ids in ref_map.items():
            if _body_references_tf_ref(mod_body, tf_ref):
                for cid in child_ids:
                    for target_id in target_ids:
                        _add_edge(cid, target_id)

    return components, edges, warnings, envs


def is_terraform_json(data: Any) -> bool:
    """Return True if parsed JSON looks like `terraform show -json` plan or state output."""
    if not isinstance(data, dict) or "format_version" not in data:
        return False
    return any(k in data for k in ("planned_values", "values", "resource_changes", "configuration"))


def is_terraform_json_config(data: Any) -> bool:
    """Return True if parsed JSON uses Terraform JSON Configuration (.tf.json) syntax."""
    if not isinstance(data, dict) or is_terraform_json(data):
        return False
    if "components" in data or ("apiVersion" in data and "kind" in data):
        return False
    return any(k in data for k in ("resource", "module", "variable", "locals"))


_NON_COMPONENT_REF_PREFIXES = ("var.", "local.", "each.", "count.", "path.", "terraform.", "self.", "data.")
_NON_COMPONENT_REF_EXACT = {"each", "count", "self", "path", "terraform"}


def _split_tf_address_parts(addr: str) -> list[str]:
    """Split a Terraform resource/module address on dots outside `[...]` brackets."""
    parts: list[str] = []
    start = 0
    in_brackets = False
    for idx, ch in enumerate(addr):
        if ch == "[":
            in_brackets = True
        elif ch == "]":
            in_brackets = False
        elif ch == "." and not in_brackets:
            parts.append(addr[start:idx])
            start = idx + 1
    parts.append(addr[start:])
    return [p for p in parts if p]


def _collect_plan_module_resources(
    module_obj: dict[str, Any],
    out: list[tuple[dict[str, Any], str]],
    module_addr: str = "",
) -> None:
    cur_addr = str(module_obj.get("address") or module_addr)
    for res in module_obj.get("resources", []) or []:
        if isinstance(res, dict):
            out.append((res, str(res.get("module_address") or cur_addr)))
    for child in module_obj.get("child_modules", []) or []:
        if isinstance(child, dict):
            _collect_plan_module_resources(child, out, cur_addr)


def _extract_module_prefix_from_address(address: str) -> str:
    parts = _split_tf_address_parts(address)
    mods: list[str] = []
    i = 0
    while i + 1 < len(parts) and parts[i] == "module":
        mods.append(re.sub(r"\[.*\]$", "", parts[i + 1]))
        i += 2
    return "_".join(mods)


def _strip_index(address: str) -> str:
    return re.sub(r"\[[^\]]*\]", "", address)


def _extract_expression_refs(expr_node: Any, out: list[str]) -> None:
    if isinstance(expr_node, dict):
        refs = expr_node.get("references")
        if isinstance(refs, list):
            for r in refs:
                if isinstance(r, str):
                    out.append(r)
        for k, v in expr_node.items():
            if k != "references":
                _extract_expression_refs(v, out)
    elif isinstance(expr_node, list):
        for item in expr_node:
            _extract_expression_refs(item, out)


def _resolve_plan_ref_targets(
    ref: str,
    prefix: str,
    addr_to_id: dict[str, str],
    base_addr_to_ids: dict[str, list[str]],
    module_prefix_to_ids: dict[str, list[str]],
) -> list[str]:
    if not ref or ref in _NON_COMPONENT_REF_EXACT or ref.startswith(_NON_COMPONENT_REF_PREFIXES):
        return []

    is_module_ref = ref.startswith("module.")
    candidates = [ref]
    if prefix:
        candidates.insert(0, f"{prefix}.{ref}")

    results: list[str] = []
    for cand in candidates:
        parts = _split_tf_address_parts(cand)
        # Walk prefixes from longest to shortest (handles .arn / .id / attribute suffixes)
        for end in range(len(parts), 1, -1):
            sub = ".".join(parts[:end])
            if sub in addr_to_id:
                results.append(addr_to_id[sub])
                return results
            sub_base = _strip_index(sub)
            if sub_base in base_addr_to_ids:
                results.extend(base_addr_to_ids[sub_base])
                return results
            if is_module_ref and sub_base != prefix and sub_base in module_prefix_to_ids:
                results.extend(module_prefix_to_ids[sub_base])
                return results
    return results


def parse_terraform_plan_json(data: dict[str, Any], name: str = "Terraform Plan") -> ArchitectureSpec:
    """Parse `terraform show -json` Plan JSON or State JSON into an ArchitectureSpec."""
    raw_resources: list[tuple[dict[str, Any], str]] = []

    planned_root = (data.get("planned_values") or {}).get("root_module")
    values_root = (data.get("values") or {}).get("root_module")

    if isinstance(planned_root, dict):
        _collect_plan_module_resources(planned_root, raw_resources)
    elif isinstance(values_root, dict):
        _collect_plan_module_resources(values_root, raw_resources)
    else:
        for rc in data.get("resource_changes", []) or []:
            if not isinstance(rc, dict):
                continue
            change = rc.get("change") or {}
            actions = change.get("actions") or []
            if "delete" in actions and "create" not in actions and "update" not in actions:
                continue
            after = change.get("after")
            if isinstance(after, dict):
                raw_resources.append(({**rc, "values": after}, str(rc.get("module_address") or "")))

    components: list[InfraComponent] = []
    used_ids: set[str] = set()
    addr_to_id: dict[str, str] = {}
    base_addr_to_ids: dict[str, list[str]] = {}
    module_prefix_to_ids: dict[str, list[str]] = {}
    envs: list[str] = []
    warnings: list[str] = []

    for res, _mod_addr in raw_resources:
        if res.get("mode") == "data":
            continue
        rtype = str(res.get("type") or "")
        rname = str(res.get("name") or "")
        if not rtype or not rname:
            continue

        mapping = _resolve_asset_mapping(rtype, rname)
        if not mapping:
            continue
        asset_type, vendor = mapping
        meta = ASSET_CATALOG[asset_type]

        address = str(res.get("address") or f"{rtype}.{rname}")
        mod_prefix = _extract_module_prefix_from_address(address)
        index = res.get("index")
        comp_id = _make_component_id(rtype, rname, used_ids, module_prefix=mod_prefix, index=index)

        values = res.get("values") or {}
        if not isinstance(values, dict):
            values = {}

        exposure = _resolve_exposure(meta.default_exposure, values.get("internal"), values.get("publicly_accessible"))

        raw_tags: dict[str, Any] = {}
        if isinstance(values.get("tags_all"), dict):
            raw_tags.update(values["tags_all"])
        if isinstance(values.get("tags"), dict):
            raw_tags.update(values["tags"])
        tags, env_val = _extract_tags_and_env(raw_tags)
        if env_val and env_val not in envs:
            envs.append(env_val)

        display_name: str | None = None
        for attr_key in ("name", "bucket", "identifier", "label", "cluster_name"):
            val = _format_scalar(values.get(attr_key))
            if val:
                display_name = val
                break

        comp = InfraComponent(
            id=comp_id,
            name=f"{display_name or rname} ({rtype})",
            type=asset_type,
            zone=meta.default_zone,
            vendor=vendor,
            exposure=exposure,
            tags=tags,
            metadata={"terraform_type": rtype, "terraform_name": rname, "terraform_address": address},
        )
        components.append(comp)
        addr_to_id[address] = comp.id
        base_addr_to_ids.setdefault(_strip_index(address), []).append(comp.id)
        if mod_prefix:
            parts = _split_tf_address_parts(address)
            mod_parts: list[str] = []
            idx = 0
            while idx + 1 < len(parts) and parts[idx] == "module":
                mod_parts.extend([parts[idx], _strip_index(parts[idx + 1])])
                module_prefix_to_ids.setdefault(".".join(mod_parts), []).append(comp.id)
                idx += 2

    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    def _add_plan_edge(src: str, dst: str) -> None:
        if src != dst and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edges.append(InfraEdge(source=src, target=dst, protocol="iac_ref"))

    # Edges from resource depends_on
    for res, mod_prefix_addr in raw_resources:
        src_addr = str(res.get("address") or "")
        src_id = addr_to_id.get(src_addr)
        if not src_id:
            continue
        for dep in res.get("depends_on", []) or []:
            if isinstance(dep, str):
                for tgt_id in _resolve_plan_ref_targets(dep, mod_prefix_addr, addr_to_id, base_addr_to_ids, module_prefix_to_ids):
                    _add_plan_edge(src_id, tgt_id)

    # Edges from configuration block expressions & depends_on
    def _walk_config_module(mod_cfg: dict[str, Any], prefix: str) -> None:
        for res_cfg in mod_cfg.get("resources", []) or []:
            if not isinstance(res_cfg, dict):
                continue
            rel_addr = str(res_cfg.get("address") or "")
            full_addr = f"{prefix}.{rel_addr}" if prefix else rel_addr
            src_ids = [addr_to_id[full_addr]] if full_addr in addr_to_id else base_addr_to_ids.get(_strip_index(full_addr), [])
            if not src_ids:
                continue

            refs: list[str] = []
            _extract_expression_refs(res_cfg.get("expressions"), refs)
            for dep in res_cfg.get("depends_on", []) or []:
                if isinstance(dep, str):
                    refs.append(dep)

            for r in refs:
                tgt_ids = _resolve_plan_ref_targets(r, prefix, addr_to_id, base_addr_to_ids, module_prefix_to_ids)
                for sid in src_ids:
                    for tid in tgt_ids:
                        _add_plan_edge(sid, tid)

        mod_calls = mod_cfg.get("module_calls") or {}
        if isinstance(mod_calls, dict):
            for mname, mcall in mod_calls.items():
                if not isinstance(mcall, dict):
                    continue
                child_prefix = f"{prefix}.module.{mname}" if prefix else f"module.{mname}"
                child_ids = module_prefix_to_ids.get(child_prefix, [])
                call_refs: list[str] = []
                _extract_expression_refs(mcall.get("expressions"), call_refs)
                for dep in mcall.get("depends_on", []) or []:
                    if isinstance(dep, str):
                        call_refs.append(dep)
                for r in call_refs:
                    tgt_ids = _resolve_plan_ref_targets(r, prefix, addr_to_id, base_addr_to_ids, module_prefix_to_ids)
                    for cid in child_ids:
                        for tid in tgt_ids:
                            _add_plan_edge(cid, tid)

                inner_mod = mcall.get("module")
                if isinstance(inner_mod, dict):
                    _walk_config_module(inner_mod, child_prefix)

    config_root = (data.get("configuration") or {}).get("root_module")
    if isinstance(config_root, dict):
        _walk_config_module(config_root, "")

    if not components:
        warnings.append("No recognized security-relevant Terraform resources were found in JSON.")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Terraform show -json output.",
        source_format="terraform_plan_json",
        components=components,
        edges=edges,
        environments=envs or ["production"],
        warnings=warnings,
    )
    return enrich_architecture(spec)


def _iter_json_sections(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _resolve_json_value(val: Any, variables: dict[str, Any], locals_map: dict[str, Any]) -> Any:
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("${") and s.endswith("}") and _find_matching_brace(s, 1) == len(s) - 1:
            return _resolve_expr(s[2:-1].strip(), variables, locals_map)
        return _interpolate_string(val, variables, locals_map)
    if isinstance(val, list):
        return [_resolve_json_value(item, variables, locals_map) for item in val]
    if isinstance(val, dict):
        return {str(k): _resolve_json_value(v, variables, locals_map) for k, v in val.items()}
    return val


def _extract_json_ref_text(val: Any) -> str:
    """Extract reference expressions from JSON config values (`${...}` interpolations & depends_on)."""
    chunks: list[str] = []

    def _walk(node: Any, key_name: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                _walk(v, str(k))
        elif isinstance(node, list):
            for item in node:
                _walk(item, key_name)
        elif isinstance(node, str):
            if key_name == "depends_on":
                chunks.append(node)
                return
            i = 0
            n = len(node)
            while i < n:
                if node[i : i + 3] in ("$${", "%%{"):
                    i += 3
                    continue
                if node[i : i + 2] == "${":
                    close = _find_matching_brace(node, i + 1)
                    if close < n:
                        chunks.append(_extract_reference_text(node[i + 2 : close]))
                        i = close + 1
                        continue
                i += 1

    _walk(val)
    return "\n".join(chunks)


def parse_terraform_json_config(
    data: dict[str, Any],
    name: str = "Terraform JSON",
    base_dir: Path | None = None,
) -> ArchitectureSpec:
    """Parse Terraform JSON Configuration (`.tf.json`) into an ArchitectureSpec."""
    variables: dict[str, Any] = {}
    for var_sec in _iter_json_sections(data.get("variable")):
        for vname, vcfg in var_sec.items():
            if isinstance(vcfg, dict) and "default" in vcfg:
                variables[str(vname)] = _resolve_json_value(vcfg["default"], variables, {})

    local_raw: dict[str, Any] = {}
    for loc_sec in _iter_json_sections(data.get("locals")):
        local_raw.update(loc_sec)
    local_ref_exprs = {str(k): _extract_json_ref_text(v) for k, v in local_raw.items()}

    locals_map: dict[str, Any] = {}
    for _ in range(5):
        changed = False
        for lname, lval in local_raw.items():
            resolved = _resolve_json_value(lval, variables, locals_map)
            if locals_map.get(lname) != resolved:
                locals_map[lname] = resolved
                changed = True
        if not changed:
            break

    components: list[InfraComponent] = []
    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    used_ids: set[str] = set()
    ref_map: dict[str, list[str]] = {}
    block_bodies: dict[str, str] = {}
    envs: list[str] = []
    warnings: list[str] = []

    def _record_env(env_val: str | None) -> None:
        if env_val and env_val not in envs:
            envs.append(env_val)

    def _add_edge(src: str, dst: str) -> None:
        if src != dst and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edges.append(InfraEdge(source=src, target=dst, protocol="iac_ref"))

    for res_sec in _iter_json_sections(data.get("resource")):
        for rtype, instances in res_sec.items():
            if not isinstance(instances, dict):
                continue
            for rname, raw_cfg in instances.items():
                if not isinstance(raw_cfg, dict):
                    continue
                cfg = _resolve_json_value(raw_cfg, variables, locals_map)
                cnt = cfg.get("count")
                if isinstance(cnt, (int, float)) and not isinstance(cnt, bool) and cnt == 0:
                    continue

                mapping = _resolve_asset_mapping(str(rtype), str(rname))
                if not mapping:
                    continue
                asset_type, vendor = mapping
                meta = ASSET_CATALOG[asset_type]
                comp_id = _make_component_id(str(rtype), str(rname), used_ids)

                exposure = _resolve_exposure(
                    meta.default_exposure,
                    cfg.get("internal"),
                    cfg.get("publicly_accessible"),
                )
                raw_tags = cfg.get("tags") if isinstance(cfg.get("tags"), dict) else {}
                tags, env_val = _extract_tags_and_env(raw_tags)
                _record_env(env_val)

                display_name: str | None = None
                for attr_key in ("name", "bucket", "identifier", "label", "cluster_name"):
                    if (val := _format_scalar(cfg.get(attr_key))) is not None and val:
                        display_name = val
                        break

                comp = InfraComponent(
                    id=comp_id,
                    name=f"{display_name or rname} ({rtype})",
                    type=asset_type,
                    zone=meta.default_zone,
                    vendor=vendor,
                    exposure=exposure,
                    tags=tags,
                    metadata={"terraform_type": str(rtype), "terraform_name": str(rname)},
                )
                components.append(comp)
                _add_tf_ref(ref_map, f"{rtype}.{rname}", comp.id)
                block_bodies[comp.id] = _expand_local_refs(_extract_json_ref_text(raw_cfg), local_ref_exprs)

    for mod_sec in _iter_json_sections(data.get("module")):
        for mname, raw_cfg in mod_sec.items():
            if not isinstance(raw_cfg, dict):
                continue
            cfg = _resolve_json_value(raw_cfg, variables, locals_map)
            cnt = cfg.get("count")
            if isinstance(cnt, (int, float)) and not isinstance(cnt, bool) and cnt == 0:
                continue

            source = str(cfg.get("source") or "")
            mod_ref = f"module.{mname}"
            expanded_body = _expand_local_refs(_extract_json_ref_text(raw_cfg), local_ref_exprs)

            if base_dir is not None and (source.startswith("./") or source.startswith("../")):
                mod_dir = (base_dir / source).resolve()
                if mod_dir.is_dir():
                    tf_text = _read_tf_dir(mod_dir)
                    if tf_text.strip():
                        mod_overrides = {
                            k: v
                            for k, v in cfg.items()
                            if k not in ("source", "version", "count", "for_each", "providers", "depends_on")
                        }
                        c_comps, c_edges, c_warns, c_envs = _parse_hcl_unit(
                            tf_text,
                            base_dir=mod_dir,
                            variable_overrides=mod_overrides,
                            module_prefix=str(mname),
                            used_ids=used_ids,
                            visited_dirs={base_dir.resolve(), mod_dir},
                            depth=1,
                        )
                        components.extend(c_comps)
                        edges.extend(c_edges)
                        for e in c_edges:
                            seen_edges.add((e.source, e.target))
                        warnings.extend(c_warns)
                        for e_val in c_envs:
                            _record_env(e_val)
                        for cid in [c.id for c in c_comps]:
                            _add_tf_ref(ref_map, mod_ref, cid)
                        continue

            mod_mapping = _resolve_module_mapping(source, str(mname))
            if not mod_mapping:
                continue
            asset_type, vendor = mod_mapping
            meta = ASSET_CATALOG[asset_type]
            comp_id = _make_component_id("module", str(mname), used_ids)
            exposure = _resolve_exposure(meta.default_exposure, cfg.get("internal"), cfg.get("publicly_accessible"))
            raw_tags = cfg.get("tags") if isinstance(cfg.get("tags"), dict) else {}
            tags, env_val = _extract_tags_and_env(raw_tags)
            _record_env(env_val)

            comp = InfraComponent(
                id=comp_id,
                name=f"{mname} (module)",
                type=asset_type,
                zone=meta.default_zone,
                vendor=vendor,
                exposure=exposure,
                tags=tags,
                metadata={"terraform_type": "module", "terraform_name": str(mname), "module_source": source},
            )
            components.append(comp)
            _add_tf_ref(ref_map, mod_ref, comp.id)
            block_bodies[comp.id] = expanded_body

    for comp_id, body in block_bodies.items():
        for tf_ref, target_ids in ref_map.items():
            if _body_references_tf_ref(body, tf_ref):
                for target_id in target_ids:
                    _add_edge(comp_id, target_id)

    if not components:
        warnings.append("No recognized security-relevant Terraform resources were found in .tf.json.")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Terraform JSON configuration (.tf.json).",
        source_format="terraform_json",
        components=components,
        edges=edges,
        environments=envs or ["production"],
        warnings=warnings,
    )
    return enrich_architecture(spec)


def parse_terraform_text(
    text: str,
    name: str = "Terraform Infrastructure",
    base_dir: Path | None = None,
) -> ArchitectureSpec:
    """Parse Terraform HCL (.tf), `.tf.json`, or `terraform show -json` text into an ArchitectureSpec."""
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid Terraform JSON: {exc}") from exc
        if is_terraform_json(data):
            return parse_terraform_plan_json(data, name=name)
        if is_terraform_json_config(data):
            return parse_terraform_json_config(data, name=name, base_dir=base_dir)
        raise ValueError("JSON input is not a recognized Terraform plan/state or .tf.json configuration.")

    used_ids: set[str] = set()
    visited_dirs: set[Path] = {base_dir.resolve()} if base_dir is not None else set()
    components, edges, warnings, envs = _parse_hcl_unit(
        text,
        base_dir=base_dir,
        variable_overrides={},
        module_prefix="",
        used_ids=used_ids,
        visited_dirs=visited_dirs,
        depth=0,
    )

    if not components:
        warnings.append("No recognized security-relevant Terraform resource blocks were found.")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Terraform HCL configuration.",
        source_format="terraform",
        components=components,
        edges=edges,
        environments=envs or ["production"],
        warnings=warnings,
    )
    return enrich_architecture(spec)
