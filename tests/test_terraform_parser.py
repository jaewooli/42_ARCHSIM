"""Tests for WBS 3.1: enhanced Terraform HCL parser & terraform show -json support."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from archsim.models import AssetType, ScaleConfig, ScalePreset
from archsim.parsers import detect_format, parse_architecture_path, parse_architecture_text
from archsim.parsers.terraform import parse_terraform_text
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry


def test_hcl_comments_heredocs_nested_blocks_and_json_strings():
    tf_text = """
    # resource "aws_s3_bucket" "commented_hash" { bucket = "should-not-exist" }
    // resource "aws_db_instance" "commented_slash" { identifier = "nope" }
    /*
      resource "aws_eks_cluster" "commented_block" {
        name = "nope-eks"
      }
    */

    resource "aws_iam_policy" "tricky_policy" {
      name = "app-policy"
      # inline comment with { unmatched brace
      policy = <<-EOF
        {
          "Version": "2012-10-17",
          "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
          ]
        }
      EOF
    }

    resource "aws_eks_cluster" "core" {
      name = "core-cluster"
      vpc_config {
        subnet_ids = ["subnet-1", "subnet-2"]
        endpoint_private_access = true
        tags = {
          nested = "ignore-nested-tags"
        }
      }
      tags = {
        env  = "staging"
        team = "platform"
      }
    }

    resource "aws_s3_bucket" "after_nested" {
      bucket = "valid-logs-bucket"
      policy = "{\"Version\":\"2012-10-17\",\"Comment\":\"// not a comment # }\"}"
    }
    """
    spec = parse_terraform_text(tf_text, name="TrickyHCL")
    tf_names = {c.metadata.get("terraform_name") for c in spec.components}

    assert "commented_hash" not in tf_names
    assert "commented_slash" not in tf_names
    assert "commented_block" not in tf_names
    assert {"tricky_policy", "core", "after_nested"}.issubset(tf_names)

    eks = next(c for c in spec.components if c.type == AssetType.KUBERNETES)
    assert eks.tags == {"env": "staging", "team": "platform"}
    assert "staging" in eks.fqdn


def test_variables_chained_locals_merge_tags_count_and_indirect_edges():
    tf_text = """
    variable "environment" {
      type    = string
      default = "prod-eu"
    }

    variable "enable_cache" {
      type    = bool
      default = false
    }

    variable "base_tags" {
      type = map(string)
      default = {
        owner = "secops"
      }
    }

    locals {
      name_prefix = "${var.environment}-payments"
      db_role_arn = aws_iam_role.db_access.arn
      merged_tags = merge(var.base_tags, {
        Environment = var.environment
        service     = "billing"
      })
    }

    resource "aws_iam_role" "db_access" {
      name = "${local.name_prefix}-db-role"
      tags = local.merged_tags
    }

    resource "aws_db_instance" "orders" {
      identifier = "${local.name_prefix}-db"
      kms_key_id = local.db_role_arn
      tags       = local.merged_tags
    }

    resource "aws_elasticache_cluster" "disabled_redis" {
      count      = var.enable_cache ? 1 : 0
      cluster_id = "${local.name_prefix}-redis"
    }
    """
    spec = parse_terraform_text(tf_text, name="VarsLocals")
    types = {c.type for c in spec.components}
    assert AssetType.IAM in types
    assert AssetType.DATABASE in types
    assert AssetType.CACHE not in types

    assert "prod-eu" in spec.environments
    db = next(c for c in spec.components if c.type == AssetType.DATABASE)
    role = next(c for c in spec.components if c.type == AssetType.IAM)

    assert "prod-eu-payments-db" in db.name
    assert db.tags.get("env") == "prod-eu"
    assert db.tags.get("owner") == "secops"
    assert "prod-eu" in db.fqdn

    # Indirect edge created through `local.db_role_arn`
    assert any(e.source == db.id and e.target == role.id for e in spec.edges)


def test_same_name_collision_and_prefix_boundary_edges():
    tf_text = """
    resource "aws_iam_role" "eks" {
      name = "short-eks-role"
    }

    resource "aws_iam_role" "eks_cluster_role" {
      name = "full-eks-cluster-role"
    }

    resource "aws_iam_role" "main" {
      name = "main-iam-role"
    }

    resource "aws_eks_cluster" "main" {
      name     = "main-eks"
      role_arn = aws_iam_role.eks_cluster_role.arn
    }
    """
    spec = parse_terraform_text(tf_text, name="Collisions")
    ids = [c.id for c in spec.components]
    assert len(ids) == len(set(ids)) == 4

    by_tf_key = {(c.metadata["terraform_type"], c.metadata["terraform_name"]): c for c in spec.components}
    eks_main = by_tf_key[("aws_eks_cluster", "main")]
    role_short = by_tf_key[("aws_iam_role", "eks")]
    role_full = by_tf_key[("aws_iam_role", "eks_cluster_role")]

    # Prefix boundary: referencing aws_iam_role.eks_cluster_role must NOT create an edge to aws_iam_role.eks
    assert any(e.source == eks_main.id and e.target == role_full.id for e in spec.edges)
    assert not any(e.source == eks_main.id and e.target == role_short.id for e in spec.edges)
    assert all(e.source != e.target for e in spec.edges)
    assert all(e.source in set(ids) and e.target in set(ids) for e in spec.edges)


def test_remote_and_local_modules_including_cycle_guard(tmp_path: Path):
    # Module-only HCL auto-detection & exact token matching ("secrets-manager" != "ecs")
    module_only_tf = """
    module "app_secrets" {
      source  = "terraform-aws-modules/secrets-manager/aws"
      version = "~> 1.1"
    }

    module "core_eks" {
      source = "terraform-aws-modules/eks/aws"
    }
    """
    assert detect_format(module_only_tf) == "terraform"
    mod_spec = parse_architecture_text(module_only_tf)
    mod_types = {c.type for c in mod_spec.components}
    assert AssetType.SECRETS_MANAGER in mod_types
    assert AssetType.MICROSERVICE not in mod_types
    assert AssetType.KUBERNETES in mod_types

    # Local module directory with parent variable overrides & edges
    mod_db = tmp_path / "modules" / "db"
    mod_db.mkdir(parents=True)
    (mod_db / "main.tf").write_text(
        """
        variable "env" { default = "dev" }
        resource "aws_db_instance" "primary" {
          identifier = "${var.env}-db"
          tags = { env = var.env }
        }
        """,
        encoding="utf-8",
    )

    root_tf = tmp_path / "main.tf"
    root_tf.write_text(
        """
        variable "env" { default = "prod" }
        module "orders_db" {
          source = "./modules/db"
          env    = var.env
        }
        resource "aws_eks_cluster" "api" {
          name     = "api-eks"
          endpoint = module.orders_db.endpoint
        }
        """,
        encoding="utf-8",
    )
    local_spec = parse_architecture_path(root_tf)
    db = next(c for c in local_spec.components if c.type == AssetType.DATABASE)
    eks = next(c for c in local_spec.components if c.type == AssetType.KUBERNETES)
    assert db.tags.get("env") == "prod"
    assert "prod-db" in db.name
    assert any(e.source == eks.id and e.target == db.id for e in local_spec.edges)

    # Circular local module reference must terminate with warning and zero RecursionError
    mod_a = tmp_path / "cycle_a"
    mod_b = tmp_path / "cycle_b"
    mod_a.mkdir()
    mod_b.mkdir()
    (mod_a / "main.tf").write_text(
        """
        module "to_b" { source = "../cycle_b" }
        resource "aws_s3_bucket" "a_bucket" { bucket = "bucket-a" }
        """,
        encoding="utf-8",
    )
    (mod_b / "main.tf").write_text(
        """
        module "to_a" { source = "../cycle_a" }
        resource "aws_s3_bucket" "b_bucket" { bucket = "bucket-b" }
        """,
        encoding="utf-8",
    )
    cycle_spec = parse_architecture_path(mod_a)
    assert len(cycle_spec.components) == 2
    assert any("cycle" in w.lower() for w in cycle_spec.warnings)


def test_terraform_plan_and_state_json_e2e():
    plan_json = {
        "format_version": "1.2",
        "terraform_version": "1.8.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "data.aws_ami.ubuntu",
                        "mode": "data",
                        "type": "aws_ami",
                        "name": "ubuntu",
                        "values": {"id": "ami-123"},
                    },
                    {
                        "address": "aws_lb.public_alb",
                        "mode": "managed",
                        "type": "aws_lb",
                        "name": "public_alb",
                        "values": {
                            "name": "edge-alb",
                            "internal": False,
                            "tags_all": {"env": "prod", "managed_by": "tf"},
                        },
                    },
                    {
                        "address": "aws_instance.app[0]",
                        "mode": "managed",
                        "type": "aws_instance",
                        "name": "app",
                        "index": 0,
                        "values": {
                            "tags": {"Name": "web-0", "env": "prod"},
                        },
                    },
                    {
                        "address": "aws_instance.app[1]",
                        "mode": "managed",
                        "type": "aws_instance",
                        "name": "app",
                        "index": 1,
                        "values": {
                            "tags": {"Name": "web-1", "env": "prod"},
                        },
                    },
                ],
                "child_modules": [
                    {
                        "address": "module.data_tier",
                        "resources": [
                            {
                                "address": "module.data_tier.aws_db_instance.orders",
                                "mode": "managed",
                                "type": "aws_db_instance",
                                "name": "orders",
                                "values": {
                                    "identifier": "prod-orders-db",
                                    "publicly_accessible": False,
                                    "tags_all": {"Environment": "prod"},
                                },
                            }
                        ],
                    }
                ],
            }
        },
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_instance.app",
                        "expressions": {
                            "user_data": {"references": ["aws_lb.public_alb.dns_name"]}
                        },
                        "depends_on": ["module.data_tier"],
                    }
                ],
                "module_calls": {
                    "data_tier": {
                        "module": {
                            "resources": [
                                {
                                    "address": "aws_db_instance.orders",
                                    "expressions": {},
                                }
                            ]
                        }
                    }
                },
            }
        },
    }

    raw_plan = json.dumps(plan_json)
    assert detect_format(raw_plan) == "terraform"
    spec = parse_architecture_text(raw_plan)
    assert spec.source_format == "terraform_plan_json"

    types = {c.type for c in spec.components}
    assert {AssetType.LOAD_BALANCER, AssetType.VM_SERVER, AssetType.DATABASE}.issubset(types)
    assert not any(c.metadata.get("terraform_type") == "aws_ami" for c in spec.components)

    vms = [c for c in spec.components if c.type == AssetType.VM_SERVER]
    assert len(vms) == 2
    assert len({c.id for c in spec.components}) == len(spec.components)

    alb = next(c for c in spec.components if c.type == AssetType.LOAD_BALANCER)
    db = next(c for c in spec.components if c.type == AssetType.DATABASE)
    assert any(e.source == vms[0].id and e.target == alb.id for e in spec.edges)
    assert any(e.source == vms[0].id and e.target == db.id for e in spec.edges)
    assert db.tags.get("env") == "prod"

    # E2E prediction + simulation compatibility check
    pred = predict_actors(spec, ScaleConfig(preset=ScalePreset.TINY, total_actors=20, seed=42))
    assert pred.total_actors == 20
    sim = simulate_telemetry(spec, ScaleConfig(preset=ScalePreset.TINY, total_actors=15, duration_minutes=10, seed=42))
    assert len(sim.events) > 0

    # State JSON (`values.root_module`)
    state_json = json.dumps(
        {
            "format_version": "1.0",
            "values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.audit",
                            "mode": "managed",
                            "type": "aws_s3_bucket",
                            "name": "audit",
                            "values": {"bucket": "audit-archive"},
                        }
                    ]
                }
            },
        }
    )
    state_spec = parse_architecture_text(state_json)
    assert state_spec.source_format == "terraform_plan_json"
    assert state_spec.components[0].type == AssetType.OBJECT_STORAGE

    # resource_changes fallback skips purely deleted resources
    changes_json = json.dumps(
        {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.deleted",
                    "mode": "managed",
                    "type": "aws_s3_bucket",
                    "name": "deleted",
                    "change": {"actions": ["delete"], "after": None},
                },
                {
                    "address": "aws_s3_bucket.created",
                    "mode": "managed",
                    "type": "aws_s3_bucket",
                    "name": "created",
                    "change": {"actions": ["create"], "after": {"bucket": "new-bucket"}},
                },
            ],
        }
    )
    rc_spec = parse_architecture_text(changes_json)
    assert [c.metadata["terraform_name"] for c in rc_spec.components] == ["created"]

    # Invalid JSON raises clear ValueError
    with pytest.raises(ValueError):
        parse_terraform_text("{invalid json")


def test_plan_json_child_module_no_bogus_edges_and_dotted_for_each():
    plan_with_vars = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "child_modules": [
                    {
                        "address": "module.app",
                        "resources": [
                            {
                                "address": 'module.app.aws_s3_bucket.site["app.example.com"]',
                                "mode": "managed",
                                "type": "aws_s3_bucket",
                                "name": "site",
                                "index": "app.example.com",
                                "values": {"bucket": "app.example.com"},
                                "depends_on": ["aws_iam_role.writer"],
                            },
                            {
                                "address": "module.app.aws_iam_role.writer",
                                "mode": "managed",
                                "type": "aws_iam_role",
                                "name": "writer",
                                "values": {"name": "writer"},
                            },
                            {
                                "address": "module.app.aws_db_instance.unrelated_db",
                                "mode": "managed",
                                "type": "aws_db_instance",
                                "name": "unrelated_db",
                                "values": {"identifier": "unrelated"},
                            },
                        ],
                    }
                ]
            }
        },
        "configuration": {
            "root_module": {
                "module_calls": {
                    "app": {
                        "module": {
                            "resources": [
                                {
                                    "address": "aws_s3_bucket.site",
                                    "expressions": {
                                        "bucket": {"references": ["var.bucket_name", "local.prefix", "data.aws_caller_identity.current.account_id"]}
                                    },
                                }
                            ]
                        }
                    }
                }
            }
        },
    }
    spec = parse_architecture_text(json.dumps(plan_with_vars))
    s3 = next(c for c in spec.components if c.type == AssetType.OBJECT_STORAGE)
    role = next(c for c in spec.components if c.type == AssetType.IAM)
    db = next(c for c in spec.components if c.type == AssetType.DATABASE)

    # Real depends_on edge inside dotted for_each module works; var./local./data. must NOT link to unrelated_db
    assert [(e.source, e.target) for e in spec.edges] == [(s3.id, role.id)]
    assert not any(e.target == db.id for e in spec.edges)


def test_hcl_single_line_map_escaped_interp_multihop_locals_and_string_masking():
    tf_text = """
    locals {
      role_arn   = aws_iam_role.eks_role.arn
      nested_arn = local.role_arn
      literal    = "$${UNCLOSED"
    }

    resource "aws_iam_role" "eks_role" {
      name = "eks-role"
    }

    resource "aws_eks_cluster" "core" {
      name     = "core-eks"
      role_arn = local.nested_arn
      tags     = { env = "staging", owner = "secops" }
    }

    resource "aws_s3_bucket" "logs" {
      bucket = "audit-logs"
    }

    resource "aws_instance" "web" {
      user_data = "echo $${UNCLOSED && literal $${foo}"
      tags = {
        escaped_note = "not referencing aws_s3_bucket.logs"
        alb_endpoint = "https://${aws_lb.edge.dns_name}"
      }
    }

    resource "aws_lb" "edge" {
      name = "edge-alb"
    }
    """
    spec = parse_terraform_text(tf_text, name="RegressionHCL")
    by_name = {c.metadata["terraform_name"]: c for c in spec.components}
    assert {"eks_role", "core", "logs", "web", "edge"} == set(by_name)

    # Single-line comma-separated HCL map parsed cleanly
    assert by_name["core"].tags == {"env": "staging", "owner": "secops"}

    # Multi-hop locals edge: core -> eks_role
    assert any(e.source == by_name["core"].id and e.target == by_name["eks_role"].id for e in spec.edges)

    # Plain string literal does NOT create edge; ${...} interpolation DOES create edge
    assert not any(e.source == by_name["web"].id and e.target == by_name["logs"].id for e in spec.edges)
    assert any(e.source == by_name["web"].id and e.target == by_name["edge"].id for e in spec.edges)


def test_tf_json_config_remote_module_exposure_and_registry_submodules():
    tf_json = json.dumps(
        {
            "variable": {"env": {"default": "prod-jp"}},
            "locals": {"bucket_name": "${var.env}-security-logs"},
            "resource": {
                "aws_s3_bucket": {
                    "logs": {
                        "bucket": "${local.bucket_name}",
                        "tags": {"env": "${var.env}"},
                    }
                },
                "aws_eks_cluster": {
                    "core": {
                        "name": "core-eks",
                        "role_arn": "${aws_iam_role.eks.arn}",
                    }
                },
                "aws_iam_role": {
                    "eks": {"name": "eks-role"}
                },
            },
        }
    )
    assert detect_format(tf_json, filename="main.tf.json") == "terraform"
    spec_json = parse_architecture_text(tf_json, filename="main.tf.json")
    assert spec_json.source_format == "terraform_json"
    assert "prod-jp" in spec_json.environments
    s3 = next(c for c in spec_json.components if c.type == AssetType.OBJECT_STORAGE)
    eks = next(c for c in spec_json.components if c.type == AssetType.KUBERNETES)
    role = next(c for c in spec_json.components if c.type == AssetType.IAM)
    assert "prod-jp-security-logs" in s3.name
    assert any(e.source == eks.id and e.target == role.id for e in spec_json.edges)

    # Remote module exposures + registry submodule accuracy
    mod_tf = """
    module "internal_alb" {
      source   = "terraform-aws-modules/alb/aws"
      internal = true
    }

    module "public_db" {
      source              = "terraform-aws-modules/rds/aws"
      publicly_accessible = true
    }

    module "irsa" {
      source = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
    }

    module "sg_redis" {
      source = "terraform-aws-modules/security-group/aws//modules/redis"
    }
    """
    mod_spec = parse_terraform_text(mod_tf)
    by_mod = {c.metadata["terraform_name"]: c for c in mod_spec.components}
    assert by_mod["internal_alb"].exposure == "internal"
    assert by_mod["public_db"].exposure == "public"
    assert by_mod["irsa"].type == AssetType.IAM
    assert "sg_redis" not in by_mod

