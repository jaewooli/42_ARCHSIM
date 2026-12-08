resource "aws_wafv2_web_acl" "edge_acl" {
  name  = "prod-edge-waf"
  scope = "REGIONAL"
}

resource "aws_lb" "public_alb" {
  name               = "prod-public-alb"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_eks_cluster" "core_eks" {
  name     = "prod-core-eks"
  role_arn = aws_iam_role.eks_cluster_role.arn
}

resource "aws_db_instance" "orders_db" {
  identifier          = "prod-orders-postgres"
  engine              = "postgres"
  publicly_accessible = false
}

resource "aws_s3_bucket" "customer_exports" {
  bucket = "corp-prod-customer-exports"
}

resource "aws_iam_role" "eks_cluster_role" {
  name = "prod-eks-cluster-role"
}

resource "aws_secretsmanager_secret" "db_master" {
  name = "prod/db/master"
}

resource "aws_instance" "ssh_bastion" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.small"
}

resource "okta_app_oauth" "corp_sso" {
  label = "Corporate AWS & Internal Apps"
}

resource "crowdstrike_host_group" "corp_laptops" {
  name       = "corporate-workstations-edr"
  group_type = "dynamic"
}

resource "github_actions_secret" "deploy_token" {
  repository  = "core-platform"
  secret_name = "AWS_DEPLOY_ROLE"
}
