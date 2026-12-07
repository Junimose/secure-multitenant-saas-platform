module "network" {
  source  = "./modules/network"
  project = var.project
}

module "cluster" {
  source             = "./modules/cluster"
  project            = var.project
  cluster_version    = var.cluster_version
  private_subnet_ids = module.network.private_subnet_ids
  node_instance_type = var.node_instance_type
  node_count         = var.node_count
}

resource "aws_ecr_repository" "api" {
  name                 = "${var.project}-api"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }
}