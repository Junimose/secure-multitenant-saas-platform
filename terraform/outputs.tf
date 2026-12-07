output "cluster_name" {
  value = module.cluster.cluster_name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.api.repository_url
}