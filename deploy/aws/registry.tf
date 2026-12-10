# @spec DEPLOY-AWS-008
# For a registry configuration with an `ecr` entry: the API resolves an image in
# ECR and the worker pulls it, so both roles may ask for a token and read the
# listed repositories, and no others. With no repository listed, neither role has
# any right outside its store.
resource "aws_iam_role_policy" "ecr_pull" {
  for_each = length(var.ecr_repository_arns) > 0 ? {
    api    = aws_iam_role.api.id
    worker = aws_iam_role.worker.id
  } : {}

  name = "${var.name_prefix}-${each.key}-ecr-pull"
  role = each.value
  policy = templatefile("${path.module}/policies/ecr-pull.json.tftpl", {
    repositories = jsonencode(var.ecr_repository_arns)
  })
}
