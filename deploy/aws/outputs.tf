output "role_arns" {
  description = "The ARN of each program's role, for the annotation of its ServiceAccount."
  value = {
    api       = aws_iam_role.api.arn
    worker    = aws_iam_role.worker.arn
    dbsync    = aws_iam_role.dbsync.arn
    dbupdater = aws_iam_role.dbupdater.arn
  }
}
