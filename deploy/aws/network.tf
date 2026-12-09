# @spec DEPLOY-AWS-006
data "aws_region" "current" {}

# Nodes reach S3 through the gateway endpoint, so that a snapshot's download is not
# carried and billed by a NAT gateway.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.route_table_ids
}
