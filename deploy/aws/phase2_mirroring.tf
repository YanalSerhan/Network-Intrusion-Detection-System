# Phase 2, part 2: the VPC Traffic Mirror session that copies the workload's
# packets to the sensor. Source is the workload's ENI, target is the sensor's
# ENI, and the filter decides what is copied (here: everything, both
# directions). The session's VNI must match the sensor's vxlan interface, so
# both read var.vxlan_vni.

resource "aws_ec2_traffic_mirror_filter" "main" {
  count       = var.enable_phase2 ? 1 : 0
  description = "${var.project_name}: mirror all traffic, both directions."
}

resource "aws_ec2_traffic_mirror_filter_rule" "ingress" {
  count                    = var.enable_phase2 ? 1 : 0
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.main[0].id
  description              = "all inbound"
  traffic_direction        = "ingress"
  rule_number              = 1
  rule_action              = "accept"
  source_cidr_block        = "0.0.0.0/0"
  destination_cidr_block   = "0.0.0.0/0"
}

resource "aws_ec2_traffic_mirror_filter_rule" "egress" {
  count                    = var.enable_phase2 ? 1 : 0
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.main[0].id
  description              = "all outbound"
  traffic_direction        = "egress"
  rule_number              = 1
  rule_action              = "accept"
  source_cidr_block        = "0.0.0.0/0"
  destination_cidr_block   = "0.0.0.0/0"
}

# The target is the sensor's network interface. Mirrored packets are delivered
# here VXLAN-encapsulated.
resource "aws_ec2_traffic_mirror_target" "sensor" {
  count                = var.enable_phase2 ? 1 : 0
  description          = "${var.project_name} sensor"
  network_interface_id = aws_instance.sensor[0].primary_network_interface_id
}

# The session ties it together: copy the workload's traffic, through the
# filter, to the sensor, tagged with the VNI the sensor decapsulates.
resource "aws_ec2_traffic_mirror_session" "main" {
  count                    = var.enable_phase2 ? 1 : 0
  description              = "${var.project_name}: workload -> sensor"
  network_interface_id     = aws_instance.workload[0].primary_network_interface_id
  traffic_mirror_target_id = aws_ec2_traffic_mirror_target.sensor[0].id
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.main[0].id
  session_number           = 1
  virtual_network_id       = var.vxlan_vni
}
