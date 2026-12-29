output "state_machine_arn" {
  description = "The delete timer. 'range' starts one execution per lab, named after the lab."
  value       = aws_sfn_state_machine.delete.arn
}
