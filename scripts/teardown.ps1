# Removes the test resources made during the demo, then everything Terraform built. Run from the repo root.
Write-Host "Deleting test security groups..."
$sgs = aws ec2 describe-security-groups --filters Name=group-name,Values=remediation-test-sg --query "SecurityGroups[].GroupId" --output text
foreach ($g in $sgs -split '\s+') { if ($g) { aws ec2 delete-security-group --group-id $g } }
Write-Host "Deleting test buckets..."
$buckets = aws s3api list-buckets --query "Buckets[?starts_with(Name, 'remediation-test-')].Name" --output text
foreach ($b in $buckets -split '\s+') { if ($b) { aws s3 rb "s3://$b" --force } }
terraform -chdir=terraform destroy -auto-approve
Write-Host "GuardDuty detectors left (should be none unless you had one before):"
aws guardduty list-detectors --query DetectorIds --output text
