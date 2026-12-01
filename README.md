# AWS Security Auto-Remediation (CloudTrail → EventBridge → Lambda)

Detects three high-risk changes from CloudTrail API events and **undoes them automatically within minutes**, recording evidence of every fix.

> Part of a cloud security portfolio: [Golden AMI](https://github.com/fabronhkelly-web/rhel9-golden-ami-pipeline) · [SSM fleet](https://github.com/fabronhkelly-web/aws-ssm-fleet-management) · [Auto-remediation](https://github.com/fabronhkelly-web/aws-security-auto-remediation) · [Backup & DR](https://github.com/fabronhkelly-web/aws-backup-dr-vault-lock) · [Landing zone](https://github.com/fabronhkelly-web/aws-landing-zone-nist) · [RHEL 9 STIG](https://github.com/fabronhkelly-web/rhel9-stig-hardening) · [Ansible](https://github.com/fabronhkelly-web/rhel9-ansible-project) · [IdM](https://github.com/fabronhkelly-web/rhel9-idm-lab)

| Risky change | Automatic response | NIST 800-53 / ATT&CK |
|---|---|---|
| Security group opened to 0.0.0.0/0 or ::/0 on SSH, RDP or all ports | Rule revoked | SC-7, AC-17 |
| S3 Block Public Access deleted, bucket policy/ACL changed | All four Block Public Access settings re-enabled | AC-3, SC-28 |
| CloudTrail logging stopped | Logging restarted (event-driven, plus a 5-minute scheduled watchdog) | AU-9 · T1562.008 |
| GuardDuty finding severity ≥ 7 | Email alert | SI-4 |

Every remediation is written to a DynamoDB evidence table (actor, source IP, event, resource, action) and emailed through SNS. The Lambda's own fix calls are not in the event pattern, so it cannot trigger itself in a loop. Its IAM role allows only the calls needed for these three fixes.

## Results
Run on December 1, 2026 (us-east-1). Each risky change was made on purpose from the AWS CLI, then the system was left alone.

| Test | Risky change | Automatic response | Time to remediate |
|---|---|---|---|
| A | `AuthorizeSecurityGroupIngress`: tcp 22 open to `0.0.0.0/0` on `remediation-test-sg` | Rule revoked by the Lambda | **~6 seconds** (event 17:30:38, fixed 17:30:43.8 UTC) |
| B | `DeleteBucketPublicAccessBlock` on `remediation-test-88621285` | All four Block Public Access settings re-enabled | **~8 seconds** (event 17:34:02, fixed 17:34:09.8 UTC) |
| C | `StopLogging` on `security-lab-trail` (the account's only trail) | **Event-driven path did not fire** (see Issues). After adding the scheduled watchdog, logging was restarted and the actor recovered from Event history | Watchdog: **≤ 5 minutes** by design |
| GuardDuty | Sample `CryptoCurrency:EC2/BitcoinTool.B!DNS` finding | Severity 8 matched the High-findings rule → SNS email | — |

**Evidence log:** all three fixes are recorded in the DynamoDB table `remediation-log` with event, resource, action, actor ARN, source IP and timestamps, and each was emailed through SNS.

**GuardDuty detected two of the tests on its own:** `Stealth:IAMUser/CloudTrailLoggingDisabled` (Test C) and `Policy:S3/BucketBlockPublicAccessDisabled` (Test B). Detection (GuardDuty) and response (the Lambda) are separate layers.

**Lambda cost profile:** each remediation ran in 0.7–1.2 s using about 115 MB, so the whole system costs fractions of a cent when idle.

### Evidence
| | |
|---|---|
| Terraform plan (19 to add) | ![plan](docs/screenshots/01-terraform-plan.png) |
| Apply complete | ![apply](docs/screenshots/01b-apply-complete.png) |
| Test A: SSH opened to the internet | ![sg opened](docs/screenshots/02-sg-opened.png) |
| Test A: rule revoked, Lambda log with timing | ![sg revoked](docs/screenshots/03-sg-auto-revoked.png) |
| Test B: Block Public Access removed, already restored | ![s3](docs/screenshots/04-s3-bpa-removed-and-restored.png) |
| Test B: Lambda log proving the fix | ![s3 lambda](docs/screenshots/05-s3-bpa-restored-by-lambda.png) |
| Test C: trail stopped | ![trail stopped](docs/screenshots/06a-cloudtrail-stopped.png) |
| Test C: diagnosis, event recorded but not delivered | ![diagnosis](docs/screenshots/06b-diagnosis-event-not-delivered.png) |
| Test C: restarted by the scheduled watchdog | ![watchdog](docs/screenshots/06-cloudtrail-restarted-by-watchdog.png) |
| DynamoDB evidence log | ![evidence](docs/screenshots/07-evidence-log.png) |
| GuardDuty findings | ![guardduty](docs/screenshots/09-guardduty-findings.png) |

## Run it
```
Set-Content terraform\terraform.tfvars 'alert_email = "you@example.com"'
terraform -chdir=terraform init
terraform -chdir=terraform apply
```
Teardown: `scripts/teardown.ps1`

## Issues hit and fixes
| Issue | Cause | Fix |
|---|---|---|
| Test C: stopped CloudTrail was **never restarted** (still `IsLogging=false` after 20+ minutes), while the security group and S3 tests were fixed in seconds | `security-lab-trail` was the account's **only** trail. The `StopLogging` call was recorded in CloudTrail Event history (`lookup-events` showed it at 10:36:46), but with the only trail stopped the event was never delivered to EventBridge, so the event-driven rule could not fire. An attacker who stops the only trail blinds the event-driven response | Added a **scheduled watchdog** (defense in depth): an EventBridge `rate(5 minutes)` schedule invokes the same Lambda, which calls `GetTrailStatus`, restarts the trail if it is not logging, and uses `LookupEvents` to record who stopped it and from where. Added `cloudtrail:LookupEvents` to the Lambda role. When the trail is healthy the check exits quietly (no record, no email) |

