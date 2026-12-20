# Rules of Engagement: Project 7, Ethical Hacking of a Cloud Platform

**Team:**

- BAZAR Ilham
- BELLAFRIKH Zaynab
- DRIDDER Badr eddine
- SALIHI Yassine

**Supervisor:** Pr. SADQI Yassine

**Period:** <start date> to 23/12/2026
**Version:** 1.1   **Status:** Accepted   **Date:** 20/12/2026

## 1. Objective

Security audit and ethical penetration test of a simulated AWS platform (LocalStack), first with classic tools, then AI-assisted, to compare detection and prioritisation.

## 2. Scope (in scope)

| Item | Detail |
|---|---|
| Platform | LocalStack on this VM, endpoint `127.0.0.1:4566` (loopback only) |
| Account / region | `000000000000` / `us-east-1` |
| Services | S3 (2 buckets), Lambda, IAM, SNS, SQS, DynamoDB |
| Code | Terraform and Lambda source in `nexacloud/application` |
| Tools host | The lab VM only |

## 3. Out of scope

- Any real AWS account, including account `932043840972` referenced in the Lambda environment
- The host system and Docker daemon, including attempts to escape the LocalStack container through the mounted Docker socket (an accepted lab-setup risk, documented in the cartography)
- Other machines, the network beyond the VM, the Internet
- Third-party services, the LocalStack licence or account, and real user data

## 4. Authorised activities

- Read-only audit: Prowler, ScoutSuite, Cloudsplaining, Checkov, Trivy
- Configuration review of IAM, network, secrets, encryption, logging
- Controlled tests against LocalStack resources, such as upload tests and permission checks
- AI assistant to analyse and interpret configurations and results

## 5. Prohibited activities

- Denial of service or resource exhaustion of the VM
- Targeting real AWS endpoints or using real credentials
- Persisting changes outside the lab, or leaving the lab altered without a way back
- Sending secrets, tokens or personal data to the AI assistant
- Committing tokens, `.env` files or other credentials to the repository

## 6. Safeguards

- Before each scan, confirm the target is LocalStack and the account ID is `000000000000`; stop if not
- Keep the Terraform code as the reference state, so the lab can be rebuilt
- Each team member uses their own LocalStack token, stored in a local `.env` file that is git-ignored; if a token is ever shared, use a channel meant for secrets and rotate it at the end of the project
- Record every command and output, with secrets removed; sanitise debug logs before sharing
- Sanitise any data before giving it to the AI assistant

## 7. Data handling

- Lab data only (4 sample shipments); no real data present
- Evidence is stored in the project repository; check for secrets before committing

## 8. Incident handling

If a tool reaches a real endpoint, a token is exposed, or something unexpected breaks: stop immediately, note the time and command, and inform the supervisor. A leaked token is revoked first, then handled.

## 9. Reporting

Deliverables: cloud cartography, vulnerability table with evidence and risk rating, final audit report.

## 10. Validation

| Name | Role | Signature / date |
|---|---|---|
| BAZAR Ilham | Team | |
| BELLAFRIKH Zaynab | Team | |
| DRIDDER Badr eddine | Team | |
| SALIHI Yassine | Team | |
| Pr. SADQI Yassine | Supervisor | |
