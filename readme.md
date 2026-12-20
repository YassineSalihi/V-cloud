# PoC-lstk: Ethical Hacking of a Cloud Platform (LocalStack)

Lab environment for **Project 7**: security audit and ethical pentest of a simulated AWS cloud, first with classic tools, then AI-assisted.

## Scope (Rules of Engagement)
- Target: local LocalStack environment only, no real AWS account.
- Testing is limited to the resources deployed in this lab.

## Structure
- `compose.yml`: starts LocalStack
- `nexacloud/application/`: target app (Terraform + Lambda + frontend), based on
  [sample-terraform-fullstack-serverless-shipment-app](https://github.com/localstack-samples/sample-terraform-fullstack-serverless-shipment-app) (branch `master`, upstream history removed)
- `localstack-data/`: runtime state (git-ignored)

## Quick start
```bash
docker compose -f compose.yml up -d     # start LocalStack
cd nexacloud/application/terraform
# deploy the infrastructure with Terraform (see the app's README)
```

## Audit tools
Prowler, ScoutSuite, Checkov, Trivy, plus an AI assistant for config and IAM review.

## Deliverables
- Cloud infrastructure map and attack surface
- Vulnerability table with evidence and risk rating
- Corrective recommendations and audit report

## License
The app code keeps its original license (see `nexacloud/application/LICENSE`).
