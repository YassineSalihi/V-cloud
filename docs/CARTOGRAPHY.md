# Cloud Cartography: NexaCloud shipment app (LocalStack)

**Environment:** LocalStack (pro edition) on a local VM, account `000000000000`, region `us-east-1`
**Source of truth:** Terraform state (21 entries) and `compose.yml`, cross-checked with live resources via `lstk aws`

## 1. Architecture and data flow

```mermaid
flowchart LR
    U([User / Frontend]) -->|upload picture| B1[(S3: shipment-picture-bucket)]
    B1 -->|ObjectCreated:*| L[Lambda: shipment-picture-lambda-validator<br/>java17, 512 MB, 60 s]
    B2[(S3: lambda-validator-bucket<br/>code)] -.->|deployment package| L
    L -.->|assumes| R{{IAM: lambda_exec_role}}
    L -.->|publish, inferred| T[[SNS: update_shipment_picture_topic]]
    T -->|sqs subscription| Q[[SQS: update_shipment_picture_queue]]
    Q -.->|consumed by app, to confirm| A[Application backend, to confirm]
    A -.-> D[(DynamoDB: shipment, 4 items)]
    G((LocalStack gateway<br/>127.0.0.1:4566)) -.-|serves all APIs| B1
```

Solid arrows are confirmed by configuration. Dotted arrows or "to confirm" mean inferred.

## 2. Resource inventory

| Type | Name | Purpose | Key configuration |
|---|---|---|---|
| S3 | `shipment-picture-bucket-capable-gorilla` | Shipment pictures | Public access blocked, private ACL, no bucket policy, SSE AES256, versioning and logging off |
| S3 | `shipment-picture-lambda-validator-bucket-capable-gorilla` | Lambda code | Public access blocked, private ACL, SSE AES256 |
| Lambda | `shipment-picture-lambda-validator` | Validates uploaded pictures | Java 17, 512 MB, 60 s, x86_64, no tracing |
| IAM role | `lambda_exec_role` | Lambda identity | Trust: `lambda.amazonaws.com`; inline policy `lambda_exec_policy`; managed policy `AmazonS3FullAccess` |
| SNS | `update_shipment_picture_topic` | Notifications | 1 live subscription (SQS) |
| SQS | `update_shipment_picture_queue` | Message buffer | Managed SSE, retention 4 days, queue policy allows SendMessage from the topic |
| DynamoDB | `shipment` | Shipment records | 4 items (shipment1 to shipment4) |

## 3. Trust relationships and permissions

| Source | Target | Mechanism | Permission |
|---|---|---|---|
| S3 picture bucket | Lambda | Bucket notification + Lambda permission | `ObjectCreated:*`, no prefix or suffix filter |
| Lambda | `lambda_exec_role` | `sts:AssumeRole` | Trust policy for the Lambda service |
| `lambda_exec_role` | S3 picture bucket, SNS topic | Inline policy | `s3:GetObject`, `s3:PutObject`, `sns:Publish`; log actions on all log groups |
| `lambda_exec_role` | All S3 | Managed policy | `AmazonS3FullAccess` |
| SNS topic | SQS queue | Subscription + queue policy | `sqs:SendMessage` restricted by `aws:SourceArn` |

## 4. Exposure surface

| Entry point | Reachable from | Notes |
|---|---|---|
| LocalStack gateway `127.0.0.1:4566` | VM loopback only | Ports are bound to 127.0.0.1, so not reachable from the network; authentication not yet tested (to verify) |
| S3 picture bucket (upload) | Any caller with credentials | Not public; upload triggers the Lambda |
| SNS topic | Principals allowed by the default topic policy | `Principal: *` limited by `AWS:SourceOwner` |
| SQS queue | The SNS topic | Send restricted by `aws:SourceArn` |
| Lambda | S3 notification; direct invoke via API (to verify) | |
| DynamoDB | Credentialed API calls | |
| Frontend (`shipment-list-frontend`) | To confirm | Not in Terraform state; its API path is unknown |

## 5. Lab infrastructure (supports the simulation, not part of the audited app)

Source: `compose.yml`.

| Element | Value | Note |
|---|---|---|
| Container / image | `nexacloud-localstack` / `localstack/localstack-pro:latest` | Tag `latest` is not pinned, so behaviour can change between pulls |
| Published ports | `127.0.0.1:4566`, `127.0.0.1:4510-4559` | Loopback only |
| Auth token | Read from the `LOCALSTACK_AUTH_TOKEN` environment variable (`.env`, not committed) | Not stored in the repository |
| Persistence | `PERSISTENCE=1`, volume `./localstack-data` (git-ignored) | State survives restarts |
| Debug logging | `DEBUG=1` | Logs may contain request details; sanitise before sharing |
| Docker socket | `/var/run/docker.sock` mounted into the container | Needed to run Lambda containers; gives the container control of the host's Docker. Accepted risk of the lab setup, outside the audit scope |

## 6. References outside the lab

- `SNS_TOPIC_ARN_PROD` in the Lambda environment points to account `932043840972` (outside the lab, out of scope).

## 7. To confirm

- Which component consumes the SQS queue and writes to DynamoDB
- How the frontend reaches the data
- Why Terraform lists 2 SNS subscriptions but one is live
- Whether IAM is enforced in this LocalStack instance
