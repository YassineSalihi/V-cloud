#!/usr/bin/env bash
# Usage: ./seed-iam.sh          create test IAM data in LocalStack
#        ./seed-iam.sh clean    remove what this script created
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
unset AWS_SESSION_TOKEN AWS_PROFILE
EP="${ENDPOINT:-http://localhost:4566}"
ACC=$(aws --endpoint-url="$EP" sts get-caller-identity --query Account --output text) || { echo "LocalStack unreachable at $EP" >&2; exit 1; }
iam() { aws --endpoint-url="$EP" iam "$@"; }
# run a command, ignore "already exists", show every other error
try() { local out; out=$("$@" 2>&1) || [[ $out == *EntityAlreadyExists* ]] || echo "ERROR: $out" >&2; }

GROUPS_LIST="admins developers testers data auditors"
declare -A ACTIONS=(
  [admins]='"*"'
  [developers]='"s3:*","sqs:*","lambda:*","logs:*"'
  [testers]='"s3:GetObject","s3:ListBucket","s3:ListAllMyBuckets","sqs:SendMessage","sqs:ReceiveMessage","sqs:ListQueues"'
  [data]='"s3:*","dynamodb:*"'
  [auditors]='"iam:Get*","iam:List*","s3:ListAllMyBuckets","logs:Describe*"'
)
declare -A ROLES=([lambda-exec]=lambda.amazonaws.com [ec2-app]=ec2.amazonaws.com [audit]=root)
declare -A ROLE_POLICY=([lambda-exec]=developers [ec2-app]=data [audit]=auditors)

if [[ $1 == clean ]]; then
  for g in $GROUPS_LIST; do
    for i in 1 2 3 4 5; do
      u="$g-user$i"
      for k in $(iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null); do
        iam delete-access-key --user-name "$u" --access-key-id "$k"
      done
      iam remove-user-from-group --group-name "$g" --user-name "$u" 2>/dev/null
      iam delete-user --user-name "$u" 2>/dev/null
    done
  done
  for r in "${!ROLES[@]}"; do
    iam detach-role-policy --role-name "$r-role" --policy-arn "arn:aws:iam::$ACC:policy/seed-${ROLE_POLICY[$r]}" 2>/dev/null
    iam delete-role --role-name "$r-role" 2>/dev/null
  done
  iam delete-user --user-name noperm-user 2>/dev/null
  for g in $GROUPS_LIST; do
    arn="arn:aws:iam::$ACC:policy/seed-$g"
    iam detach-group-policy --group-name "$g" --policy-arn "$arn" 2>/dev/null
    iam delete-group --group-name "$g" 2>/dev/null
    iam delete-policy --policy-arn "$arn" 2>/dev/null
  done
  echo "Cleaned."; exit 0
fi

for g in $GROUPS_LIST; do
  arn="arn:aws:iam::$ACC:policy/seed-$g"
  try iam create-group --group-name "$g"
  try iam create-policy --policy-name "seed-$g" --policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[${ACTIONS[$g]}],\"Resource\":\"*\"}]}"
  try iam attach-group-policy --group-name "$g" --policy-arn "$arn"
  for i in 1 2 3 4 5; do
    try iam create-user --user-name "$g-user$i"
    try iam add-user-to-group --group-name "$g" --user-name "$g-user$i"
  done
  echo "group $g: done"
done
try iam create-user --user-name noperm-user

for r in "${!ROLES[@]}"; do
  if [[ ${ROLES[$r]} == root ]]; then principal="{\"AWS\":\"arn:aws:iam::$ACC:root\"}"
  else principal="{\"Service\":\"${ROLES[$r]}\"}"; fi
  try iam create-role --role-name "$r-role" --assume-role-policy-document \
    "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":$principal,\"Action\":\"sts:AssumeRole\"}]}"
  try iam attach-role-policy --role-name "$r-role" --policy-arn "arn:aws:iam::$ACC:policy/seed-${ROLE_POLICY[$r]}"
done

# one ready-to-use CLI profile per group (only if not already configured)
for u in admins-user1 developers-user1 testers-user1 data-user1 auditors-user1 noperm-user; do
  aws configure get aws_access_key_id --profile "$u" >/dev/null 2>&1 && continue
  read -r key secret < <(iam create-access-key --user-name "$u" \
    --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)
  aws configure set aws_access_key_id "$key" --profile "$u"
  aws configure set aws_secret_access_key "$secret" --profile "$u"
  aws configure set region us-east-1 --profile "$u"
done
echo "Seed complete."
