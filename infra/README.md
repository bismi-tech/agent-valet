# Lab account bootstrap

## Manual prerequisites (cannot be automated)

1. MFA enabled on the root user
2. An IAM admin user with an access key, configured as:
   `aws configure --profile cs6727-lab`

## Apply

```bash
cp terraform.tfvars.example terraform.tfvars   # fill in real values
terraform init
terraform plan
terraform apply
```

`terraform.tfvars` is gitignored — it holds your account ID and email.

## What this creates

- Monthly budget with alerts at 50% / 80% / 100%
- CloudTrail (management events, multi-region, log-file validation on)
- An S3 bucket for trail logs, public access blocked

CloudTrail is not optional: it is the data source for the permission-overgrant
metric, which compares what an envelope granted against what a task actually
used.

## Safety

The provider sets `allowed_account_ids`, so Terraform refuses to run if the
active credentials resolve to any account other than the lab.
