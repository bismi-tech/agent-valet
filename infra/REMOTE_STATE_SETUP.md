# Terraform Remote State Setup (S3 + DynamoDB)

This guide walks you through setting up remote Terraform state with S3 storage and DynamoDB locking.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                   Your Development Machine                  │
│                   (Terraform CLI)                           │
└─────────────────┬───────────────────────────────────────────┘
                  │
        ┌─────────┴──────────┐
        │                    │
        v                    v
   ┌──────────┐         ┌──────────────────┐
   │  S3      │         │  DynamoDB        │
   │  Bucket  │         │  Lock Table      │
   │  (State) │         │  (Lock State)    │
   └──────────┘         └──────────────────┘
```

**Benefits:**
- ✅ Team collaboration (shared state)
- ✅ State locking (prevents concurrent modifications)
- ✅ Version history (S3 versioning)
- ✅ Encrypted at rest
- ✅ Centralized state management

## Step 1: Bootstrap (One-time Setup)

Create the S3 bucket and DynamoDB table that will hold the state:

```bash
cd infra

# Replace <YOUR_LAB_ACCOUNT_ID> with your actual AWS account ID
# Example: 123456789012

terraform init

# Apply only the bootstrap resources (state bucket + lock table)
terraform apply -target=aws_s3_bucket.terraform_state \
                 -target=aws_dynamodb_table.terraform_locks
```

This creates:
- **S3 Bucket:** `agent-valet-tfstate-<ACCOUNT_ID>`
  - Versioning enabled (recover old states)
  - Public access blocked
  - Encryption enabled (AES256)
  
- **DynamoDB Table:** `agent-valet-tfstate-lock`
  - Point-in-time recovery enabled
  - Automatic cleanup of expired locks

## Step 2: Configure Backend

Update `infra/backend.tf`:

```hcl
terraform {
  backend "s3" {
    bucket         = "agent-valet-tfstate-123456789012"  # ← Your account ID
    key            = "prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "agent-valet-tfstate-lock"
  }
}
```

## Step 3: Migrate to Remote State

Terraform will detect that you want to switch to remote state and offer to migrate:

```bash
cd infra
terraform init
```

**Output:**
```
Do you want to copy existing state to the new backend?
```

Type `yes` to migrate your current local state to S3.

```
Acquiring state lock... OK
Successfully configured the backend "s3"!
Terraform has been successfully initialized!
```

Your state is now stored remotely! ✅

## Step 4: Verify

Check that Terraform is using remote state:

```bash
# This should show state stored in S3 (not local file)
terraform state list

# List objects in your state bucket
aws s3 ls s3://agent-valet-tfstate-<ACCOUNT_ID>/
```

## Day-to-Day Usage

After setup, everything works automatically:

```bash
# Pull latest state from S3, apply changes, push back
terraform plan
terraform apply

# Terraform automatically:
# 1. Acquires lock in DynamoDB (prevents concurrent runs)
# 2. Pulls state from S3
# 3. Applies changes
# 4. Pushes updated state back to S3
# 5. Releases DynamoDB lock
```

## State Locking in Action

When you run `terraform apply`:

```
Acquiring state lock... (this uses DynamoDB)
...
Releasing state lock...
```

If another team member tries to run Terraform at the same time:

```
Error acquiring the state lock: resource temporarily unavailable
(They'll wait or be forced to stop the other run)
```

To force-unlock (emergency only):

```bash
terraform force-unlock <LOCK_ID>
```

## Backup & Recovery

**Your state is versioned in S3:**

```bash
# List all versions of your state file
aws s3api list-object-versions \
  --bucket agent-valet-tfstate-<ACCOUNT_ID> \
  --prefix prod/

# Restore an old version
aws s3api get-object \
  --bucket agent-valet-tfstate-<ACCOUNT_ID> \
  --key prod/terraform.tfstate \
  --version-id <VERSION_ID> \
  terraform.tfstate.backup
```

## Security Best Practices

1. **Enable MFA Delete** (production only):
   ```bash
   aws s3api put-bucket-versioning \
     --bucket agent-valet-tfstate-<ACCOUNT_ID> \
     --versioning-configuration Status=Enabled,MFADelete=Enabled \
     --mfa "arn:aws:iam::<ACCOUNT_ID>:mfa/root-account-mfa-device <MFA_TOKEN>"
   ```

2. **Restrict IAM Access:**
   ```json
   {
     "Effect": "Allow",
     "Action": [
       "s3:GetObject",
       "s3:PutObject",
       "s3:DeleteObject"
     ],
     "Resource": "arn:aws:s3:::agent-valet-tfstate-*/*"
   }
   ```

3. **Enable CloudTrail** (already set up in main.tf)
   - All state modifications are logged

4. **Never:**
   - ❌ Commit terraform.tfstate to git
   - ❌ Share state file manually
   - ❌ Disable encryption
   - ❌ Make S3 bucket public

## Cleanup (if needed)

To go back to local state (not recommended):

```bash
# Update backend.tf to use local backend (see commented section)
terraform init -migrate-state

# Remove remote infrastructure
terraform destroy -target=aws_s3_bucket.terraform_state \
                   -target=aws_dynamodb_table.terraform_locks
```

## Troubleshooting

**"Error: bucket already exists in another AWS account"**
- Bucket names are globally unique. Use a different suffix.

**"NoSuchBucket: The specified bucket does not exist"**
- Run bootstrap step first to create the bucket.

**"DynamoDB table not found"**
- Verify the table name in backend.tf matches bootstrap.tf output.

**State lock stuck**
- Check CloudWatch logs in DynamoDB
- Use `terraform force-unlock` as last resort
- Check for crashed terraform processes

## Files

- `bootstrap.tf` - Creates S3 bucket + DynamoDB table
- `backend.tf` - Configures Terraform to use remote state
- `main.tf` - Your infrastructure code (unchanged)
- `terraform.tfstate` - Local state (can be deleted after migration)

## References

- [Terraform S3 Backend Docs](https://www.terraform.io/language/settings/backends/s3)
- [Terraform State Locking](https://www.terraform.io/language/state/locking)
- [AWS S3 Bucket Versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html)
