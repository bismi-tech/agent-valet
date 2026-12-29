# The token vault's customer-managed key. PANs are never stored in the clear:
# the vault asks this key for a data key (envelope encryption) and encrypts the
# PAN locally. Only the detokenizer/settlement role is granted kms:Decrypt (see
# iam.tf), so a token can only be turned back into a PAN by that one principal.

resource "aws_kms_key" "vault" {
  description             = "${local.prefix} token vault (PAN envelope encryption)"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_kms_alias" "vault" {
  name          = "alias/${local.prefix}-vault"
  target_key_id = aws_kms_key.vault.key_id
}
