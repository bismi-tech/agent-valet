# Three tables, matching the handlers and the offline moto fixtures:
#   orders  — token + last four + amount/payee/status (NEVER a full PAN)
#   tokens  — the vault: ciphertext + wrapped data key + nonce, keyed by token
#   tickets — support notes, DLP-masked before write
#
# All three are encrypted at rest with the vault CMK and have point-in-time
# recovery on. The tokens table is the only store that holds (encrypted) card
# data, so it sits inside the PCI scope boundary (see docs/episodes/07).

resource "aws_dynamodb_table" "orders" {
  name         = "${local.prefix}-orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"

  attribute {
    name = "order_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.vault.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "tokens" {
  name         = "${local.prefix}-tokens"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token"

  attribute {
    name = "token"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.vault.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "tickets" {
  name         = "${local.prefix}-tickets"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "ticket_id"
  range_key    = "note_id"

  attribute {
    name = "ticket_id"
    type = "S"
  }

  attribute {
    name = "note_id"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.vault.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}
