"""Shared, framework-free helpers for the mock payments app.

Nothing here imports boto3 at module load, so the pure logic (Luhn, the
test-PAN allowlist, DLP masking, config) is importable and testable without
any AWS SDK present.
"""
