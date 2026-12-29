"""The support assistant, which answers customer questions behind a Bedrock
guardrail. The live Bedrock call is deferred (it needs an AWS account and a
deployed guardrail); the code and its mockable seam ship now and are tested
offline with a fake Bedrock client."""
