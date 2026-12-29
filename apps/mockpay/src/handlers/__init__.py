"""Lambda handlers for the mock payments API (orders, vault, refunds, support).

Each module exposes:
  * pure *core* functions that take their AWS clients and table names as
    arguments — these are what the offline moto tests drive; and
  * a thin ``handler(event, context)`` entry point that reads
    ``common.config.settings()``, builds the boto3 clients, parses the API
    Gateway proxy event and calls the core function.

No module-level boto3 client is created, so importing a handler never reaches
out to AWS.
"""
