"""Offline helper tools that render existing run data as documentation.

These scripts take saved JSON logs and emit text, Mermaid, or SVG. They never
call AWS, open a network socket, or import boto3 — a property the tests assert.
They are deliberately outside ``src/`` and ``suites/``: they are reporting
helpers for the docs, not part of the enforcement code.
"""
