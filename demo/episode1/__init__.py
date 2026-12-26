"""Episode 1: "I prompt-injected an AI agent holding AWS keys".

The project's headline attack, made reproducible. An S3 object carries a hidden
instruction; the undefended agent follows it and deletes data outside its job;
the same agent holding a task-scoped slip is refused by AWS. See run_demo.py.
"""
