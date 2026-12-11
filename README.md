# POLICY SHIELD — Configurable Text Safety Gate

A small policy engine that detects common sensitive-data patterns and applies allow, redact, or block actions with an auditable result.

## Features
- Detect email addresses, payment-card-like sequences, and credential assignments.
- Choose redact or block behaviour per rule.
- Return structured findings and transformed text.
- Load policy configuration from JSON.

## Run
```bash
python -m unittest discover -s tests -v
python main.py inspect samples/message.txt
python main.py inspect samples/message.txt --policy policy.json
```
Python 3.10+, standard library only. Sample data is synthetic. Author: Anike-Moses Melie Jesse. MIT License.
