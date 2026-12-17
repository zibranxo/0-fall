# ZeroFall+

ZeroFall+ is an unfinished prototype exploring how web request and endpoint event data might be normalized and inspected together. The repository does not contain a working WAF/EDR product, deployed anomaly detector, autonomous agent loop, or automatic patching system.

## What is in this repository

- `app.py` contains a FastAPI `/classify` stub with placeholder models. It references `extract_features` and `process_stage1`, which are not defined in that file.
- `normalization_engine.py` sketches a common schema for sample web and endpoint events.
- `rule_compiler.py` sketches ModSecurity and YARA-like rule strings; it does not install or apply rules.
- `threat_hashing.py` hashes selected event fields and simulates a ledger response in Python. It does not submit a blockchain transaction.
- `res.py` shows a sample request to the local classify endpoint.

Several files also include unfinished top-level calls with names that are not defined in the repository. This code is not ready to run as an integrated system.

## Current status

The README previously described planned components such as RoBERTa detection, multi-agent orchestration, blockchain memory, and self-healing patches as if they were implemented. Those capabilities are not demonstrated by the current files. No deployment, detection-quality benchmark, or test result is published here.
