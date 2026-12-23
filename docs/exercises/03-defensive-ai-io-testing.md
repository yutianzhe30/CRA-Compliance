# Starter Exercise 3: Defensive Testing of AI Input and Output Handling

## Objective

Design and run a small, deterministic test suite for an AI-assisted feature (for example, a script that summarizes CRA compliance reports or release notes) focusing strictly on **input validation** and **output sanitization** before any output reaches a user, file, or shell command.

## Task

Create a small module + test script under `handson-project/ai-io-guard/` with:

1. **A stubbed or mocked AI handler** (so tests run deterministically offline without API keys) that returns controlled strings simulating untrusted model output.
2. **Input checks** covering:
   - Empty input and oversized input (> configured max byte/character limit).
   - Untrusted delimiter/control-character payloads attempting to override the wrapper format.
   - Invalid encoding or unexpected structured-data types.
3. **Output checks** covering:
   - Strict schema validation (reject unknown keys or wrong field types when expecting JSON).
   - Rejection or escaping of unsafe URL schemes (`javascript:`, `data:`) or HTML/script tags before rendering Markdown/HTML.
   - Guarantee that model output is **never** passed directly to `eval`, `exec`, or `subprocess(..., shell=True)`.
   - Redaction of synthetic secret-like strings (e.g., fake `TEST_API_KEY=...` tokens) before logging.

## Completion Check

You are done when all of the following are true:

- [ ] At least 8 automated unit tests run locally with zero network calls and pass (`python -m unittest` or `pytest`).
- [ ] The suite includes at least 3 input-boundary tests (empty, oversized, malformed/control chars) and 3 output-safety tests (schema mismatch, unsafe scheme/markup, secret redaction).
- [ ] Every negative test fails cleanly with a typed validation error or sanitized value—never an unhandled traceback or code execution.
- [ ] You can explain one case your tests **do not** prevent (e.g., subtle factual hallucination inside a valid JSON string).
