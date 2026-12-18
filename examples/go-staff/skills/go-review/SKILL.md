---
name: go-review
description: Structured Go code review checklist for concurrency, error wrapping, and boundary safety.
---

# Go Review Checklist

1. Verify every exported function validates boundary inputs.
2. Check error paths for silent drops or swallowed errors.
3. Confirm file paths are cleaned and confined within their expected root.
