# Go Staff Engineering Rules

- Keep error handling explicit with wrapped context (`fmt.Errorf("...: %w", err)`).
- Prefer small, single-purpose packages and clear interfaces defined by consumers.
- Never embed credentials, tokens, or employer-specific identifiers in portable rules.
