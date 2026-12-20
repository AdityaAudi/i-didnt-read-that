# Security

i-didnt-read-that is a safety tool, so a way to get a risky action auto-allowed counts as a security bug.

**Please report bypasses privately** through GitHub's [private vulnerability reporting](https://github.com/AdityaAudi/i-didnt-read-that/security/advisories/new), not as a public issue. Include the exact command or tool call, what the hook decided, and what you expected.

What counts:
- A command or edit that is auto-allowed but can delete data, run untrusted code, leak a secret or reach the network
- Anything that makes the hook crash *into* "allow" (crashes are supposed to fall back to your normal prompt)
- A way to skip the commit check without the user knowing

What doesn't: a safe command that prompts when it shouldn't. That's a normal [misclassified command](https://github.com/AdityaAudi/i-didnt-read-that/issues/new?template=misclassified-command.md) issue.

This is a rules-based guardrail, not a sandbox. For strong isolation, also run your agent in a container.
