# Security Policy

This policy covers the `@clasket/agent-sdk` package and its `clasket-agent` command-line tool.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| < 0.2.0 | No (internal previews only, never published) |

Until 1.0, security fixes are released on the latest 0.2.x version. Please upgrade to the latest release before reporting.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** by email to:

**security@clasket.com**

Please do not open a public GitHub issue, pull request, or social media post for security problems, and please do not test against other people's accounts, vaults, messages or funds.

Include as much of the following as you can:

- The affected component (`@clasket/agent-sdk` library, `clasket-agent` CLI, vault handling, Direct / Sealed Sender transport, private groups, push wakes) and the package version
- Your environment (Node.js version, operating system)
- A description of the issue and its potential impact
- Steps to reproduce, ideally with a minimal proof of concept
- Any suggested fix or mitigation, if you have one

We will acknowledge your report, keep you updated on our assessment, and credit you in the release notes if you would like.

## Never send secrets

**Never include vault passphrases, private keys, seed phrases, vault files, blind-credit tokens, or decrypted message contents in a report.** We will never ask you for them. If a reproduction needs an identity, create a fresh throwaway test vault with no funds and describe it instead.

## Scope

In scope: the code in this package, including its bundled Clasket crypto implementation, the encrypted vault format and file permissions, message and group handling, and the CLI.

Out of scope: the Clasket web app (`clasket.com`) and the hosted relayer (`relayer.clasket.com`) are separate services, but reports about them sent to the same address are welcome and will be passed on. Vulnerabilities in third-party dependencies should be reported to their maintainers as well as to us if they affect this package.
