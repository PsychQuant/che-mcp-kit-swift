# che-mcp-kit-swift

Shared building blocks for PsychQuant's macOS MCP servers written in Swift, such as
[`che-ical-mcp`](https://github.com/PsychQuant/che-ical-mcp). Each server used to carry
its own copy of this code, and security fixes landed in one copy but not the others.
This package is meant to be the single copy they all depend on; servers are moving to it
one at a time.

Library product: `CheMCPKit`. Requires macOS 15 and Swift 6.2.3 or later. It also builds on Linux (Ubuntu 24.04, Swift
6.4.2), without `SelfUpdate` and `SystemSignatureVerifier`, which replace a signed macOS binary. It brings
[`modelcontextprotocol/swift-sdk`](https://github.com/modelcontextprotocol/swift-sdk) 1.x with it: a server depends on
this package only, `import CheMCPKit` includes `MCP`, and the allowed range of the SDK stands in one place. The
`Package.resolved` of each server picks the version. Version 0.2.1 is the last one for macOS 14 and swift-sdk 0.12.

```swift
.package(url: "https://github.com/PsychQuant/che-mcp-kit-swift.git", .upToNextMinor(from: "0.3.0"))
```

## A server

```swift
import CheMCPKit

let server = Server(name: "my-server", version: "1.0.0", capabilities: .init(tools: .init()))
await server.setHandler(for: ListTools.self) { _, _ in .init(tools: tools) }
await server.setHandler(for: CallTool.self) { params, _ in try await call(params) }
await StdioServer.run(server)
```

It serves MCP 2026-07-28 and the older revisions back to 2024-11-05. Several requests can run at the same time: a tool
that reads a file, waits, and writes it back has to protect the file itself.

## Upgrading from 0.2.1

- The public API uses types of the SDK, so a server moves to swift-sdk 1.0 in the same step. Its
  [migration guide](https://github.com/modelcontextprotocol/swift-sdk/blob/main/docs/migration.md) lists the new names.
- Remove the dependency on `swift-sdk` from the server's `Package.swift`.
- `import CheMCPKit` now brings the names of `MCP` with it. A few exist in other frameworks as well: `Notification` and
  `Method` (Foundation, AppKit), `Empty` (Combine), `Tool` and `Prompt` (FoundationModels). Write
  `Foundation.Notification` where the compiler calls the name ambiguous.
- `CLIRunner.ErrorFormatter` is `@Sendable`.

## Contents

| Component | What it does |
|---|---|
| `StdioServer.run` | Runs a server on standard input and output until the input ends, then ends the process through `Shutdown`. The status is 0, also when nobody read the answers, or 1 with the reason on stderr when the input cannot be read or a request had no answer within 30 seconds. SIGTERM, SIGINT and SIGHUP end it with 0 and clean-up; call `Shutdown.installSignalHandlers` before it for another policy. An idle server is not scheduled at all; swift-sdk before 1.0 woke up every 10 ms. |
| `AnsweringTransport` | Used by `StdioServer`. Holds the end of the input back until every request read so far has its answer; the SDK alone cancels them. A question to a client that is gone gets an error at once. |
| `SelfUpdate` | `--self-update`: fetch the latest GitHub release, check its SHA-256 companion, verify the Developer ID signature and notarization, then atomically replace the running binary. The download is written as a new file in a private staging directory (0700; inherited ACL entries removed where the volume supports ACLs, and the update refuses if they cannot be), opened once without following symlinks, hashed and `chmod`-ed through that descriptor, and must still be the same file after the signature check and before `rename(2)`. That keeps out accounts with no write access to the install directory and accounts that can only add entries to it (sticky `+t`). The same user, and any account that can remove or rename entries in the install directory, are outside this boundary: they could replace the installed binary directly. Everything project-specific comes in through `SelfUpdate.Configuration`. |
| `SystemSignatureVerifier` | `codesign` designated-requirement check pinned to one Developer ID team, plus `spctl` notarization check, both with timeouts. |
| `SelfUpdate.compareVersions` | SemVer 2.0.0 §11 precedence (pre-releases sort below the release). |
| `CLIRunner` | `--cli <tool> --key value` / positional JSON / stdin JSON → one tool call through any `CLIToolExecutor`. String-typed schema parameters keep their text verbatim. Failures print the shared error envelope, or a server's own line via `errorFormatter:` when it already has an established `--cli` output format. |
| `ErrorSanitizer`, `ErrorEnvelope`, `TrustedErrorMessage`, `CodedError` | Keep framework error text out of responses, escape stderr, and emit `{"error":{"code","message"}}`. |
| `formatJSON` | JSON responses that throw instead of crashing on non-serializable values. |
| `BinaryPathResolver` | Resolve `argv[0]` (symlinks, bare names via `$PATH`) to the real binary path. |
| `Shutdown` | One exit path for signals, CLI completion and server end, so cleanup runs exactly once. |

Release scripts (signing, notarization, `.mcpb` packing) stay in each server's repo.

## Tests

```bash
swift test
```

Two tests exercise a real signed and notarized binary and are skipped by default. Point
`CHE_MCP_KIT_SIGNED_FIXTURE` at one (network access is needed for the notarization check):

```bash
CHE_MCP_KIT_SIGNED_FIXTURE=/path/to/a/notarized/binary swift test --filter SignatureVerifierTests
```

## License

MIT
