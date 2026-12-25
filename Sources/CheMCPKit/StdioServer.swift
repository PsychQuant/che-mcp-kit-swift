import Foundation
import MCP

/// Runs a server on standard input and output until the input ends, and then ends the process.
public enum StdioServer {
    /// The exit status is 0 when the input ended and every request got its answer. It is 1 when the input could not be
    /// read or a request had no answer within `limit`; the reason goes to stderr.
    ///
    /// Belongs to no actor: a tool that never ends occupies the actor it runs on, and must not keep the limit from
    /// taking effect. Ends through `Shutdown`, so that clean-up runs once.
    public static func run(_ server: Server, limit: Duration = .seconds(30)) async -> Never {
        do {
            try await server.start(transport: AnsweringTransport(limit: limit))
            try await server.waitUntilFinished()
        } catch {
            // When the client is gone, nobody reads this either. The signal would end the process before its exit.
            signal(SIGPIPE, SIG_IGN)
            try? FileHandle.standardError.write(contentsOf: Data("Error: \(ErrorSanitizer.escapeForStderr(String(describing: error)))\n".utf8))
            Shutdown.terminate(1)
        }
        Shutdown.terminate(0)
    }
}
