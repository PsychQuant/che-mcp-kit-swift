import Foundation
import MCP

/// Runs an MCP server on standard input and output, for the whole life of the process.
public enum StdioServer {
    /// Serves until the input ends, and then ends the process.
    ///
    /// Requests that were read before the end are answered first (`AnsweringTransport`). The status is 0 when the input
    /// has ended, also when nobody read the answers. It is 1, with the reason on standard error, when the input cannot be
    /// read or a request had no answer in time.
    ///
    /// The process ends through `Shutdown`, so clean-up registered with `atexit` runs. SIGTERM, SIGINT and SIGHUP end it
    /// the same way with 0, unless the server has called `Shutdown.installSignalHandlers` with a policy of its own.
    ///
    /// - Parameter limit: How long a request may still take after the end of the input.
    public static func run(_ server: Server, limit: Duration = .seconds(30)) async -> Never {
        Shutdown.installSignalHandlers(policy: .server)
        do {
            try await server.start(transport: AnsweringTransport(limit: limit, onInputEnd: { endAfter(limit + grace) }))
            try await server.waitUntilFinished()
            await server.stop()   // waits until the last messages are written, such as the end of a subscription
        } catch {
            fail(String(describing: error))
        }
        Shutdown.terminate(0)
    }

    /// `AnsweringTransport` ends the wait at the limit. This is for when it cannot: tools that block every thread of
    /// Swift's pool, or a client that has stopped reading a full pipe.
    private static let grace = Duration.seconds(1)

    private static func endAfter(_ time: Duration) {
        Thread.detachNewThread {
            Thread.sleep(forTimeInterval: time / .seconds(1))
            fail("Input ended, and the server was still busy after \(time)")
        }
    }

    /// Writes from a thread of its own, because standard error can be a full pipe that nobody reads.
    private static func fail(_ reason: String) -> Never {
        // when the client is gone, the write fails instead of ending the process
        #if canImport(Darwin)
        _ = fcntl(STDERR_FILENO, F_SETNOSIGPIPE, 1)
        #else
        _ = signal(SIGPIPE, SIG_IGN)   // no such flag per descriptor here; the process is about to end
        #endif
        let written = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            try? FileHandle.standardError.write(contentsOf: Data("Error: \(ErrorSanitizer.escapeForStderr(reason))\n".utf8))
            written.signal()
        }
        _ = written.wait(timeout: .now() + 1)
        Shutdown.terminate(1)
    }
}
