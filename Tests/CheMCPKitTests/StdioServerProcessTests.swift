import Foundation
import Testing

/// Runs a built server the way an MCP client does: newline-delimited JSON over its standard input and output.
@Suite(.serialized)
struct StdioServerProcessTests {
    /// swift-sdk before 1.0.0 polled standard input every 10 ms, so every idle server kept waking up.
    ///
    /// Not a timing test. It asks for one interval in which the server was not scheduled at all, which a server that is
    /// blocked until input arrives gives however busy the Mac is.
    @Test func `An idle server stops being scheduled until input arrives`() throws {
        let server = try ServerProcess()
        try server.initialize()
        var switches: [Int32] = []
        for _ in 0..<20 where switches.last != 0 {
            let before = try server.contextSwitches()
            Thread.sleep(forTimeInterval: 0.5)
            switches.append(try server.contextSwitches() - before)
        }
        #expect(switches.last == 0, "The idle server ran in every interval; context switches in each: \(switches)")
        // Quiet because it waits, not because it is stuck.
        #expect(try server.request("ping")["result"] != nil)
        #expect(try server.finish() == 0)
    }

    @Test func `Requests are answered when the input ends right after them`() throws {
        let server = try ServerProcess()
        let answers = try server.answers(toLast: [ServerProcess.initialization(id: 1)] + (2...21).map {
            ["jsonrpc": "2.0", "id": $0, "method": "tools/list"]
        })
        #expect(Set(answers.compactMap { $0["id"] as? Int }) == Set(1...21))
        #expect(answers.allSatisfy { $0["result"] != nil })
        #expect(try server.finish() == 0)
    }

    @Test func `The server ends with 1 when it cannot read its input`() throws {
        let directory = open("/", O_RDONLY)
        try #require(directory >= 0)
        let server = try ServerProcess(standardInput: FileHandle(fileDescriptor: directory, closeOnDealloc: true))
        #expect(try server.finish() == 1)
    }

    /// Nobody reads the output or the error output when the client is gone.
    @Test(arguments: ["wait", "block"], [false, true])
    func `The server gives up on tools that do not end`(tool: String, clientIsGone: Bool) throws {
        let errors = Pipe()
        let server = try ServerProcess(["short limit"], standardError: errors)
        try server.initialize()
        // One for each thread that Swift runs tasks on, and more.
        for id in 100..<(110 + ProcessInfo.processInfo.activeProcessorCount) {
            try server.send(["jsonrpc": "2.0", "id": id, "method": "tools/call", "params": ["name": tool]])
        }
        Thread.sleep(forTimeInterval: 0.5)   // the tools hold every thread before the input ends
        if clientIsGone {
            try server.stopReading()
            try errors.fileHandleForReading.close()
        }
        let start = Date()
        #expect(try server.finish() == 1)
        #expect(Date().timeIntervalSince(start) < 25, "far below the default limit and the time that the tools take")
        guard !clientIsGone else { return }
        let reason = String(decoding: errors.fileHandleForReading.availableData, as: UTF8.self)
        #expect(reason.hasPrefix("Error: ") && reason.contains("Input ended"), "\(reason)")
    }

    /// The error output is a full pipe that nobody reads.
    @Test func `The server ends when it cannot write why`() throws {
        let errors = Pipe()
        let writer = errors.fileHandleForWriting.fileDescriptor
        _ = fcntl(writer, F_SETFL, O_NONBLOCK)
        while write(writer, [UInt8](repeating: 0, count: 4096), 4096) > 0 {}
        _ = fcntl(writer, F_SETFL, 0)
        let server = try ServerProcess(["short limit"], standardError: errors)
        try server.initialize()
        try server.send(["jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": ["name": "wait"]])
        #expect(try server.finish() == 1)
        withExtendedLifetime(errors) {}
    }

    /// The client is gone, so nobody can answer the question of the tool.
    @Test(arguments: [false, true])
    func `A tool that asks the client ends with the input`(inputEndsFirst: Bool) throws {
        let server = try ServerProcess()
        try server.initialize(capabilities: ["elicitation": [String: Any]()])
        try server.send(["jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": ["name": "ask"]])
        if !inputEndsFirst { #expect(try server.nextAnswer()["method"] as? String == "elicitation/create") }
        let start = Date()
        let rest = try server.remainingMessages()
        #expect(rest.contains { $0["id"] as? Int == 9 && ($0["result"] != nil || $0["error"] != nil) }, "\(rest)")
        #expect(try server.finish() == 0)
        #expect(Date().timeIntervalSince(start) < 25)
    }

    @Test(arguments: [SIGTERM, SIGINT, SIGHUP])
    func `A signal ends the server with 0`(signal: Int32) throws {
        let server = try ServerProcess()
        try server.initialize()
        #expect(try server.finish(signal: signal) == 0)
    }

    /// Clients of older revisions open the connection with `initialize`.
    @Test(arguments: ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"])
    func `Older protocol versions are served`(version: String) throws {
        let server = try ServerProcess()
        #expect(try server.initialize(protocolVersion: version) == version)
        #expect(try server.request("tools/list")["result"] != nil)
        #expect(try server.finish() == 0)
    }

    /// 2026-07-28 has no handshake: every request names the version.
    @Test func `The version 2026-07-28 is served`() throws {
        let server = try ServerProcess()
        let discovery = try #require(try server.request("server/discover", params: Self.stateless)["result"] as? [String: Any])
        #expect((discovery["supportedVersions"] as? [String])?.contains("2026-07-28") == true)
        let list = try #require(try server.request("tools/list", params: Self.stateless)["result"] as? [String: Any])
        #expect((list["tools"] as? [[String: Any]])?.first?["name"] as? String == "wait")
        #expect(try server.finish() == 0)
    }

    /// A subscription runs until the input ends. Waiting for its answer would take the whole limit, and the server would
    /// report a failure; ending at once would lose the last messages.
    @Test func `An open subscription ends with the input`() throws {
        let server = try ServerProcess()
        try server.send(Self.subscription(to: ["toolsListChanged": true]))
        #expect(try server.nextAnswer()["method"] as? String == "notifications/subscriptions/acknowledged")
        let start = Date()
        let rest = try server.remainingMessages()
        #expect(rest.contains { $0["id"] as? Int == 9 && $0["result"] != nil }, "\(rest)")
        #expect(try server.finish() == 0)
        #expect(Date().timeIntervalSince(start) < 25)
    }

    /// The input ends right after the request.
    @Test(arguments: [true, false])
    func `A subscription is acknowledged or refused`(isValid: Bool) throws {
        for _ in 0..<10 {
            let server = try ServerProcess()
            try server.send(Self.subscription(to: isValid ? ["toolsListChanged": true] : 5))
            let messages = try server.remainingMessages()
            #expect(messages.contains { isValid ? $0["method"] as? String == "notifications/subscriptions/acknowledged" : $0["error"] != nil }, "\(messages)")
            #expect(try server.finish() == 0)
        }
    }

    private static func subscription(to notifications: Any) -> [String: Any] {
        var params = stateless
        params["notifications"] = notifications
        return ["jsonrpc": "2.0", "id": 9, "method": "subscriptions/listen", "params": params]
    }

    private static var stateless: [String: Any] { ["_meta": [
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": [String: Any](),
    ]] }
}

/// One server process and the client side of its connection.
private final class ServerProcess {
    private struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    /// Ends a hung test. Far above any answer time, so that a busy Mac does not reach it.
    private static let hangLimit: TimeInterval = 180

    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var unread = Data()
    private var lastID = 0

    /// - Parameter standardInput: What the server reads instead of the messages of this client.
    /// - Parameter standardError: Where the server writes its errors. Nobody reads them by default.
    init(_ arguments: [String] = [], standardInput: FileHandle? = nil, standardError: Any = FileHandle.nullDevice) throws {
        process.arguments = arguments
        #if canImport(Darwin)
        let products = Bundle(for: ServerProcess.self).bundleURL.deletingLastPathComponent()
        #else
        let products = Bundle.main.bundleURL   // the test runner is an executable next to the fixture
        #endif
        process.executableURL = products.appending(path: "StdioServerFixture")
        process.standardInput = standardInput ?? input
        process.standardOutput = output
        process.standardError = standardError
        // A write to a server that has ended then throws, instead of ending the test run with SIGPIPE.
        #if canImport(Darwin)
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        #else
        _ = signal(SIGPIPE, SIG_IGN)
        #endif
        try process.run()
    }

    deinit {
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }

    /// Performs the handshake and returns the protocol version the server answers.
    @discardableResult
    func initialize(protocolVersion: String = "2025-11-25", capabilities: [String: Any] = [:]) throws -> String {
        lastID += 1
        try send(Self.initialization(id: lastID, protocolVersion: protocolVersion, capabilities: capabilities))
        let response = try nextAnswer()
        try send(["jsonrpc": "2.0", "method": "notifications/initialized"])
        let result = try #require(response["result"] as? [String: Any], "\(response)")
        return try #require(result["protocolVersion"] as? String)
    }

    static func initialization(id: Int, protocolVersion: String = "2025-11-25", capabilities: [String: Any] = [:]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "method": "initialize", "params": [
            "protocolVersion": protocolVersion, "capabilities": capabilities,
            "clientInfo": ["name": "tests", "version": "1"],
        ]]
    }

    func request(_ method: String, params: [String: Any] = [:]) throws -> [String: Any] {
        lastID += 1
        try send(["jsonrpc": "2.0", "id": lastID, "method": method, "params": params])
        let response = try nextAnswer()
        try #require(response["id"] as? Int == lastID, "\(response)")
        return response
    }

    /// Sends the messages and the end of input together, and returns everything the server still answers.
    func answers(toLast messages: [[String: Any]]) throws -> [[String: Any]] {
        try input.fileHandleForWriting.write(contentsOf: messages.reduce(into: Data()) { data, message in
            data += try JSONSerialization.data(withJSONObject: message) + Data("\n".utf8)
        })
        return try remainingMessages()
    }

    /// Ends the server's input, and returns everything it still writes.
    func remainingMessages() throws -> [[String: Any]] {
        try input.fileHandleForWriting.close()
        var messages: [[String: Any]] = []
        while let line = try readLine() {
            messages.append(try #require(try JSONSerialization.jsonObject(with: line) as? [String: Any]))
        }
        return messages
    }

    func stopReading() throws {
        try output.fileHandleForReading.close()
    }

    /// Ends the server's input, unless that is done, or sends it a signal, and returns its exit status.
    func finish(signal: Int32? = nil) throws -> Int32 {
        if let signal { kill(process.processIdentifier, signal) } else { try input.fileHandleForWriting.close() }
        let deadline = Date(timeIntervalSinceNow: Self.hangLimit)
        while process.isRunning {
            guard Date() < deadline else { throw Failure(description: "The server did not exit at the end of input") }
            Thread.sleep(forTimeInterval: 0.02)
        }
        return process.terminationReason == .exit ? process.terminationStatus : -process.terminationStatus
    }

    /// How many times the kernel switched to one of the server's threads so far.
    func contextSwitches() throws -> Int32 {
        #if canImport(Darwin)
        var info = proc_taskinfo()
        let size = Int32(MemoryLayout<proc_taskinfo>.size)
        guard proc_pidinfo(process.processIdentifier, PROC_PIDTASKINFO, 0, &info, size) == size else {
            throw Failure(description: "proc_pidinfo failed: errno \(errno)")
        }
        return info.pti_csw
        #else
        let threads = "/proc/\(process.processIdentifier)/task"
        return try FileManager.default.contentsOfDirectory(atPath: threads).reduce(0) { total, thread in
            // voluntary_ctxt_switches and nonvoluntary_ctxt_switches
            try String(contentsOfFile: "\(threads)/\(thread)/status", encoding: .utf8).split(separator: "\n")
                .filter { $0.contains("ctxt_switches:") }
                .reduce(total) { $0 + (Int32($1.split(separator: "\t").last ?? "") ?? 0) }
        }
        #endif
    }

    func send(_ message: [String: Any]) throws {
        try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: message) + Data("\n".utf8))
    }

    func nextAnswer() throws -> [String: Any] {
        let line = try #require(try readLine(), "The server closed its output")
        return try #require(try JSONSerialization.jsonObject(with: line) as? [String: Any])
    }

    /// The next line of the server's output, or nil at its end.
    private func readLine() throws -> Data? {
        while true {
            if let newline = unread.firstIndex(of: UInt8(ascii: "\n")) {
                defer { unread = Data(unread[(newline + 1)...]) }
                return Data(unread[..<newline])
            }
            var descriptor = pollfd(fd: output.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&descriptor, 1, Int32(Self.hangLimit * 1000))
            if ready < 0, errno == EINTR { continue }
            guard ready > 0 else { throw Failure(description: "The server did not answer") }
            let chunk = output.fileHandleForReading.availableData
            guard !chunk.isEmpty else { return nil }
            unread.append(chunk)
        }
    }
}
