import Darwin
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
    @Test(arguments: [false, true])
    func `The server gives up on a tool that does not end`(clientIsGone: Bool) throws {
        let errors = Pipe()
        let server = try ServerProcess(["short limit"], standardError: errors)
        try server.initialize()
        try server.send(["jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": ["name": "wait"]])
        if clientIsGone {
            try server.stopReading()
            try errors.fileHandleForReading.close()
        }
        #expect(try server.finish() == 1)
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

    /// A subscription has no answer before it ends, and the end of the input ends it. Waiting for its answer would take
    /// the whole limit, and the server would report a failure.
    @Test func `An open subscription does not hold the end back`() throws {
        let server = try ServerProcess()
        var params = Self.stateless
        params["notifications"] = ["toolsListChanged": true]
        try server.send(["jsonrpc": "2.0", "id": 9, "method": "subscriptions/listen", "params": params])
        #expect(try server.nextAnswer()["method"] as? String == "notifications/subscriptions/acknowledged")
        let start = Date()
        #expect(try server.finish() == 0)
        #expect(Date().timeIntervalSince(start) < 25)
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
        process.executableURL = Bundle(for: ServerProcess.self).bundleURL
            .deletingLastPathComponent().appending(path: "StdioServerFixture")
        process.standardInput = standardInput ?? input
        process.standardOutput = output
        process.standardError = standardError
        // A write to a server that has ended then throws, instead of ending the test run with SIGPIPE.
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        try process.run()
    }

    deinit {
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }

    /// Performs the handshake and returns the protocol version the server answers.
    @discardableResult
    func initialize(protocolVersion: String = "2025-11-25") throws -> String {
        lastID += 1
        try send(Self.initialization(id: lastID, protocolVersion: protocolVersion))
        let response = try nextAnswer()
        try send(["jsonrpc": "2.0", "method": "notifications/initialized"])
        let result = try #require(response["result"] as? [String: Any], "\(response)")
        return try #require(result["protocolVersion"] as? String)
    }

    static func initialization(id: Int, protocolVersion: String = "2025-11-25") -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "method": "initialize", "params": [
            "protocolVersion": protocolVersion, "capabilities": [String: Any](),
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
        try input.fileHandleForWriting.close()
        var answers: [[String: Any]] = []
        while let line = try readLine() {
            answers.append(try #require(try JSONSerialization.jsonObject(with: line) as? [String: Any]))
        }
        return answers
    }

    func stopReading() throws {
        try output.fileHandleForReading.close()
    }

    /// Ends the server's input, unless that is done, and returns its exit status.
    func finish() throws -> Int32 {
        try input.fileHandleForWriting.close()
        let deadline = Date(timeIntervalSinceNow: Self.hangLimit)
        while process.isRunning {
            guard Date() < deadline else { throw Failure(description: "The server did not exit at the end of input") }
            Thread.sleep(forTimeInterval: 0.02)
        }
        return process.terminationReason == .exit ? process.terminationStatus : -process.terminationStatus
    }

    /// How many times the kernel switched to one of the server's threads so far.
    func contextSwitches() throws -> Int32 {
        var info = proc_taskinfo()
        let size = Int32(MemoryLayout<proc_taskinfo>.size)
        guard proc_pidinfo(process.processIdentifier, PROC_PIDTASKINFO, 0, &info, size) == size else {
            throw Failure(description: "proc_pidinfo failed: errno \(errno)")
        }
        return info.pti_csw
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
            let ready = Darwin.poll(&descriptor, 1, Int32(Self.hangLimit * 1000))
            if ready < 0, errno == EINTR { continue }
            guard ready > 0 else { throw Failure(description: "The server did not answer") }
            let chunk = output.fileHandleForReading.availableData
            guard !chunk.isEmpty else { return nil }
            unread.append(chunk)
        }
    }
}
