// AnsweringTransportRandomTests.swift
// Compares a session whose input ends at once with one whose input stays open, on random messages.

import Foundation
import MCP
import Synchronization
import Testing
@testable import CheMCPKit

struct AnsweringTransportRandomTests {
    /// The transport has to take every message for what `Server` takes it for. So the SDK is the judge: whatever it
    /// answers while the input stays open has to be answered as well when the input ends right after the messages,
    /// and the end must not be held back for an answer that never comes.
    @Test(arguments: 0..<300)
    func `The end of the input loses no answer and waits for none that does not come`(seed: UInt64) async throws {
        var generator = MessageGenerator(seed: seed)
        let messages = generator.session()

        let open = try await answers(to: messages, inputEnds: false)
        let ended = try await answers(to: messages, inputEnds: true)
        for (id, count) in open {
            #expect(ended[id, default: 0] >= count, "Seed \(seed) loses an answer to \(id): \(messages)")
        }
    }

    /// Runs a server on the messages and returns how many answers each id got.
    ///
    /// Requests of `Held` get their answer only after all messages have been read, so that they are still running when
    /// the messages that cancel them or use their id again arrive.
    private func answers(to messages: [String], inputEnds: Bool) async throws -> [ID: Int] {
        let client = ScriptedClient()
        let server = Server(name: "test", version: "1", capabilities: .init(tools: .init()))
        let (release, gate) = AsyncStream<Void>.makeStream()
        let released = Task { for await _ in release {} }
        await server.setHandler(for: Held.self) { _, _ in
            await released.value
            return .init()
        }
        try await server.start(transport: AnsweringTransport(client, limit: .seconds(60)))

        for message in messages { client.write(message) }
        client.write(#"{"jsonrpc":"2.0","id":"all read","method":"ping"}"#)
        if inputEnds {
            client.endInput()
            // Time for the end to overtake the answers, if the transport lets it. On a busy Mac that may not be enough
            // to notice such a transport, but it cannot make a correct one fail.
            try await Task.sleep(for: .milliseconds(500))
            gate.finish()
            // Throws when the transport gives up on an answer.
            await #expect(throws: Never.self, "Waited for an answer that does not come: \(messages)") {
                try await server.waitUntilFinished()
            }
        } else {
            try await client.waitForAnswer(to: "all read")
            gate.finish()
            for fence in 0..<3 {
                client.write(#"{"jsonrpc":"2.0","id":"fence \#(fence)","method":"ping"}"#)
                try await client.waitForAnswer(to: .string("fence \(fence)"))
            }
            await server.stop()
        }
        return client.answers().filter { !"\($0.key)".hasPrefix("fence") }
    }
}

enum Held: MCP.Method {
    static let name = "held"
    typealias Parameters = Value
}

/// The client's side of a connection, without a process.
actor ScriptedClient: TransportWrapper {
    nonisolated let wrapped: any Transport = InMemoryTransport.makePair().server
    private let input: AsyncThrowingStream<Data, Swift.Error>
    private let writer: AsyncThrowingStream<Data, Swift.Error>.Continuation
    private let counts = Mutex<[ID: Int]>([:])

    init() {
        (input, writer) = AsyncThrowingStream<Data, Swift.Error>.makeStream()
    }

    nonisolated func write(_ message: String) { writer.yield(Data(message.utf8)) }
    nonisolated func endInput() { writer.finish() }
    nonisolated func answers() -> [ID: Int] { counts.withLock { $0 } }

    func waitForAnswer(to id: ID) async throws {
        while answers()[id] == nil { try await Task.sleep(for: .milliseconds(1)) }
    }

    func receive() async -> AsyncThrowingStream<Data, Swift.Error> { input }

    func send(_ data: Data, options: TransportSendOptions) async throws {
        struct Answer: Decodable { let id: ID? }
        let decoder = JSONDecoder()
        let sent = try (try? decoder.decode([Answer].self, from: data)) ?? [decoder.decode(Answer.self, from: data)]
        counts.withLock { counts in
            for id in sent.compactMap(\.id) { counts[id, default: 0] += 1 }
        }
    }
}

/// Random messages: requests, cancellations and answers with members that are missing, added or of any type.
private struct MessageGenerator: RandomNumberGenerator {
    private var state: UInt64
    private var lastID = 0
    /// Requests that run until all messages are read. Only these are cancelled or have their id used again: for any
    /// other request it would depend on the timing whether it is still running.
    private var running: [Int] = []

    init(seed: UInt64) { state = seed }

    /// SplitMix64.
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var value = state
        value = (value ^ (value >> 30)) &* 0xBF58_476D_1CE4_E5B9
        value = (value ^ (value >> 27)) &* 0x94D0_49BB_1331_11EB
        return value ^ (value >> 31)
    }

    mutating func session() -> [String] {
        (0..<Int.random(in: 1...6, using: &self)).map { _ in
            guard Int.random(in: 0..<4, using: &self) == 0 else { return message() }
            return "[" + (0..<Int.random(in: 0...4, using: &self)).map { _ in message() }.joined(separator: ",") + "]"
        }
    }

    private mutating func message() -> String {
        switch Int.random(in: 0..<10, using: &self) {
        case 0..<3:
            lastID += 1
            running.append(lastID)
            return object([("jsonrpc", #""2.0""#), ("id", "\(lastID)"), ("method", #""held""#)])
        case 3..<6:
            // An id is not used again after its cancellation, which may or may not have come into effect.
            guard let index = running.indices.randomElement(using: &self) else { return value(depth: 1) }
            let id = running.remove(at: index)
            var params = [("requestId", "\(id)")]
            if Bool.random(using: &self) { params.append(("reason", value(depth: 0))) }
            if Int.random(in: 0..<4, using: &self) == 0 { params.append(("other", value(depth: 1))) }
            return object(altered([
                ("jsonrpc", #""2.0""#), ("method", #""notifications/cancelled""#), ("params", object(params)),
            ], keeping: []))
        case 6..<9:
            // A new id, or that of a running request.
            lastID += 1
            let id = Bool.random(using: &self) ? running.randomElement(using: &self) ?? lastID : lastID
            return object(altered(
                [("jsonrpc", #""2.0""#), ("id", "\(id)"), ("method", #""held""#)], keeping: ["id"]))
        default:
            return value(depth: 2)
        }
    }

    /// Changes, removes or adds up to two members.
    private mutating func altered(_ members: [(String, String)], keeping kept: [String]) -> [(String, String)] {
        var members = members
        for _ in 0..<Int.random(in: 0...2, using: &self) {
            let name = ["jsonrpc", "id", "method", "params", "result", "error"]
                .filter { !kept.contains($0) }.randomElement(using: &self)!
            members.removeAll { $0.0 == name }
            // An added id would open a request under an id that this does not keep track of.
            if name != "id", Int.random(in: 0..<5, using: &self) > 0 {
                let error = #"{"code":1,"message":"made up"}"#
                members.append((name, name == "error" && Bool.random(using: &self) ? error : value(depth: 1)))
            }
        }
        return members
    }

    private mutating func object(_ members: [(String, String)]) -> String {
        "{" + members.shuffled(using: &self).map { "\"\($0.0)\":\($0.1)" }.joined(separator: ",") + "}"
    }

    private mutating func value(depth: Int) -> String {
        let scalars = ["null", "true", "5", "-1", "1.5", "7.0", "1e400", #""""#, #""text""#, "[]", "{}"]
        guard depth > 0, Bool.random(using: &self) else { return scalars.randomElement(using: &self)! }
        if Bool.random(using: &self) { return "[\(value(depth: depth - 1))]" }
        return object([("a", value(depth: depth - 1)), ("b", value(depth: depth - 1))])
    }
}
