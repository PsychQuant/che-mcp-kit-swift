// CancellationTests.swift
// A request that is cancelled after its handler has started, which a client of the built server cannot see.

import Foundation
import MCP
import Testing
@testable import CheMCPKit

struct CancellationTests {
    /// The run without a cancellation shows that the handler has an answer that the cancellation holds back.
    @Test(arguments: [true, false])
    func `A running request that is cancelled gets no answer`(cancelled: Bool) async throws {
        let client = ScriptedClient()
        let server = Server(name: "test", version: "1", capabilities: .init(tools: .init()))
        let (started, start) = AsyncStream<Void>.makeStream()
        let (release, gate) = AsyncStream<Void>.makeStream()
        let (ended, end) = AsyncStream<Void>.makeStream()
        let released = Task { for await _ in release {} }
        await server.setHandler(for: Held.self) { _, _ in
            start.finish()
            await released.value
            end.finish()
            return .init()
        }
        try await server.start(transport: AnsweringTransport(client))

        client.write(#"{"jsonrpc":"2.0","id":7,"method":"held"}"#)
        for await _ in started {}
        if cancelled {
            client.write(#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}"#)
        }
        // Answered, so everything before it has been carried out.
        try await ping("before", from: client)
        #expect(client.answers()[7] == nil)

        gate.finish()
        for await _ in ended {}
        if cancelled {
            // Time for an answer that must not come. Too little of it cannot make a correct server fail.
            for number in 0..<3 { try await ping("after \(number)", from: client) }
            #expect(client.answers()[7] == nil)
        } else {
            try await client.waitForAnswer(to: 7)
        }
        await server.stop()
    }

    private func ping(_ id: String, from client: ScriptedClient) async throws {
        client.write(#"{"jsonrpc":"2.0","id":"\#(id)","method":"ping"}"#)
        try await client.waitForAnswer(to: .string(id))
    }
}
