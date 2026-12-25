// AnsweringTransportTests.swift
// Which messages hold the end of the input back, and for how long.

import Foundation
import MCP
import Testing
@testable import CheMCPKit

struct AnsweringTransportTests {
    private static let request = #"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#
    private static let cancellation = #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}"#

    private static let subscription = #"{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{}}}"#

    /// The first case is the one of the spec. The others break the protocol, and `Server` answers them all the same.
    @Test(arguments: [
        [request],
        // Not cancelled: `Server` does not accept these cancellations.
        [request, #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":5}}"#],
        [request, #"{"method":"notifications/cancelled","params":{"requestId":7}}"#],
        [request, #"{"jsonrpc":"2.0","id":8,"method":"notifications/cancelled","params":{"requestId":7}}"#],
        [request, #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"other":1e400}}"#],
        // The number is not a message, and the request is one.
        ["[5,\(request)]"],
        // Requests as well: `Server` cannot read these errors as answers.
        [#"{"jsonrpc":"2.0","id":7,"method":"tools/list","error":null}"#],
        [#"{"jsonrpc":"2.0","id":7,"method":"tools/list","error":5}"#],
        // Not a request, but refused with its id.
        [#"{"jsonrpc":"2.0","id":7}"#],
        [#"{"jsonrpc":"2.0","id":7,"method":5}"#],
        // Neither acknowledged nor refused.
        [subscription],
    ])
    func `The end of the input becomes an error when a request has no answer`(messages: [String]) async throws {
        await #expect(throws: MCPError.self) { try await receive(messages) }
    }

    /// The first case is the one of the spec.
    @Test(arguments: [
        [request, cancellation],
        ["[\(cancellation),\(request)]"],
        [request, #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7},"error":null}"#],
        // Answers. Those that cannot be read are refused, but with a null id.
        [#"{"jsonrpc":"2.0","id":7,"method":"ping","result":{}}"#],
        [#"{"jsonrpc":"2.0","id":7,"error":{"code":0,"message":""}}"#],
        [#"{"jsonrpc":"2.0","id":7,"error":5}"#],
        [#"{"id":7,"result":{}}"#],
        // `Server` does not answer a batch with a subscription in it.
        ["[\(request),\(subscription)]"],
    ])
    func `Nothing holds the end of the input back when no request is open`(messages: [String]) async throws {
        #expect(try await receive(messages) == messages)
    }

    /// `Server` decides what happens to these, so it has to get them as they came.
    @Test func `Messages that break the protocol are passed on unchanged`() async throws {
        let messages = [
            "not JSON", " 5 ", "[]", "[5, null]", #"{"id":7,"method":"ping"}"#,
            #"{ "jsonrpc": "2.0", "id": 1.50, "method": "ping" }"#,
            #"{"jsonrpc":"2.0","id":7,"method":"ping","method":"tools/list","other":"\u00e9"}"#,
            #"{"jsonrpc":"2.0","id":7,"method":"ping","result":null}"#,
        ]
        let transport = AnsweringTransport(FinishedInput(messages), limit: .milliseconds(20))
        var received = await transport.receive().makeAsyncIterator()
        for message in messages {
            #expect(try await received.next() == Data(message.utf8))
        }
    }

    @Test(arguments: [
        #"{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"notifications":{},"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}"#,
        #"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":""}}"#,
    ])
    func `A subscription holds the end back until it is acknowledged or refused`(reply: String) async throws {
        let transport = AnsweringTransport(FinishedInput([Self.subscription]), limit: .seconds(30))
        var messages = await transport.receive().makeAsyncIterator()
        _ = try await messages.next()
        try await transport.send(Data(reply.utf8))
        #expect(try await messages.next() == nil)
    }

    /// The client is gone. The question comes after the end of the input or before it.
    @Test func `A question of the server is refused when the input has ended`() async throws {
        let transport = AnsweringTransport(FinishedInput([Self.request]), limit: .seconds(30))
        var messages = await transport.receive().makeAsyncIterator()
        _ = try await messages.next()
        for id in 1...2 {
            try await transport.send(Data(#"{"jsonrpc":"2.0","id":\#(id),"method":"roots/list"}"#.utf8))
            let refusal = try #require(try await messages.next())
            let object = try #require(try JSONSerialization.jsonObject(with: refusal) as? [String: Any])
            #expect(object["id"] as? Int == id)
            #expect(object["error"] != nil)
        }
        try await transport.send(Data(#"{"jsonrpc":"2.0","id":7,"result":{}}"#.utf8))
        #expect(try await messages.next() == nil)
    }

    /// The client no longer reads.
    @Test func `An answer that cannot be sent does not hold the end back`() async throws {
        let transport = AnsweringTransport(FinishedInput([Self.request], sendFails: true), limit: .seconds(30))
        var messages = await transport.receive().makeAsyncIterator()
        _ = try await messages.next()
        await #expect(throws: MCPError.self) { try await transport.send(Data(#"{"jsonrpc":"2.0","id":7,"result":{}}"#.utf8)) }
        #expect(try await messages.next() == nil)
    }

    /// A client must not use an id twice, but when it does, both requests get an answer.
    @Test func `One answer does not stand for two requests with the same id`() async throws {
        let transport = AnsweringTransport(FinishedInput([Self.request, Self.request]), limit: .milliseconds(20))
        var messages = await transport.receive().makeAsyncIterator()
        _ = try await messages.next()
        _ = try await messages.next()
        try await transport.send(Data(#"{"jsonrpc":"2.0","id":7,"error":{"code":-32600,"message":""}}"#.utf8))
        await #expect(throws: MCPError.self) { try await messages.next() }
    }

    /// Everything that comes through before the end of the input. Nothing answers the messages.
    private func receive(_ messages: [String]) async throws -> [String] {
        let transport = AnsweringTransport(FinishedInput(messages), limit: .milliseconds(20))
        var received: [String] = []
        for try await message in await transport.receive() { received.append(String(decoding: message, as: UTF8.self)) }
        return received
    }
}

/// An input that holds the given messages and then ends, and an output that nobody reads.
private actor FinishedInput: TransportWrapper {
    nonisolated let wrapped: any Transport = InMemoryTransport.makePair().server
    private let messages: AsyncThrowingStream<Data, Swift.Error>

    private let sendFails: Bool

    init(_ messages: [String], sendFails: Bool = false) {
        self.sendFails = sendFails
        self.messages = AsyncThrowingStream { continuation in
            for message in messages { continuation.yield(Data(message.utf8)) }
            continuation.finish()
        }
    }

    func receive() async -> AsyncThrowingStream<Data, Swift.Error> { messages }

    func send(_ data: Data, options: TransportSendOptions) async throws {
        if sendFails { throw MCPError.connectionClosed }
    }
}
