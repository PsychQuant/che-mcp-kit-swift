// AnsweringTransport.swift
// Lets the server finish the requests it has read before the end of input ends it.

import Foundation
import MCP

/// Holds back the end of input until every request read so far has an answer.
///
/// `Server` cancels the requests that are still running when its input ends, so without this a client that sends
/// a request and closes its side at once gets no answer.
///
/// `Server` queues its refusals of messages that break the protocol, 1,024 or 4 MiB at most, and drops the rest. After
/// a flood of such messages this waits for refusals that never come, until the limit.
///
/// A `subscriptions/listen` is waited for until it is acknowledged or refused: it runs until one side ends it, and the
/// end of the input is that end.
///
/// After the end of the input the client cannot answer either. A request of the server that is still open then, or that
/// a tool sends later, gets an error, so that the tool ends instead of waiting for the whole limit.
public actor AnsweringTransport: TransportWrapper {
    public nonisolated let wrapped: any Transport
    private let limit: Duration
    /// How many answers each id still gets. A client that uses an id twice gets two: the result, and an error.
    private var unanswered: [ID: Int] = [:]
    private var allAnswered: CheckedContinuation<Void, Never>?
    /// The requests of the server that the client has not answered.
    private var asked: Set<ID> = []
    private var inputEnded = false
    private var messages: AsyncThrowingStream<Data, Swift.Error>?
    private var toServer: AsyncThrowingStream<Data, Swift.Error>.Continuation?
    private let onInputEnd: @Sendable () -> Void

    /// - Parameters:
    ///   - wrapped: The transport that reads and writes. Standard input and output, with no limit on the length of a
    ///     message: with the limit of the SDK, a longer one ends the server without an answer.
    ///   - limit: How long the end of input waits for answers. A request that never ends must not keep the process alive
    ///     after its client is gone.
    ///   - onInputEnd: Called once when the input ends, before the wait for answers.
    public init(_ wrapped: any Transport = StdioTransport(maximumMessageLength: .max), limit: Duration = .seconds(30),
                onInputEnd: @escaping @Sendable () -> Void = {}) {
        self.wrapped = wrapped
        self.limit = limit
        self.onInputEnd = onInputEnd
    }

    /// Returns the same stream on every call, as `Transport` requires.
    public func receive() async -> AsyncThrowingStream<Data, Swift.Error> {
        if let messages { return messages }
        let (stream, continuation) = AsyncThrowingStream<Data, Swift.Error>.makeStream()
        messages = stream
        toServer = continuation
        let received = await wrapped.receive()
        let forwarding = Task {
            do {
                for try await data in received {
                    self.noteReceived(data)
                    continuation.yield(data)
                }
                self.noteInputEnd()
                try await self.waitForAnswers()
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        continuation.onTermination = { _ in forwarding.cancel() }
        return stream
    }

    public func send(_ data: Data, options: TransportSendOptions) async throws {
        let messages = Envelope.messages(in: data)
        asked.formUnion(messages.compactMap(\.openedID))
        // Also when the send fails: a client that no longer reads gets no answer, however long the server waits.
        defer {
            messages.compactMap(\.settledID).forEach(settle)
            if inputEnded { refuseAsked() }
        }
        try await wrapped.send(data, options: options)
    }

    private func noteReceived(_ data: Data) {
        let messages = Envelope.messages(in: data)
        asked.subtract(messages.compactMap(\.settledID))
        // `Server` does not answer a batch with a subscription in it.
        if messages.count == 1 || !messages.contains(where: \.opensSubscription) {
            for id in messages.compactMap(\.openedID) { unanswered[id, default: 0] += 1 }
        }
        // A cancelled request gets no answer, also when the cancellation comes before it in a batch.
        messages.compactMap(\.cancelledID).forEach(settle)
    }

    private func noteInputEnd() {
        inputEnded = true
        onInputEnd()
        refuseAsked()
    }

    private func refuseAsked() {
        for id in asked {
            guard let refusal = try? JSONEncoder().encode(Envelope.refusal(of: id)) else { continue }
            toServer?.yield(refusal)
        }
        asked = []
    }

    private func settle(_ id: ID) {
        guard let count = unanswered[id] else { return }
        unanswered[id] = count > 1 ? count - 1 : nil
        if unanswered.isEmpty { resumeWaiting() }
    }

    private func resumeWaiting() {
        allAnswered?.resume()
        allAnswered = nil
    }

    private func waitForAnswers() async throws {
        guard !unanswered.isEmpty else { return }
        let timeout = Task {
            try await Task.sleep(for: limit, tolerance: .zero)
            self.resumeWaiting()
        }
        await withCheckedContinuation { allAnswered = $0 }
        timeout.cancel()
        if !unanswered.isEmpty {
            let count = unanswered.values.reduce(0, +)
            throw MCPError.internalError("Input ended, and \(count) requests had no answer after \(limit)")
        }
    }
}

/// Which request a JSON-RPC message opens, settles or cancels.
///
/// Reads messages with the types of the SDK, so that it takes them for what `Server` takes them for. A message with an
/// id gets an answer, if only an error, unless it is an answer itself.
private struct Envelope: Decodable {
    let openedID: ID?
    /// The request that the message answers, or the subscription that it acknowledges.
    let settledID: ID?
    let cancelledID: ID?
    let opensSubscription: Bool

    /// A method and a notification with any content, as `Server` reads a message before it looks at the name.
    private enum AnyCall: MCP.Method {
        static let name = ""
        typealias Parameters = Value
        typealias Result = Value
    }
    private enum AnyNotice: MCP.Notification {
        static let name = ""
        typealias Parameters = Value
    }

    private enum CodingKeys: CodingKey {
        case id, method, result, error
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try? container.decode(ID.self, forKey: .id)
        let method = try? container.decode(String.self, forKey: .method)
        // With a method, `Server` takes it for an answer only when it can read the result or the error.
        let isAnswer = (container.contains(.result) || container.contains(.error))
            && (method == nil || (try? Response<AnyCall>(from: decoder)) != nil)
        openedID = isAnswer ? nil : id
        opensSubscription = !isAnswer && method == OpenSubscriptionStream.name
        if method == SubscriptionsAcknowledgedNotification.name {
            settledID = (try? Message<SubscriptionsAcknowledgedNotification>(from: decoder))?.meta?.subscriptionID
        } else {
            settledID = isAnswer ? id : nil
        }
        if method == CancelledNotification.name, (try? Message<AnyNotice>(from: decoder)) != nil {
            cancelledID = (try? Message<CancelledNotification>(from: decoder))?.params.requestID
        } else {
            cancelledID = nil
        }
    }

    static func refusal(of id: ID) -> some Encodable { AnyCall.response(id: id, error: .connectionClosed) }

    /// The messages in `data`, which holds one message or a batch, without those that cannot be read.
    static func messages(in data: Data) -> [Envelope] {
        let decoder = JSONDecoder()
        if let message = try? decoder.decode(Envelope.self, from: data) { return [message] }
        return ((try? decoder.decode([BatchItem].self, from: data)) ?? []).compactMap(\.message)
    }

    /// Decodes whatever the item is, so that one that is not a message does not hide the others.
    private struct BatchItem: Decodable {
        let message: Envelope?

        init(from decoder: Decoder) throws {
            message = try? Envelope(from: decoder)
        }
    }
}
