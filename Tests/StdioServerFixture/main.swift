// The smallest server, for the tests that need a process. Not a product of the package.
import CheMCPKit
import Foundation

/// Holds a thread of Swift's pool, as a tool does that calls a blocking function.
func holdThread() { Thread.sleep(forTimeInterval: 60) }

let server = Server(name: "fixture", version: "1", capabilities: .init(tools: .init(listChanged: true)))
await server.setHandler(for: ListTools.self) { _, _ in
    .init(tools: ["wait", "block", "ask"].map { Tool(name: $0, description: nil, inputSchema: ["type": "object"]) })
}
await server.setHandler(for: CallTool.self) { params, context in
    switch params.name {
    case "ask":
        let answer = try await context.requestElicitation(message: "Go on?", requestedSchema: .init())
        return .init(content: [.text("\(answer.action)")])
    case "block":
        holdThread()
    default:   // in a task of its own, which nothing cancels
        await Task.detached { while true { try? await Task.sleep(for: .seconds(3600)) } }.value
    }
    return .init(content: [])
}
await StdioServer.run(server, limit: .seconds(CommandLine.arguments.count > 1 ? 1 : 30))
