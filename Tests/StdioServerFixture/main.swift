// The smallest server, for the tests that need a process. Not a product of the package.
import CheMCPKit

let server = Server(name: "fixture", version: "1", capabilities: .init(tools: .init()))
await server.setHandler(for: ListTools.self) { _, _ in
    .init(tools: [Tool(name: "wait", description: "Never ends", inputSchema: ["type": "object"])])
}
await server.setHandler(for: CallTool.self) { _, _ in
    // In a task of its own, which the end of the input does not cancel.
    await Task.detached { while true { try? await Task.sleep(for: .seconds(3600)) } }.value
    return .init(content: [])
}
await StdioServer.run(server, limit: .seconds(CommandLine.arguments.count > 1 ? 1 : 30))
