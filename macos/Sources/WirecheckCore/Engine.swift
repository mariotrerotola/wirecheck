import Foundation

public enum EngineError: Error, CustomStringConvertible {
    case notFound([String])
    case failed(args: [String], status: Int32, stderr: String)

    public var description: String {
        switch self {
        case .notFound(let tried):
            return "wirecheck engine not found. Looked in: " + tried.joined(separator: ", ")
        case let .failed(args, status, stderr):
            return "wirecheck \(args.joined(separator: " ")) exited \(status): \(stderr.prefix(300))"
        }
    }
}

/// The Python CLI that captures and analyses traffic. The app only reads what it reports.
public struct Engine: Sendable {
    public let executable: URL

    public init(executable: URL) { self.executable = executable }

    /// Candidates in order: an explicit path, $WIRECHECK_ENGINE, the path baked in at build time,
    /// then the usual install locations.
    public static func candidates(explicit: String?, bundled: String?, home: URL) -> [String] {
        var out: [String] = []
        for p in [explicit, ProcessInfo.processInfo.environment["WIRECHECK_ENGINE"], bundled] {
            if let p, !p.isEmpty { out.append((p as NSString).expandingTildeInPath) }
        }
        out += [
            home.appendingPathComponent(".local/bin/wirecheck").path,
            "/opt/homebrew/bin/wirecheck",
            "/usr/local/bin/wirecheck",
        ]
        return out
    }

    public static func locate(explicit: String?, bundled: String?, home: URL = FileManager.default.homeDirectoryForCurrentUser)
        throws -> Engine
    {
        let tried = candidates(explicit: explicit, bundled: bundled, home: home)
        for p in tried where FileManager.default.isExecutableFile(atPath: p) {
            return Engine(executable: URL(fileURLWithPath: p))
        }
        throw EngineError.notFound(tried)
    }

    public func run(_ args: [String]) throws -> Data {
        let p = Process()
        p.executableURL = executable
        p.arguments = args
        let out = Pipe()
        let err = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        try p.run()
        // Read before waiting so a large output cannot fill the pipe and block the child.
        let data = out.fileHandleForReading.readDataToEndOfFile()
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw EngineError.failed(
                args: args, status: p.terminationStatus, stderr: String(decoding: errData, as: UTF8.self))
        }
        return data
    }

    public func sessions() throws -> [SessionRow] {
        try JSONDecoder().decode([SessionRow].self, from: run(["sessions", "--json"]))
    }

    public func detail(_ id: String) throws -> SessionDetail {
        try JSONDecoder().decode(SessionDetail.self, from: run(["show", id, "--json"]))
    }
}
