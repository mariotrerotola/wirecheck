import Foundation

/// Shell functions that start each agent through wirecheck. The app writes them to its own folder;
/// it never edits the user's shell profile: the user adds one `source` line themselves.
public enum Wrapper {
    public static let supportedAgents = ["claude", "codex"]

    public static func file(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> URL {
        home.appendingPathComponent(".wirecheck/shell/wirecheck.sh")
    }

    public static func sourceLine(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> String {
        "[ -f \"\(file(home: home).path)\" ] && . \"\(file(home: home).path)\""
    }

    public static func script(engine: String, agents: [String]) -> String {
        var lines = [
            "# Written by wirecheck.app. Each agent below runs through wirecheck (quick mode).",
            "# Bypass once: WIRECHECK_OFF=1 <agent> …   Remove: delete this file or the source line.",
        ]
        let quoted = "'" + engine.replacingOccurrences(of: "'", with: "'\\''") + "'"
        for a in agents where supportedAgents.contains(a) {
            lines.append(
                "\(a)() { if [ -n \"${WIRECHECK_OFF:-}\" ]; then command \(a) \"$@\"; "
                    + "else \(quoted) run --quiet -- \(a) \"$@\"; fi; }")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Agents currently wrapped by the file on disk.
    public static func installed(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [String] {
        guard let text = try? String(contentsOf: file(home: home), encoding: .utf8) else { return [] }
        return supportedAgents.filter { text.contains("\n\($0)() {") || text.hasPrefix("\($0)() {") }
    }

    public static func write(engine: String, agents: [String], home: URL = FileManager.default.homeDirectoryForCurrentUser)
        throws
    {
        let f = file(home: home)
        try FileManager.default.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
        if agents.isEmpty {
            try? FileManager.default.removeItem(at: f)
        } else {
            try script(engine: engine, agents: agents).write(to: f, atomically: true, encoding: .utf8)
        }
    }
}

/// Decides which sessions deserve a notification: those whose warning count went up since last seen.
/// The first snapshot only records the past, so opening the app does not replay old warnings.
public struct WarningTracker: Sendable {
    private var seen: [String: Int]? = nil

    public init() {}

    public mutating func update(_ rows: [SessionRow]) -> [SessionRow] {
        defer { seen = Dictionary(uniqueKeysWithValues: rows.map { ($0.id, $0.warnings) }) }
        guard let seen else { return [] }
        return rows.filter { $0.warnings > (seen[$0.id] ?? 0) }
    }
}
