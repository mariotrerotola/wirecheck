import Foundation

/// One line of `wirecheck sessions --json`.
public struct SessionRow: Codable, Identifiable, Hashable, Sendable {
    public let id: String
    public let mode: String
    public let tool: String
    public let started: Double?
    public let finished: Bool
    /// Last write to the session folder (seconds since 1970).
    public let updated: Double?
    public let requests: Int
    public let findings: Int
    public let warnings: Int
    public let bypass: Int

    public init(
        id: String, mode: String, tool: String, started: Double?, finished: Bool, updated: Double? = nil,
        requests: Int, findings: Int, warnings: Int, bypass: Int
    ) {
        self.id = id
        self.mode = mode
        self.tool = tool
        self.started = started
        self.finished = finished
        self.updated = updated
        self.requests = requests
        self.findings = findings
        self.warnings = warnings
        self.bypass = bypass
    }

    public var startDate: Date? { started.map { Date(timeIntervalSince1970: $0) } }

    /// Running now: no end-of-run accounting yet, and the session wrote something within `window`.
    /// A run killed before it could finish stops writing, so it stops counting as running.
    public func isLive(now: Date = Date(), window: TimeInterval = 30 * 60) -> Bool {
        guard !finished, let last = updated ?? started else { return false }
        return now.timeIntervalSince(Date(timeIntervalSince1970: last)) < window
    }
}

/// A piece of the user's data seen in a request, as the engine reports it (values are masked).
public struct Finding: Codable, Hashable, Sendable, Identifiable {
    public let rule: String
    public let destination: String
    public let severity: String
    public let preview: String?
    public let location: String?
    public let encoding: String?
    public let count: Int?
    public let purpose: String?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case rule, destination, severity, preview, encoding, count, reason
        case location = "where"
        case purpose = "class"
    }

    public var id: String { "\(rule)|\(destination)|\(preview ?? "")|\(location ?? "")" }
    public var host: String { String(destination.split(separator: " ", maxSplits: 1).first ?? "") }
    public var path: String {
        let parts = destination.split(separator: " ", maxSplits: 1)
        return parts.count > 1 ? String(parts[1]) : ""
    }

    /// Human name of the kind of data.
    public var dataLabel: String {
        let names: [String: String] = [
            "identity.account_email": "Account email",
            "identity.git_email": "Git email",
            "identity.git_name": "Git name",
            "identity.hostname": "Hostname",
            "identity.os_user": "OS user name",
            "identity.custom": "Identity you listed",
            "file.sent": "File from your project",
            "env.value": "Environment variable",
            "git.author_email": "Git author email",
            "git.branch": "Git branch",
            "git.commit": "Git commit",
            "git.remote": "Git remote",
            "git.repo": "Git repository",
            "secret.dotenv": ".env value",
            "secret.pattern": "Secret",
        ]
        if let n = names[rule] { return n }
        if rule.hasPrefix("secret.") { return "Secret (\(rule.dropFirst("secret.".count)))" }
        return rule
    }
}

public struct Bypass: Codable, Hashable, Sendable, Identifiable {
    public let pid: Int?
    public let command: String?
    public let remote: String
    public var id: String { "\(pid ?? 0)|\(remote)" }
}

public struct SessionMeta: Codable, Sendable {
    public let command: String?
    public let controls: [String]?
    public let started: Double?
}

/// The fields of `wirecheck show <id> --json` the app displays.
public struct SessionDetail: Codable, Sendable {
    public let tool: String
    public let mode: String
    public let requests: Int
    public let hosts: [String]
    public let byClass: [String: [String: Int]]
    public let findings: [Finding]
    public let warnings: [Finding]
    public let bypass: [Bypass]
    public let meta: SessionMeta

    enum CodingKeys: String, CodingKey {
        case tool, mode, requests, hosts, findings, warnings, bypass, meta
        case byClass = "by_class"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tool = try c.decode(String.self, forKey: .tool)
        mode = try c.decode(String.self, forKey: .mode)
        requests = try c.decodeIfPresent(Int.self, forKey: .requests) ?? 0
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        byClass = try c.decodeIfPresent([String: [String: Int]].self, forKey: .byClass) ?? [:]
        findings = try c.decodeIfPresent([Finding].self, forKey: .findings) ?? []
        warnings = try c.decodeIfPresent([Finding].self, forKey: .warnings) ?? []
        bypass = try c.decodeIfPresent([Bypass].self, forKey: .bypass) ?? []
        meta = try c.decodeIfPresent(SessionMeta.self, forKey: .meta)
            ?? SessionMeta(command: nil, controls: nil, started: nil)
    }

    /// Destinations grouped by purpose, in a fixed reading order.
    public var purposes: [(purpose: String, endpoints: [(endpoint: String, count: Int)])] {
        let order = ["model_api", "mcp", "telemetry", "error_reporting", "auth", "config", "update", "unknown"]
        let rank = { (k: String) in order.firstIndex(of: k) ?? order.count }
        let keys = byClass.keys.sorted { rank($0) != rank($1) ? rank($0) < rank($1) : $0 < $1 }
        return keys.map { k in
            let eps = (byClass[k] ?? [:]).sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            return (k, eps.map { (endpoint: $0.key, count: $0.value) })
        }
    }
}

public enum Purpose {
    public static func label(_ cls: String) -> String {
        switch cls {
        case "model_api": return "Model API"
        case "mcp": return "MCP servers"
        case "telemetry": return "Telemetry"
        case "error_reporting": return "Error reporting"
        case "auth": return "Account and auth"
        case "config": return "Configuration"
        case "update": return "Updates and packages"
        default: return "Unclassified"
        }
    }
}
