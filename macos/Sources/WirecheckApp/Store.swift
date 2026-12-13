import AppKit
import Foundation
import Observation
import UserNotifications
import WirecheckCore

/// App state: the session list, the selected session, warnings to notify, the shell wrapper.
/// Everything it shows comes from the engine's redacted output; it never reads raw traffic.
@MainActor
@Observable
final class Store {
    var sessions: [SessionRow] = []
    var selection: SessionRow.ID?
    var detail: SessionDetail?
    var detailError: String?
    var engineError: String?
    var lastRefresh: Date?
    var wrapped: [String] = Wrapper.installed()

    var enginePath: String {
        didSet { UserDefaults.standard.set(enginePath, forKey: "enginePath"); locateEngine() }
    }

    private(set) var engine: Engine?
    private var tracker = WarningTracker()
    private var polling: Task<Void, Never>?
    private var loadedDetailFor: (id: String, requests: Int)?

    init() {
        enginePath = UserDefaults.standard.string(forKey: "enginePath") ?? ""
        locateEngine()
    }

    static var bundledEngine: String? { Bundle.main.object(forInfoDictionaryKey: "WirecheckEngine") as? String }

    func locateEngine() {
        do {
            engine = try Engine.locate(explicit: enginePath, bundled: Self.bundledEngine)
            engineError = nil
        } catch {
            engine = nil
            engineError = "\(error)"
        }
    }

    // MARK: polling

    func start() {
        guard polling == nil else { return }
        if Bundle.main.bundleIdentifier != nil {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
        polling = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    func refresh() async {
        guard let engine else { return }
        let result = await Task.detached { () -> Result<[SessionRow], Error> in
            Result { try engine.sessions() }
        }.value
        switch result {
        case .failure(let e):
            engineError = "\(e)"
        case .success(let rows):
            engineError = nil
            sessions = rows.sorted { $0.id > $1.id }
            lastRefresh = Date()
            for row in tracker.update(rows) { await notify(row) }
            if selection == nil { selection = sessions.first?.id }
            await loadDetailIfStale()
        }
    }

    /// Reload the detail when the selection changed or the selected session got new requests.
    func loadDetailIfStale() async {
        guard let engine, let id = selection, let row = sessions.first(where: { $0.id == id }) else {
            detail = nil
            return
        }
        if let l = loadedDetailFor, l.id == id, l.requests == row.requests, detail != nil { return }
        let result = await Task.detached { () -> Result<SessionDetail, Error> in
            Result { try engine.detail(id) }
        }.value
        guard selection == id else { return }
        switch result {
        case .success(let d):
            detail = d
            detailError = nil
            loadedDetailFor = (id, row.requests)
        case .failure(let e):
            detail = nil
            detailError = "\(e)"
        }
    }

    func select(_ id: SessionRow.ID?) {
        selection = id
        detail = nil
        loadedDetailFor = nil
        Task { await loadDetailIfStale() }
    }

    // MARK: summary for the menu bar

    var todayCount: Int {
        sessions.filter { $0.startDate.map(Calendar.current.isDateInToday) ?? false }.count
    }

    var todayWarnings: Int {
        sessions.filter { $0.startDate.map(Calendar.current.isDateInToday) ?? false }.reduce(0) { $0 + $1.warnings }
    }

    var liveCount: Int { sessions.filter { $0.isLive() }.count }

    // MARK: notifications

    private func notify(_ row: SessionRow) async {
        guard Bundle.main.bundleIdentifier != nil, let engine else { return }
        let id = row.id
        let d = try? await Task.detached { try engine.detail(id) }.value
        let first = d?.warnings.first
        let content = UNMutableNotificationContent()
        content.title = "Data left for an unexpected destination"
        content.subtitle = row.tool
        content.body = first.map { "\($0.dataLabel) → \($0.host). \(row.warnings) warning(s) in this session." }
            ?? "\(row.warnings) warning(s) in this session."
        content.userInfo = ["session": row.id]
        let req = UNNotificationRequest(identifier: "\(row.id)-\(row.warnings)", content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(req)
    }

    // MARK: shell wrapper

    func setWrapped(_ agent: String, _ on: Bool) {
        guard let engine else { return }
        var agents = Set(wrapped)
        if on { agents.insert(agent) } else { agents.remove(agent) }
        let ordered = Wrapper.supportedAgents.filter(agents.contains)
        do {
            try Wrapper.write(engine: engine.executable.path, agents: ordered)
            wrapped = Wrapper.installed()
        } catch {
            engineError = "Could not write \(Wrapper.file().path): \(error)"
        }
    }

    func copySourceLine() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(Wrapper.sourceLine(), forType: .string)
    }
}
