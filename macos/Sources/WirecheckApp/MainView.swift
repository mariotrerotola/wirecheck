import SwiftUI
import WirecheckCore

struct MainView: View {
    @Environment(Store.self) private var store

    var body: some View {
        NavigationSplitView {
            SessionList()
                .navigationSplitViewColumnWidth(min: 260, ideal: 300)
        } detail: {
            if let error = store.engineError, store.sessions.isEmpty {
                EngineMissing(message: error)
            } else if let d = store.detail, let row = store.sessions.first(where: { $0.id == store.selection }) {
                SessionDetailView(row: row, detail: d)
            } else if let e = store.detailError {
                ContentUnavailableView("Could not read this session", systemImage: "exclamationmark.triangle",
                                       description: Text(e))
            } else {
                ContentUnavailableView("No session selected", systemImage: "shield.lefthalf.filled",
                                       description: Text("Run an agent through wirecheck to see what it sends."))
            }
        }
        .frame(minWidth: 900, minHeight: 560)
    }
}

struct SessionList: View {
    @Environment(Store.self) private var store

    var body: some View {
        List(selection: Binding(get: { store.selection }, set: { store.select($0) })) {
            ForEach(store.sessions) { row in
                SessionRowView(row: row).tag(row.id)
            }
        }
        .overlay {
            if store.sessions.isEmpty && store.engineError == nil {
                ContentUnavailableView("No sessions yet", systemImage: "tray",
                                       description: Text("wirecheck run -- claude"))
            }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                if let t = store.lastRefresh {
                    Text("Updated \(t.formatted(date: .omitted, time: .standard))")
                } else {
                    Text("Reading sessions…")
                }
                Spacer()
                Text("\(store.sessions.count) sessions")
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(8)
        }
    }
}

struct SessionRowView: View {
    let row: SessionRow

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                if row.isLive() {
                    Circle().fill(.green).frame(width: 7, height: 7).help("Running")
                }
                Text(row.tool).font(.body.weight(.medium)).lineLimit(1)
                Spacer()
                if row.warnings > 0 {
                    Label("\(row.warnings)", systemImage: "exclamationmark.triangle.fill")
                        .labelStyle(.titleAndIcon)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(.red, in: Capsule())
                }
            }
            HStack(spacing: 8) {
                Text(row.startDate?.formatted(date: .abbreviated, time: .shortened) ?? row.id)
                ModeBadge(mode: row.mode)
                Text("\(row.requests) req")
                if row.bypass > 0 {
                    Image(systemName: "eye.slash").help("\(row.bypass) connection(s) not visible")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 3)
    }
}

struct ModeBadge: View {
    let mode: String
    var body: some View {
        Text(mode)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(mode == "strict" ? Color.blue.opacity(0.18) : Color.secondary.opacity(0.15), in: Capsule())
            .help(mode == "strict" ? "Sealed container: nothing could leave except through the proxy"
                  : "Your machine, per-process proxy: bypass is detected, not prevented")
    }
}

struct EngineMissing: View {
    let message: String
    var body: some View {
        ContentUnavailableView {
            Label("wirecheck engine not found", systemImage: "wrench.and.screwdriver")
        } description: {
            Text(message).textSelection(.enabled)
        } actions: {
            SettingsLink { Text("Set the engine path…") }
        }
    }
}
