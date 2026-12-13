import SwiftUI
import WirecheckCore

@main
struct WirecheckApp: App {
    @State private var store = Store()

    var body: some Scene {
        Window("wirecheck", id: "main") {
            MainView()
                .environment(store)
                .task { store.start() }
        }
        .defaultSize(width: 1100, height: 720)

        MenuBarExtra {
            MenuContent().environment(store)
        } label: {
            Image(systemName: store.todayWarnings > 0 ? "exclamationmark.shield.fill" : "shield.lefthalf.filled")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView().environment(store)
        }
    }
}

struct MenuContent: View {
    @Environment(Store.self) private var store
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("wirecheck").font(.headline)
                Spacer()
                if store.liveCount > 0 {
                    Label("\(store.liveCount) running", systemImage: "dot.radiowaves.left.and.right")
                        .font(.caption).foregroundStyle(.green)
                }
            }
            Text(summary).font(.callout).foregroundStyle(store.todayWarnings > 0 ? .red : .secondary)
            Divider()
            ForEach(store.sessions.prefix(6)) { row in
                Button {
                    store.select(row.id)
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                } label: {
                    SessionRowView(row: row).frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.plain)
            }
            if store.sessions.isEmpty {
                Text(store.engineError ?? "No sessions yet").font(.caption).foregroundStyle(.secondary)
            }
            Divider()
            HStack {
                Button("Open wirecheck") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                SettingsLink { Text("Settings…") }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .padding(12)
        .frame(width: 360)
        .task { store.start() }
    }

    private var summary: String {
        let w = store.todayWarnings
        let s = store.todayCount
        let wrapped = store.wrapped.isEmpty ? "no agent wrapped" : "watching " + store.wrapped.joined(separator: ", ")
        return "Today: \(s) session\(s == 1 ? "" : "s"), \(w) warning\(w == 1 ? "" : "s") · \(wrapped)"
    }
}

struct SettingsView: View {
    @Environment(Store.self) private var store

    var body: some View {
        @Bindable var store = store
        Form {
            Section("Engine") {
                TextField("Path to the wirecheck CLI (empty: auto)", text: $store.enginePath)
                LabeledContent("Using") {
                    Text(store.engine?.executable.path ?? "not found").font(.callout.monospaced())
                        .textSelection(.enabled)
                }
                if let e = store.engineError { Text(e).font(.caption).foregroundStyle(.red) }
            }
            Section {
                ForEach(Wrapper.supportedAgents, id: \.self) { agent in
                    Toggle("Run \(agent) through wirecheck", isOn: Binding(
                        get: { store.wrapped.contains(agent) },
                        set: { store.setWrapped(agent, $0) }
                    ))
                    .disabled(store.engine == nil)
                }
                LabeledContent("Add once to ~/.zshrc") {
                    HStack {
                        Text(Wrapper.sourceLine()).font(.caption.monospaced()).lineLimit(2).textSelection(.enabled)
                        Button("Copy") { store.copySourceLine() }
                    }
                }
            } header: {
                Text("Shell wrapper")
            } footer: {
                Text("""
                wirecheck writes \(Wrapper.file().path) and never edits your shell profile. \
                Quick mode: per process, no system certificate; bypass is detected, not prevented. \
                Skip once with WIRECHECK_OFF=1.
                """)
                .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(width: 560)
        .padding(.vertical, 8)
    }
}
