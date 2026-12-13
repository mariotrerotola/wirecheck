import SwiftUI
import WirecheckCore

struct SessionDetailView: View {
    let row: SessionRow
    let detail: SessionDetail

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                WarningsCard(warnings: detail.warnings)
                DataCard(findings: detail.findings)
                DestinationsCard(detail: detail)
                if !detail.bypass.isEmpty { BypassCard(bypass: detail.bypass, mode: detail.mode) }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(detail.tool)
        .navigationSubtitle(row.startDate?.formatted(date: .abbreviated, time: .standard) ?? row.id)
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(detail.tool).font(.title2.weight(.semibold))
                    ModeBadge(mode: detail.mode)
                    if row.isLive() {
                        Label("running", systemImage: "dot.radiowaves.left.and.right")
                            .font(.caption).foregroundStyle(.green)
                    }
                }
                Text(subtitle).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Stat(value: "\(detail.requests)", label: "requests")
            Stat(value: "\(detail.hosts.count)", label: "hosts")
            Stat(value: "\(detail.findings.count)", label: "data items")
        }
    }

    private var subtitle: String {
        let controls = detail.meta.controls ?? []
        let off = controls.isEmpty ? "no off-switches set" : "off-switches: " + controls.joined(separator: ", ")
        return "session \(row.id) · \(off)"
    }
}

struct Stat: View {
    let value: String
    let label: String
    var body: some View {
        VStack(spacing: 0) {
            Text(value).font(.title3.monospacedDigit().weight(.semibold))
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
        .frame(minWidth: 64)
    }
}

struct Card<Content: View>: View {
    let title: String
    let systemImage: String
    var tint: Color = .primary
    var caption: String? = nil
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(title, systemImage: systemImage).font(.headline).foregroundStyle(tint)
                Spacer()
                if let caption { Text(caption).font(.caption).foregroundStyle(.secondary) }
            }
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
    }
}

struct WarningsCard: View {
    let warnings: [Finding]
    var body: some View {
        if warnings.isEmpty {
            Card(title: "No data left for an unexpected destination", systemImage: "checkmark.shield.fill",
                 tint: .green, caption: "secrets anywhere, or your data to a non-vendor host") {
                Text("Your data in this session went only to the agent vendor's own hosts, as part of what you asked for.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        } else {
            Card(title: "\(warnings.count) warning\(warnings.count == 1 ? "" : "s")",
                 systemImage: "exclamationmark.triangle.fill", tint: .red,
                 caption: "secrets anywhere, or your data to a non-vendor host") {
                ForEach(warnings) { w in
                    HStack(alignment: .top, spacing: 10) {
                        SeverityDot(severity: w.severity)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(w.dataLabel) → \(w.host)").font(.body.weight(.medium))
                            Text(w.reason ?? "").font(.callout).foregroundStyle(.secondary)
                            Text("\(w.preview ?? "") · \(w.path) · in \(w.location ?? "?")")
                                .font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }
            }
        }
    }
}

struct DataCard: View {
    let findings: [Finding]
    var body: some View {
        Card(title: "Your data → destination", systemImage: "arrow.up.right.square",
             caption: "values masked; nothing raw is stored") {
            if findings.isEmpty {
                Text("None of your data was recognised in this session.").font(.callout).foregroundStyle(.secondary)
            } else {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    GridRow {
                        Text("Data"); Text("Value"); Text("Destination"); Text("In"); Text("Severity")
                    }
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Divider().gridCellUnsizedAxes(.horizontal)
                    ForEach(findings) { f in
                        GridRow {
                            Text(f.dataLabel)
                            Text(f.preview ?? "").font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(f.host)
                                Text(f.path).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Text(f.location ?? "")
                            HStack(spacing: 4) { SeverityDot(severity: f.severity); Text(f.severity) }
                        }
                        .font(.callout)
                        .textSelection(.enabled)
                    }
                }
            }
        }
    }
}

struct DestinationsCard: View {
    let detail: SessionDetail
    var body: some View {
        Card(title: "Destinations by purpose", systemImage: "point.3.connected.trianglepath.dotted",
             caption: "\(detail.hosts.count) hosts") {
            ForEach(detail.purposes, id: \.purpose) { group in
                DisclosureGroup {
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(group.endpoints, id: \.endpoint) { ep in
                            HStack {
                                Text(ep.endpoint).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text("×\(ep.count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.leading, 4)
                    .textSelection(.enabled)
                } label: {
                    HStack {
                        Text(Purpose.label(group.purpose)).font(.body.weight(.medium))
                        Spacer()
                        Text("\(group.endpoints.reduce(0) { $0 + $1.count }) requests")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}

struct BypassCard: View {
    let bypass: [Bypass]
    let mode: String
    var body: some View {
        Card(title: "Not visible: \(bypass.count) connection\(bypass.count == 1 ? "" : "s") outside the proxy",
             systemImage: "eye.slash", tint: .orange,
             caption: mode == "quick" ? "content unknown; strict mode seals this" : nil) {
            ForEach(bypass) { b in
                VStack(alignment: .leading, spacing: 1) {
                    Text(b.remote).font(.callout.monospaced())
                    Text(b.command ?? "pid \(b.pid ?? 0)").font(.caption.monospaced()).foregroundStyle(.secondary)
                        .lineLimit(2).truncationMode(.middle)
                }
                .textSelection(.enabled)
            }
        }
    }
}

struct SeverityDot: View {
    let severity: String
    var body: some View {
        Circle().fill(color).frame(width: 8, height: 8).padding(.top, 5)
    }
    private var color: Color {
        switch severity {
        case "critical", "high": return .red
        case "medium": return .orange
        case "low": return .yellow
        default: return .secondary
        }
    }
}
