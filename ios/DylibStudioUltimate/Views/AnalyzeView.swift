import SwiftUI

struct AnalyzeView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var searchQuery = ""
    @State private var selectedSection = 0

    var filteredFunctions: [BinaryFunctionItem] {
        guard !searchQuery.isEmpty else { return store.functions }
        let q = searchQuery.lowercased()
        return store.functions.filter { $0.name.lowercased().contains(q) || $0.addressHex.contains(q) }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("", selection: $selectedSection) {
                    Text(store.L("sec_functions")).tag(0)
                    Text(store.L("sec_macho")).tag(1)
                    Text(store.L("sec_objc_swift")).tag(2)
                    Text(store.L("sec_crypto")).tag(3)
                    Text(store.L("sec_graph")).tag(4)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                .padding(.vertical, 8)

                if store.activeProject == nil {
                    ContentUnavailableView(
                        store.L("no_binary_loaded"),
                        systemImage: "doc.badge.plus",
                        description: Text(store.L("empty_projects_hint"))
                    )
                } else {
                    switch selectedSection {
                    case 0:
                        List(filteredFunctions) { fn in
                            NavigationLink {
                                DecompilerWorkspaceView(store: store, function: fn)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(fn.name)
                                            .font(.subheadline.monospaced())
                                            .lineLimit(1)
                                            .environment(\.layoutDirection, .leftToRight)
                                        Text("\(fn.addressHex) • \(fn.size) B")
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                            .environment(\.layoutDirection, .leftToRight)
                                    }
                                    Spacer()
                                }
                            }
                        }
                        .searchable(text: $searchQuery, prompt: store.L("search_functions"))

                    case 1:
                        ScrollView {
                            Text(store.machoRawJSON.isEmpty ? "{}" : store.machoRawJSON)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding()
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .environment(\.layoutDirection, .leftToRight)
                        }

                    case 2:
                        List {
                            Section("Objective-C Metadata") {
                                Text(store.objcRawJSON.prefix(3500))
                                    .font(.caption2.monospaced())
                                    .textSelection(.enabled)
                                    .environment(\.layoutDirection, .leftToRight)
                            }
                            Section("Swift 5 Metadata & Demangling") {
                                Text(store.swiftRawJSON.prefix(3500))
                                    .font(.caption2.monospaced())
                                    .textSelection(.enabled)
                                    .environment(\.layoutDirection, .leftToRight)
                            }
                        }

                    case 3:
                        CryptoIntelligenceView(store: store)

                    default:
                        InteractiveCallGraphCanvas(store: store)
                    }
                }
            }
            .navigationTitle(store.L("tab_analyze"))
        }
    }
}

struct CryptoIntelligenceView: View {
    @ObservedObject var store: WorkspaceStore

    var body: some View {
        List {
            if let crypto = store.cryptoSummary {
                Section(store.L("crypto_overview")) {
                    LabeledContent(store.L("overall_entropy"), value: String(format: "%.3f bits/byte", crypto.overallEntropy))
                    LabeledContent(store.L("high_entropy_windows"), value: "\(crypto.highEntropyWindowCount)")
                    LabeledContent("FairPlay LC_ENCRYPTION_INFO_64", value: crypto.fairplayEncrypted ? "Encrypted (Protected)" : "Not Encrypted")
                    Text(crypto.classificationNote)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                // Sliding-window entropy sparkline
                if !crypto.entropyWindows.isEmpty {
                    Section(store.L("entropy_map")) {
                        Canvas { ctx, size in
                            let pts = crypto.entropyWindows
                            guard pts.count > 1 else { return }
                            var path = Path()
                            for (i, w) in pts.enumerated() {
                                let x = size.width * CGFloat(i) / CGFloat(pts.count - 1)
                                let y = size.height * (1.0 - CGFloat(min(8.0, max(0.0, w.entropy)) / 8.0))
                                if i == 0 { path.move(to: CGPoint(x: x, y: y)) }
                                else { path.addLine(to: CGPoint(x: x, y: y)) }
                            }
                            ctx.stroke(path, with: .color(.purple), lineWidth: 2)
                        }
                        .frame(height: 110)
                    }
                }

                Section(store.L("crypto_constants")) {
                    if crypto.cryptoConstants.isEmpty {
                        Text(store.L("none_detected")).foregroundStyle(.secondary)
                    } else {
                        ForEach(crypto.cryptoConstants) { hit in
                            VStack(alignment: .leading) {
                                Text(hit.name).font(.subheadline.weight(.medium))
                                Text("\(hit.algorithm) @ \(hit.fileOffsetHex)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .environment(\.layoutDirection, .leftToRight)
                            }
                        }
                    }
                }
            } else {
                Text(store.L("run_analysis_first")).foregroundStyle(.secondary)
            }
        }
    }
}

struct InteractiveCallGraphCanvas: View {
    @ObservedObject var store: WorkspaceStore
    @State private var scale: CGFloat = 1.0
    @State private var offset: CGSize = .zero

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(store.L("graph_hint"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal)

            GeometryReader { geo in
                let nodes = Array(store.functions.prefix(24))
                ZStack {
                    Color(.secondarySystemBackground)
                    Canvas { ctx, size in
                        let cols = 3
                        for (idx, fn) in nodes.enumerated() {
                            let col = idx % cols
                            let row = idx / cols
                            let cx = 110 + CGFloat(col) * 145
                            let cy = 50 + CGFloat(row) * 76
                            let rect = CGRect(x: cx - 62, y: cy - 22, width: 124, height: 44)
                            if idx + 1 < nodes.count {
                                let ncol = (idx + 1) % cols
                                let nrow = (idx + 1) / cols
                                let nx = 110 + CGFloat(ncol) * 145
                                let ny = 50 + CGFloat(nrow) * 76
                                var edge = Path()
                                edge.move(to: CGPoint(x: cx, y: cy))
                                edge.addLine(to: CGPoint(x: nx, y: ny))
                                ctx.stroke(edge, with: .color(.purple.opacity(0.35)), lineWidth: 1.5)
                            }
                            ctx.fill(Path(roundedRect: rect, cornerRadius: 8), with: .color(.primary.opacity(0.08)))
                            ctx.stroke(Path(roundedRect: rect, cornerRadius: 8), with: .color(.purple.opacity(0.7)), lineWidth: 1.2)
                            ctx.draw(
                                Text(String(fn.name.prefix(14))).font(.caption2.monospaced()),
                                at: CGPoint(x: cx, y: cy)
                            )
                        }
                    }
                    .scaleEffect(scale)
                    .offset(offset)
                    .gesture(
                        DragGesture().onChanged { offset = $0.translation }
                            .simultaneously(with: MagnificationGesture().onChanged { scale = max(0.5, min(3.0, $0)) })
                    )
                }
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .padding()
                .frame(width: geo.size.width, height: geo.size.height)
            }
        }
    }
}
