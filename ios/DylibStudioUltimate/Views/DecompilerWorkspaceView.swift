import SwiftUI

struct DecompilerWorkspaceView: View {
    @ObservedObject var store: WorkspaceStore
    let function: BinaryFunctionItem
    @State private var viewMode: DecompilerViewMode = .beginner
    @State private var deobfuscationReport: String = ""

    private var availableModes: [DecompilerViewMode] {
        switch store.mode {
        case .beginner: return [.beginner, .cPseudocode, .validation]
        case .developer: return [.beginner, .cPseudocode, .objc, .swift, .arm64, .validation]
        case .expert: return DecompilerViewMode.allCases
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Mode selector bar
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(availableModes) { m in
                        Button {
                            viewMode = m
                        } label: {
                            Text(m.rawValue)
                                .font(.caption.weight(viewMode == m ? .semibold : .regular))
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(viewMode == m ? Color.accentColor.opacity(0.2) : Color.secondary.opacity(0.12), in: Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal)
                .padding(.vertical, 8)
            }

            if let dec = store.activeDecompilation, dec.address == function.addressHex {
                // Provenance & Confidence Header
                HStack {
                    Label(dec.validation.confidence.uppercased(), systemImage: "checkmark.seal.fill")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(dec.validation.confidence == "high" ? .green : .orange)
                    Text("• \(dec.validation.instructionCount) insns • \(String(format: "%.1f ms", dec.latencyMs))")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Z3") {
                        deobfuscationReport = store.bridge.z3AnalyzeFunction(atVA: function.offset)
                        viewMode = .validation
                    }
                    .font(.caption2.weight(.semibold))
                    Button(store.L("deobfuscate_btn")) {
                        deobfuscationReport = store.bridge.deobfuscateFunction(atVA: function.offset)
                        viewMode = .validation
                    }
                    .font(.caption2)
                }
                .padding(.horizontal)
                .padding(.bottom, 6)

                ScrollView {
                    if viewMode == .beginner {
                        VStack(alignment: .leading, spacing: 12) {
                            Text(store.isArabicActive ? dec.beginnerAr : dec.beginnerEn)
                                .font(.body)
                                .padding()
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))

                            Text(dec.validation.reconstructionDisclaimer)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding()
                    } else if viewMode == .validation {
                        VStack(alignment: .leading, spacing: 8) {
                            Group {
                                Text("Engine: \(dec.engine)")
                                Text("Range: \(dec.validation.addressStart) - \(dec.validation.addressEnd)")
                                Text("Instructions: \(dec.validation.instructionCount) (Coverage: \(Int(dec.validation.recoveredInstructionCoverage * 100))%)")
                                Text("Basic Blocks: \(dec.validation.basicBlockCount) | Edges: \(dec.validation.knownControlFlowEdges)")
                                Text("Unresolved Indirect Branches: \(dec.validation.unresolvedIndirectBranches)")
                                Text("Unsupported Instructions: \(dec.validation.unsupportedInstructions)")
                                Text("Provenance: \(dec.validation.provenance)")
                            }
                            .font(.caption.monospaced())
                            if !deobfuscationReport.isEmpty {
                                Divider()
                                Text("Static Deobfuscation Pass:\n\(deobfuscationReport)")
                                    .font(.caption2.monospaced())
                            }
                        }
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .environment(\.layoutDirection, .leftToRight)
                    } else {
                        // Code / Assembly / SLEIGH P-code / IR — ALWAYS Left-to-Right even in Arabic mode!
                        Text(contentForMode(dec))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding()
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                }
            } else {
                ProgressView(store.L("decompiling_progress"))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(function.name)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            viewMode = (store.mode == .beginner) ? .beginner : .cPseudocode
            store.decompile(function)
        }
    }

    private func contentForMode(_ dec: DecompilationResult) -> String {
        switch viewMode {
        case .cPseudocode: return dec.cPseudocode
        case .objc: return dec.objcStyle
        case .objcpp: return dec.objcppStyle
        case .swift: return dec.swiftStyle
        case .arm64: return dec.arm64Asm
        case .sleighPCode: return dec.sleighPCode
        case .irEsil: return dec.irEsil
        case .cfg: return store.bridge.cfgForFunction(atVA: function.offset)
        default: return dec.cPseudocode
        }
    }
}
