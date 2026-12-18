import SwiftUI

struct WorkspaceView: View {
    @ObservedObject var store: WorkspaceStore
    @Binding var selectedTab: Int
    @State private var showingImporter = false
    @State private var sourceExportSummary: String = ""
    @State private var showingExportAlert = false

    var body: some View {
        NavigationStack {
            List {
                // Header status & offline indicator
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: "hexagon.fill")
                            .font(.title2)
                            .foregroundStyle(.tint)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Dylib Studio Ultimate")
                                .font(.headline)
                            Text(store.L("tagline"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if store.offlineOnlyMode {
                            Label(store.L("offline_badge"), systemImage: "wifi.slash")
                                .font(.caption2.weight(.medium))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(Color.secondary.opacity(0.15), in: Capsule())
                        }
                    }

                    // Instant Mode Switcher (Beginner default / Developer / Expert)
                    Picker(store.L("experience_mode"), selection: $store.mode) {
                        Text(store.L("mode_beginner")).tag(ExperienceMode.beginner)
                        Text(store.L("mode_developer")).tag(ExperienceMode.developer)
                        Text(store.L("mode_expert")).tag(ExperienceMode.expert)
                    }
                    .pickerStyle(.segmented)
                }

                // Active Analysis Progress
                if store.isImporting {
                    Section("Importing") {
                        VStack(alignment: .leading, spacing: 8) {
                            ProgressView(value: store.importProgress)
                                .progressViewStyle(.linear)
                                .accessibilityIdentifier("importProgress")
                            Text(store.importStageText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("importStage")
                        }
                    }
                }

                if store.isAnalyzing {
                    Section(store.L("active_tasks")) {
                        VStack(alignment: .leading, spacing: 8) {
                            ProgressView(value: store.analysisProgress)
                                .progressViewStyle(.linear)
                            HStack {
                                Text(store.analysisStageText)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text("\(Int(store.analysisProgress * 100))%")
                                    .font(.caption.monospacedDigit())
                                Button(store.L("cancel"), role: .destructive) {
                                    store.cancelAnalysis()
                                }
                                .font(.caption)
                            }
                        }
                    }
                }

                // Core Actions (Beginner-friendly, backed by full native engines)
                Section(store.L("quick_actions")) {
                    Button {
                        showingImporter = true
                    } label: {
                        Label(store.L("action_import_file"), systemImage: "square.and.arrow.down")
                    }
                    .accessibilityIdentifier("importBinaryButton")
                    .disabled(store.isImporting)

                    if let active = store.activeProject {
                        Button {
                            store.runAnalyzeEverything()
                        } label: {
                            Label(store.L("action_analyze_everything"), systemImage: "bolt.shield.fill")
                        }

                        Button {
                            selectedTab = 2
                        } label: {
                            Label(store.L("action_edit_text"), systemImage: "textformat.abc")
                        }

                        Button {
                            sourceExportSummary = store.exportRecoveredSource(format: "zip")
                            showingExportAlert = true
                        } label: {
                            Label(store.L("action_recover_source"), systemImage: "doc.text.magnifyingglass")
                        }

                        if let exportURL = store.exportedFileURL ?? URL(string: "file://" + active.workingBinaryPath) {
                            ShareLink(item: exportURL) {
                                Label(store.L("action_export_esign"), systemImage: "square.and.arrow.up")
                            }
                        }
                    }
                }

                // Status banner / Error disclosure
                if let banner = store.statusBanner {
                    Section {
                        Label(banner, systemImage: "checkmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.green)
                    }
                }
                if let err = store.lastError {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                            .accessibilityIdentifier("importError")
                    }
                }

                // Recent & Favorite Projects
                Section(store.L("recent_projects")) {
                    if store.projects.isEmpty {
                        Text(store.L("empty_projects_hint"))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.projects) { proj in
                            Button {
                                store.openProject(proj)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(proj.name)
                                            .font(.subheadline.weight(.medium))
                                        Text("\(ByteCountFormatter.string(fromByteCount: proj.fileSize, countStyle: .file)) • \(proj.sha256.prefix(12))")
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if store.activeProject?.id == proj.id {
                                        Image(systemName: "checkmark.circle.fill")
                                            .foregroundStyle(.tint)
                                    }
                                }
                            }
                            .accessibilityIdentifier("importedProject-\(proj.sha256)")
                        }
                    }
                }
            }
            .navigationTitle(store.L("tab_workspace"))
            .sheet(isPresented: $showingImporter) {
                UnrestrictedDocumentPicker(
                    isPresented: $showingImporter,
                    initialDirectoryURL: importUITestDirectory
                ) { urls in
                    guard let selectedURL = urls.first else {
                        store.lastError = "No file was returned by Files. Select an item and try again."
                        return
                    }
                    store.importBinary(from: selectedURL)
                }
            }
            .alert(store.L("action_recover_source"), isPresented: $showingExportAlert) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(sourceExportSummary.prefix(400))
            }
        }
    }

    private var importUITestDirectory: URL? {
        guard ProcessInfo.processInfo.arguments.contains("--ui-testing-import-fixtures") else { return nil }
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?
            .appendingPathComponent("ImportFixtures", isDirectory: true)
    }
}
