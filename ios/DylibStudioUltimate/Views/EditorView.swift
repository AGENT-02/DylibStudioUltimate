import PhotosUI
import SwiftUI
import UIKit

struct EditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var selectedTool = 0

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Picker("", selection: $selectedTool) {
                    Text(store.L("editor_visual")).tag(0)
                    Text(store.L("editor_strings")).tag(1)
                    Text(store.L("editor_screenshot")).tag(2)
                    if store.mode != .beginner {
                        Text(store.L("editor_hex")).tag(3)
                        Text(store.L("editor_asm")).tag(4)
                    }
                    Text(store.L("editor_history")).tag(5)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)
                .padding(.vertical, 8)

                if store.activeProject == nil {
                    ContentUnavailableView(
                        store.L("no_binary_loaded"),
                        systemImage: "slider.horizontal.3",
                        description: Text(store.L("empty_projects_hint"))
                    )
                } else {
                    switch selectedTool {
                    case 0:
                        VisualTweakEditorView(store: store)
                    case 1:
                        IntelligentStringEditorView(store: store)
                    case 2:
                        ScreenshotToEditorView(store: store)
                    case 3:
                        HexInspectorEditorView(store: store)
                    case 4:
                        AssemblyExplorerEditorView(store: store)
                    default:
                        ModificationHistoryView(store: store)
                    }
                }
            }
            .navigationTitle(store.L("tab_editor"))
        }
    }
}

struct IntelligentStringEditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var query = ""
    @State private var safeUIOnly = true
    @State private var selectedString: ExtractedStringItem?
    @State private var replacementText = ""
    @State private var allowExpansion = false
    @State private var feedbackMessage = ""

    var visibleStrings: [ExtractedStringItem] {
        store.strings.filter { item in
            if safeUIOnly && !item.safeUIEditable { return false }
            if query.isEmpty { return true }
            return item.value.localizedCaseInsensitiveContains(query) || item.category.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Toggle(store.L("safe_ui_strings_only"), isOn: $safeUIOnly)
                .padding(.horizontal)
                .padding(.vertical, 4)

            List(visibleStrings) { item in
                Button {
                    selectedString = item
                    replacementText = item.value
                    feedbackMessage = ""
                } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(item.value)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(2)
                        HStack {
                            Text(item.category)
                                .font(.caption2)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.15), in: Capsule())
                            Text("\(item.byteLength) B • \(item.encoding)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                            if store.mode == .expert {
                                Text(item.virtualAddress)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                    .environment(\.layoutDirection, .leftToRight)
                            }
                        }
                    }
                }
            }
            .searchable(text: $query, prompt: store.L("search_strings"))
            .sheet(item: $selectedString) { target in
                NavigationStack {
                    Form {
                        Section(store.L("original_value")) {
                            Text(target.value).font(.body)
                            Text("\(target.safetyNote) (\(target.byteLength) UTF-8 bytes)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Section(store.L("replacement_value")) {
                            TextField(store.L("enter_new_text"), text: $replacementText)
                            let replBytes = replacementText.utf8.count
                            LabeledContent("UTF-8 Bytes", value: "\(replBytes) / \(target.byteLength)")
                                .foregroundStyle(replBytes > target.byteLength ? .orange : .green)
                            Toggle(store.L("allow_section_expansion"), isOn: $allowExpansion)
                        }
                        if !feedbackMessage.isEmpty {
                            Section {
                                Text(feedbackMessage).font(.footnote)
                            }
                        }
                        Section {
                            Button(store.L("apply_validated_patch")) {
                                let (_, msg) = store.applyStringPatch(
                                    target: target,
                                    replacement: replacementText,
                                    allowExpansion: allowExpansion
                                )
                                feedbackMessage = msg
                            }
                            .disabled(replacementText.isEmpty || replacementText == target.value)
                        }
                    }
                    .navigationTitle(store.L("edit_string_title"))
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(store.L("done")) { selectedString = nil }
                        }
                    }
                }
            }
        }
    }
}

struct ScreenshotToEditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var selectedPhoto: PhotosPickerItem?
    @State private var previewImage: UIImage?
    @State private var ocrMatches: [ScreenshotOCRMatch] = []
    @State private var isScanning = false
    @State private var selectedTarget: ExtractedStringItem?
    @State private var replacementText = ""
    @State private var patchStatus = ""

    var body: some View {
        List {
            Section(store.L("screenshot_workflow_title")) {
                Text(store.L("screenshot_workflow_desc"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                PhotosPicker(selection: $selectedPhoto, matching: .images) {
                    Label(store.L("import_screenshot"), systemImage: "photo.badge.magnifyingglass")
                }
                if let img = previewImage {
                    Image(uiImage: img)
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 220)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
            }

            if isScanning {
                Section { ProgressView(store.L("scanning_ocr")) }
            }

            if !ocrMatches.isEmpty {
                Section(store.L("recognized_labels")) {
                    ForEach(ocrMatches) { match in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(match.recognizedText).font(.subheadline.weight(.semibold))
                            if let str = match.matchedString {
                                HStack {
                                    Text("Match: \(str.value) (\(Int(match.confidence * 100))%)")
                                        .font(.caption)
                                        .foregroundStyle(.green)
                                    Spacer()
                                    Button(store.L("edit")) {
                                        selectedTarget = str
                                        replacementText = str.value
                                        patchStatus = ""
                                    }
                                    .buttonStyle(.bordered)
                                    .font(.caption)
                                }
                            } else {
                                Text(store.L("no_direct_binary_match"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .onChange(of: selectedPhoto) { _, item in
            guard let item else { return }
            isScanning = true
            Task {
                if let data = try? await item.loadTransferable(type: Data.self),
                   let uiImage = UIImage(data: data) {
                    previewImage = uiImage
                    let matches = (try? await VisionScreenshotAnalyzer.analyzeScreenshot(uiImage, binaryStrings: store.strings)) ?? []
                    ocrMatches = matches
                }
                isScanning = false
            }
        }
        .sheet(item: $selectedTarget) { target in
            NavigationStack {
                Form {
                    Section(store.L("original_value")) { Text(target.value) }
                    Section(store.L("replacement_value")) {
                        TextField(store.L("enter_new_text"), text: $replacementText)
                    }
                    if !patchStatus.isEmpty {
                        Section { Text(patchStatus).font(.footnote) }
                    }
                    Section {
                        Button(store.L("apply_validated_patch")) {
                            let (_, msg) = store.applyStringPatch(target: target, replacement: replacementText, allowExpansion: false)
                            patchStatus = msg
                        }
                    }
                }
                .navigationTitle(store.L("screenshot_patch_title"))
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button(store.L("done")) { selectedTarget = nil } } }
            }
        }
    }
}

struct HexInspectorEditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var offsetHex = "0x0"
    @State private var hexOutput = ""
    @State private var inspectorOutput = ""
    @State private var bigEndian = false
    @State private var patternQuery = "cf fa ?? fe"
    @State private var patternOutput = ""
    @State private var isWorking = false

    var body: some View {
        List {
            Section("Hex Navigation & 16-Type Data Inspector") {
                HStack {
                    TextField("Offset (e.g. 0x0)", text: $offsetHex)
                        .font(.caption.monospaced())
                        .environment(\.layoutDirection, .leftToRight)
                    Button("Read 256 B") {
                        guard let path = store.activeProject?.workingBinaryPath else { return }
                        let off = UInt64(offsetHex.replacingOccurrences(of: "0x", with: ""), radix: 16) ?? 0
                        let useBigEndian = bigEndian
                        isWorking = true
                        Task {
                            do {
                                let output = try await SerializedNativeWorker.shared.perform {
                                    (
                                        DylibStudioBridge.readHex(fromBinary: path, offset: off, length: 256),
                                        DylibStudioBridge.inspectHexTypes(atBinary: path, offset: off, bigEndian: useBigEndian)
                                    )
                                }
                                hexOutput = output.0
                                inspectorOutput = output.1
                            } catch {
                                store.lastError = "Hex inspection failed: \(error.localizedDescription)"
                            }
                            isWorking = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isWorking)
                }
                Toggle("Big Endian", isOn: $bigEndian)
                if !hexOutput.isEmpty {
                    Text(hexOutput)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                        .environment(\.layoutDirection, .leftToRight)
                }
                if !inspectorOutput.isEmpty {
                    Text(inspectorOutput)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                        .environment(\.layoutDirection, .leftToRight)
                }
            }
            Section("Wildcard Byte Pattern Search") {
                HStack {
                    TextField("Pattern (e.g. cf fa ?? fe)", text: $patternQuery)
                        .font(.caption.monospaced())
                        .environment(\.layoutDirection, .leftToRight)
                    Button("Search") {
                        guard let path = store.activeProject?.workingBinaryPath else { return }
                        let query = patternQuery
                        isWorking = true
                        Task {
                            do {
                                patternOutput = try await SerializedNativeWorker.shared.perform {
                                    DylibStudioBridge.searchHexPattern(query, inBinary: path, maxResults: 50)
                                }
                            } catch {
                                store.lastError = "Hex pattern search failed: \(error.localizedDescription)"
                            }
                            isWorking = false
                        }
                    }
                    .disabled(isWorking)
                }
                if !patternOutput.isEmpty {
                    Text(patternOutput)
                        .font(.caption2.monospaced())
                        .environment(\.layoutDirection, .leftToRight)
                }
            }
        }
    }
}

struct AssemblyExplorerEditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var asmInput = "mov x0, #1; ret"
    @State private var assembleResult = ""
    @State private var isWorking = false

    var body: some View {
        List {
            Section("ARM64 Assembler (Keystone 0.9.2 + Capstone Round-Trip)") {
                TextField("ARM64 Instructions", text: $asmInput)
                    .font(.caption.monospaced())
                    .environment(\.layoutDirection, .leftToRight)
                Button("Assemble & Verify") {
                    let input = asmInput
                    isWorking = true
                    Task {
                        do {
                            assembleResult = try await SerializedNativeWorker.shared.perform {
                                DylibStudioBridge.assembleARM64(input, baseVA: 0x100004000)
                            }
                        } catch {
                            assembleResult = "Assembly failed: \(error.localizedDescription)"
                        }
                        isWorking = false
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isWorking)
                if !assembleResult.isEmpty {
                    Text(assembleResult)
                        .font(.caption2.monospaced())
                        .textSelection(.enabled)
                        .environment(\.layoutDirection, .leftToRight)
                }
            }
        }
    }
}

struct ModificationHistoryView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var snapshotName = ""
    @State private var isWorking = false

    var body: some View {
        List {
            Section(store.L("snapshots")) {
                HStack {
                    TextField(store.L("snapshot_name_placeholder"), text: $snapshotName)
                    Button(store.L("create")) {
                        guard !snapshotName.isEmpty else { return }
                        let name = snapshotName
                        let nativeBridge = store.bridge
                        isWorking = true
                        Task {
                            do {
                                let result = try await SerializedNativeWorker.shared.perform {
                                    _ = nativeBridge.createSnapshotNamed(name)
                                    return nativeBridge.listSnapshotsJSON()
                                }
                                store.snapshotsJSON = result
                                snapshotName = ""
                            } catch {
                                store.lastError = "Snapshot creation failed: \(error.localizedDescription)"
                            }
                            isWorking = false
                        }
                    }
                    .disabled(isWorking)
                }
                Text(store.snapshotsJSON.isEmpty ? "[]" : store.snapshotsJSON)
                    .font(.caption2.monospaced())
                    .environment(\.layoutDirection, .leftToRight)
            }
            Section(store.L("patch_transactions")) {
                Text(store.patchHistoryJSON.isEmpty ? "[]" : store.patchHistoryJSON)
                    .font(.caption2.monospaced())
                    .environment(\.layoutDirection, .leftToRight)
            }
        }
    }
}
