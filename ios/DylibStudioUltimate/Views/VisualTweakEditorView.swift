import PhotosUI
import SwiftUI
import UIKit

/// Beginner-oriented Visual Tweak Editor requiring zero assembly knowledge.
/// Backs every visual operation directly with genuine LIEF/libpng/Mach-O native editing engines.
struct VisualTweakEditorView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var selectedAccentHex = "#8B5CF6"
    @State private var menuTitleInput = ""
    @State private var pickedImageItem: PhotosPickerItem?
    @State private var statusMessage = ""
    @State private var isWorking = false

    private let colorSwatches: [(name: String, hex: String, color: Color)] = [
        ("Purple", "#8B5CF6", Color(red: 0.545, green: 0.361, blue: 0.965)),
        ("Blue", "#3B82F6", Color.blue),
        ("Green", "#22C55E", Color.green),
        ("Gold", "#F59E0B", Color.orange),
        ("Red", "#EF4444", Color.red),
        ("Graphite", "#2C2C2E", Color(white: 0.2))
    ]

    var body: some View {
        List {
            // Inferred visual approximation preview (explicitly labeled)
            Section {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        RoundedRectangle(cornerRadius: 8)
                            .fill(colorSwatches.first(where: { $0.hex == selectedAccentHex })?.color ?? .purple)
                            .frame(width: 34, height: 34)
                            .overlay(Image(systemName: "slider.horizontal.3").foregroundStyle(.white))
                        VStack(alignment: .leading) {
                            Text(menuTitleInput.isEmpty ? (store.strings.first(where: { $0.category == "menu_title" })?.value ?? "Tweak Menu") : menuTitleInput)
                                .font(.headline)
                            Text(store.L("approx_preview_label"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(12)
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                }
            } header: {
                Text(store.L("visual_preview_header"))
            }

            // 1. Change Menu Color
            Section(store.L("change_menu_color")) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 12) {
                        ForEach(colorSwatches, id: \.hex) { sw in
                            Button {
                                selectedAccentHex = sw.hex
                                applyColorChange(hex: sw.hex)
                            } label: {
                                VStack(spacing: 4) {
                                    Circle()
                                        .fill(sw.color)
                                        .frame(width: 34, height: 34)
                                        .overlay(
                                            Circle().strokeBorder(.primary, lineWidth: selectedAccentHex == sw.hex ? 2.5 : 0)
                                        )
                                    Text(sw.name).font(.caption2)
                                }
                            }
                            .buttonStyle(.plain)
                            .disabled(isWorking)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }

            // 2. One-Tap Batch Arabic Translation
            Section(store.L("batch_localization")) {
                Button {
                    Task { await runBatchArabicTranslation() }
                } label: {
                    Label(store.L("translate_all_arabic"), systemImage: "globe.badge.chevron.backward")
                }
                .disabled(isWorking || store.activeProject == nil)
            }

            // 3. Replace Embedded / Bundle Menu Image
            Section(store.L("replace_menu_image")) {
                PhotosPicker(selection: $pickedImageItem, matching: .images) {
                    Label(store.L("choose_replacement_image"), systemImage: "photo.on.rectangle.angled")
                }
            }

            if !statusMessage.isEmpty {
                Section(store.L("validation_status")) {
                    Text(statusMessage).font(.footnote)
                }
            }
        }
        .onChange(of: pickedImageItem) { _, item in
            guard let item, let proj = store.activeProject else { return }
            isWorking = true
            Task {
                if let data = try? await item.loadTransferable(type: Data.self) {
                    let out = URL(fileURLWithPath: proj.workingBinaryPath)
                        .deletingLastPathComponent()
                        .appendingPathComponent("img_patched_" + proj.name)
                    do {
                        statusMessage = try await SerializedNativeWorker.shared.perform {
                            let tempURL = FileManager.default.temporaryDirectory
                                .appendingPathComponent("repl_\(UUID().uuidString).png")
                            try data.write(to: tempURL, options: .atomic)
                            let result = DylibStudioBridge.replaceImage(
                                inTarget: proj.workingBinaryPath,
                                withReplacementImage: tempURL.path,
                                outputPath: out.path,
                                hintQuery: "menu",
                                autoSelect: true
                            )
                            try FileManager.default.removeItem(at: tempURL)
                            return result
                        }
                    } catch {
                        statusMessage = "Image replacement failed: \(error.localizedDescription)"
                    }
                } else {
                    statusMessage = "The selected photo could not be loaded. Choose another image and try again."
                }
                isWorking = false
            }
        }
    }

    private func applyColorChange(hex: String) {
        guard let proj = store.activeProject else { return }
        let out = URL(fileURLWithPath: proj.workingBinaryPath)
            .deletingLastPathComponent()
            .appendingPathComponent("color_\(Int(Date().timeIntervalSince1970))_" + proj.name)
        isWorking = true
        Task {
            do {
                let result = try await SerializedNativeWorker.shared.perform {
                    DylibStudioBridge.editColor(
                        inFile: proj.workingBinaryPath,
                        outputPath: out.path,
                        oldColorOrHint: "",
                        newColorSpec: hex
                    )
                }
                if let data = result.data(using: .utf8),
                   let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                   object["ok"] as? Bool == true {
                    store.exportedFileURL = out
                    statusMessage = "Updated color to \(hex) & validated Mach-O structure. Code signature invalidated; re-sign before deployment."
                } else {
                    statusMessage = result
                }
            } catch {
                statusMessage = "Color update failed: \(error.localizedDescription)"
            }
            isWorking = false
        }
    }

    private func runBatchArabicTranslation() async {
        guard let proj = store.activeProject else { return }
        isWorking = true
        let req: [String: Any] = [
            "prompt": "Translate all interface labels into Arabic",
            "binary_path": proj.workingBinaryPath,
            "output_dir": URL(fileURLWithPath: proj.workingBinaryPath).deletingLastPathComponent().path,
            "confirmed": true
        ]
        let bridge = store.bridge
        do {
            let result = try await SerializedNativeWorker.shared.perform {
                let data = try JSONSerialization.data(withJSONObject: req)
                guard let request = String(data: data, encoding: .utf8) else {
                    throw NSError(
                        domain: "com.dylibstudio.visual-editor",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: "The translation request could not be encoded."]
                    )
                }
                return bridge.executeMultimodalAgentRequestJSON(request)
            }
            if let data = result.data(using: .utf8),
               let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                statusMessage = (object["answer"] as? String) ?? result
                if let path = object["exported_path"] as? String, !path.isEmpty {
                    store.exportedFileURL = URL(fileURLWithPath: path)
                }
            } else {
                statusMessage = "The native engine returned an invalid translation response."
            }
        } catch {
            statusMessage = "Batch translation failed: \(error.localizedDescription)"
        }
        isWorking = false
    }
}
