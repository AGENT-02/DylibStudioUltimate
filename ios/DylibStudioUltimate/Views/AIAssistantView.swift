import PhotosUI
import SwiftUI
import UIKit

/// Offline Multimodal AI Assistant powered by Tier-1 deterministic native tool execution
/// + Tier-2 lazy-loaded Metal-accelerated llama.cpp quantized model + Apple Vision OCR/Embeddings.
struct AIAssistantView: View {
    @ObservedObject var store: WorkspaceStore
    @StateObject private var agent = MultimodalAIAgent()
    @State private var promptInput = ""
    @State private var selectedPhoto: PhotosPickerItem?
    @State private var attachedImage: UIImage?
    @State private var showingModelPicker = false
    @State private var modelError: String?

    private var starterPrompts: [String] {
        if store.isArabicActive {
            return [
                "غير لون القائمة إلى البنفسجي",
                "ترجم جميع نصوص الواجهة إلى العربية",
                "استبدل صورة القائمة بهذه الصورة",
                "اشرح الدالة الرئيسية مع تحليل Z3"
            ]
        } else {
            return [
                "Change this menu's color to purple",
                "Translate all interface labels into Arabic",
                "Replace the menu image with this uploaded image",
                "Explain and reconstruct this function"
            ]
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Local Model Status Bar (Lazy Load / Unload)
                HStack(spacing: 8) {
                    Image(systemName: agent.isModelLoaded ? "cpu.fill" : "bolt.fill")
                        .foregroundStyle(agent.isModelLoaded ? .green : .purple)
                    Text(agent.isModelLoaded
                         ? "GGUF: \(agent.activeModelName)"
                         : (store.isArabicActive ? "المسار السريع المحلي (0 MB RAM)" : "Instant Native Fast-Path (0 MB LLM RAM)"))
                        .font(.caption2.monospaced())
                        .lineLimit(1)
                    Spacer()
                    if agent.isModelLoaded {
                        Button(store.L("unload_model")) { agent.unloadModelImmediately() }
                            .font(.caption2)
                    } else {
                        Button(store.L("load_gguf")) { showingModelPicker = true }
                            .font(.caption2)
                    }
                }
                .padding(.horizontal)
                .padding(.vertical, 6)
                .background(Color(.secondarySystemBackground))

                if let modelError {
                    Text(modelError)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .padding(.horizontal)
                }

                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 12) {
                        if store.aiMessages.isEmpty {
                            VStack(alignment: .leading, spacing: 10) {
                                Text(store.L("ai_welcome"))
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                ForEach(starterPrompts, id: \.self) { sample in
                                    Button(sample) {
                                        runMultimodalPrompt(sample)
                                    }
                                    .buttonStyle(.bordered)
                                    .font(.caption)
                                }
                            }
                            .padding()
                        }

                        ForEach(store.aiMessages) { msg in
                            VStack(alignment: msg.isUser ? .trailing : .leading, spacing: 6) {
                                Text(msg.text)
                                    .font(.body)
                                    .padding(12)
                                    .background(
                                        msg.isUser ? Color.accentColor.opacity(0.22) : Color(.secondarySystemBackground),
                                        in: RoundedRectangle(cornerRadius: 12)
                                    )
                                if !msg.toolsInvoked.isEmpty {
                                    Text("Executed: " + msg.toolsInvoked.joined(separator: ", "))
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .environment(\.layoutDirection, .leftToRight)
                                }
                                if let ev = msg.evidenceJSON, !ev.isEmpty {
                                    DisclosureGroup(store.L("view_evidence")) {
                                        Text(ev.prefix(2000))
                                            .font(.caption2.monospaced())
                                            .textSelection(.enabled)
                                            .environment(\.layoutDirection, .leftToRight)
                                    }
                                    .font(.caption)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: msg.isUser ? .trailing : .leading)
                        }
                    }
                    .padding()
                }

                if let img = attachedImage {
                    HStack {
                        Image(uiImage: img)
                            .resizable()
                            .scaledToFill()
                            .frame(width: 44, height: 44)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        Text(store.L("image_attached"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button(role: .destructive) { attachedImage = nil } label: {
                            Image(systemName: "xmark.circle.fill")
                        }
                    }
                    .padding(.horizontal)
                    .padding(.vertical, 6)
                }

                Divider()
                HStack(spacing: 8) {
                    PhotosPicker(selection: $selectedPhoto, matching: .images) {
                        Image(systemName: "photo.badge.plus")
                            .font(.title3)
                    }
                    TextField(store.L("ai_input_placeholder"), text: $promptInput)
                        .textFieldStyle(.roundedBorder)
                    Button {
                        let q = promptInput
                        promptInput = ""
                        runMultimodalPrompt(q)
                    } label: {
                        if agent.isBusy {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.up.circle.fill")
                                .font(.title2)
                        }
                    }
                    .disabled(agent.isBusy || (promptInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && attachedImage == nil))
                }
                .padding()
            }
            .navigationTitle(store.L("tab_ai"))
            .onChange(of: selectedPhoto) { _, item in
                guard let item else { return }
                Task {
                    do {
                        guard let data = try await item.loadTransferable(type: Data.self) else {
                            modelError = "The selected photo could not be read. Choose another image and try again."
                            return
                        }
                        guard let ui = UIImage(data: data) else {
                            modelError = "The selected photo is not a supported image."
                            return
                        }
                        attachedImage = ui
                        modelError = nil
                    } catch {
                        modelError = "Photo selection failed: \(error.localizedDescription)"
                    }
                }
            }
            .sheet(isPresented: $showingModelPicker) {
                UnrestrictedDocumentPicker(
                    isPresented: $showingModelPicker,
                    initialDirectoryURL: nil
                ) { urls in
                    guard let url = urls.first else {
                        modelError = "Files returned no model file. Select a GGUF model and try again."
                        return
                    }
                    let scoped = url.startAccessingSecurityScopedResource()
                    Task {
                        defer {
                            if scoped { url.stopAccessingSecurityScopedResource() }
                        }
                        modelError = await agent.ensureModelLoadedIfPresent(ggufURL: url)
                            ? nil
                            : "The model could not be loaded. Choose a valid GGUF file and check available memory."
                    }
                }
            }
        }
    }

    private func runMultimodalPrompt(_ text: String) {
        let q = text.isEmpty ? "Replace the menu image with this uploaded image" : text
        let img = attachedImage
        attachedImage = nil
        store.aiMessages.append(AIMessage(isUser: true, text: q, toolsInvoked: [], evidenceJSON: nil, planSteps: []))
        Task {
            let res = await agent.execute(prompt: q, store: store, attachedImage: img)
            store.aiMessages.append(AIMessage(
                isUser: false,
                text: res.answer,
                toolsInvoked: res.tools,
                evidenceJSON: res.rawJSON,
                planSteps: []
            ))
        }
    }
}
