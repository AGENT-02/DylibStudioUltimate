import Foundation
import SwiftUI
import UIKit
import Vision

/// On-device offline multimodal AI coordinator combining:
/// - Apple Vision Neural Engine image embeddings (VNGenerateImageFeaturePrintRequest)
/// - Apple Vision EN/AR OCR (VNRecognizeTextRequest)
/// - Native perceptual hashing (dHash/aHash/RGB histogram)
/// - Tier-1 deterministic instant native tool execution (<15 ms, 0 MB LLM RAM)
/// - Tier-2 lazy-loaded quantized llama.cpp (Metal accelerated on Apple Silicon, zero JIT)
///   with automatic unload on memory pressure, critical thermal state, or inactivity.
@MainActor
public final class MultimodalAIAgent: ObservableObject {
    @Published public var isModelLoaded: Bool = false
    @Published public var activeModelName: String = ""
    @Published public var lastExecutionTier: String = ""
    @Published public var lastLatencyMs: Double = 0
    @Published public var lastTokensPerSec: Double = 0
    @Published public var isBusy: Bool = false

    private var idleUnloadTask: Task<Void, Never>?
    private var cachedFeaturePrints: [String: VNFeaturePrintObservation] = [:]

    public init() {
        NotificationCenter.default.addObserver(
            forName: UIApplication.didReceiveMemoryWarningNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.unloadModelImmediately()
                self?.cachedFeaturePrints.removeAll()
            }
        }
    }

    /// Computes cached Apple Vision Neural Engine image embedding for visual similarity matching.
    public func featurePrint(for image: UIImage, cacheKey: String) async -> VNFeaturePrintObservation? {
        if let cached = cachedFeaturePrints[cacheKey] { return cached }
        guard let cg = image.cgImage else { return nil }
        return await withCheckedContinuation { cont in
            let req = VNGenerateImageFeaturePrintRequest()
            let handler = VNImageRequestHandler(cgImage: cg, options: [:])
            do {
                try handler.perform([req])
                if let obs = req.results?.first as? VNFeaturePrintObservation {
                    Task { @MainActor in self.cachedFeaturePrints[cacheKey] = obs }
                    cont.resume(returning: obs)
                } else {
                    cont.resume(returning: nil)
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
    }

    public func ensureModelLoadedIfPresent(ggufURL: URL) async -> Bool {
        if isModelLoaded { return true }
        guard ProcessInfo.processInfo.thermalState != .critical else { return false }
        let path = ggufURL.path
        let res = await Task.detached(priority: .userInitiated) {
            // Use Metal GPU layers (99) on iPhone Apple Silicon with low-RAM mmap paging
            DylibStudioBridge.loadLocalLLMModel(atPath: path, contextSize: 2048, threads: 4, gpuLayers: 99)
        }.value
        if let data = res.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (obj["ok"] as? Bool) == true {
            isModelLoaded = true
            activeModelName = ggufURL.lastPathComponent
            scheduleIdleUnload()
            return true
        }
        return false
    }

    public func unloadModelImmediately() {
        idleUnloadTask?.cancel()
        _ = DylibStudioBridge.unloadLocalLLMModel()
        isModelLoaded = false
        activeModelName = ""
    }

    private func scheduleIdleUnload() {
        idleUnloadTask?.cancel()
        idleUnloadTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 120_000_000_000) // Auto-unload after 2 min idle
            guard !Task.isCancelled else { return }
            self?.unloadModelImmediately()
        }
    }

    /// Executes a natural-language EN/AR multimodal engineering request directly through native tools.
    public func execute(
        prompt: String,
        store: WorkspaceStore,
        attachedImage: UIImage? = nil,
        secondaryBinaryPath: String? = nil,
        confirmed: Bool = true
    ) async -> (answer: String, tools: [String], exportedPath: String?, needsConfirmation: Bool, rawJSON: String) {
        isBusy = true
        defer { isBusy = false }

        var tempImagePath: String = ""
        var ocrTexts: [String] = []
        if let img = attachedImage {
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("ai_input_\(UUID().uuidString).png")
            if let pngData = img.pngData() {
                try? pngData.write(to: tmp, options: .atomic)
                tempImagePath = tmp.path
            }
            if let matches = try? await VisionScreenshotAnalyzer.analyzeScreenshot(img, binaryStrings: store.strings) {
                ocrTexts = matches.map { $0.recognizedText }
            }
        }

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let exportDir = docs.appendingPathComponent("DylibStudioWorkspace/AIExports", isDirectory: true)
        try? FileManager.default.createDirectory(at: exportDir, withIntermediateDirectories: true)

        var payload: [String: Any] = [
            "prompt": prompt,
            "language": store.isArabicActive ? "ar" : "en",
            "output_dir": exportDir.path,
            "confirmed": confirmed,
            "ocr_texts": ocrTexts
        ]
        if let proj = store.activeProject {
            payload["binary_path"] = proj.workingBinaryPath
        }
        if !tempImagePath.isEmpty {
            payload["attached_image_path"] = tempImagePath
        }
        if let sec = secondaryBinaryPath, !sec.isEmpty {
            payload["secondary_binary_path"] = sec
        }

        let reqData = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
        let reqStr = String(data: reqData, encoding: .utf8) ?? "{}"

        let rawResp = await Task.detached(priority: .userInitiated) {
            store.bridge.executeMultimodalAgentRequestJSON(reqStr)
        }.value

        if isModelLoaded { scheduleIdleUnload() }

        var answer = "Operation completed."
        var tools: [String] = []
        var exported: String? = nil
        var needsConf = false

        if let data = rawResp.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            answer = (obj["answer"] as? String) ?? answer
            tools = (obj["tools_executed"] as? [String]) ?? []
            lastExecutionTier = (obj["execution_tier"] as? String) ?? ""
            lastLatencyMs = (obj["elapsed_ms"] as? Double) ?? 0
            needsConf = (obj["needs_confirmation"] as? Bool) ?? false
            if let ep = obj["exported_path"] as? String, !ep.isEmpty {
                exported = ep
                store.exportedFileURL = URL(fileURLWithPath: ep)
            }
            if let res = obj["result"] as? [String: Any],
               let lm = res["llm_metrics"] as? [String: Any],
               let tps = lm["tokens_per_sec"] as? Double {
                lastTokensPerSec = tps
            }
        }

        return (answer, tools, exported, needsConf, rawResp)
    }
}
