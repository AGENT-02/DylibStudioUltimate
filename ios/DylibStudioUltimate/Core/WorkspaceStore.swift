import Foundation
import OSLog
import SwiftUI
import UIKit

/// MainActor workspace coordinator driving the native C/C++ DylibStudioCore engine
/// with Swift Concurrency, task cancellation, thermal/memory awareness, bilingual localization,
/// and shared SQLite3 persistence across Beginner, Developer, and Expert modes.
@MainActor
public final class WorkspaceStore: ObservableObject {
    @Published public var mode: ExperienceMode = .beginner
    @Published public var language: AppLanguage = .system
    @Published public var analysisDepth: DSAnalysisDepth = .deep
    @Published public var offlineOnlyMode: Bool = true
    @Published public var externalAIConsentGranted: Bool = false
    @Published public var faceIDLockEnabled: Bool = false

    @Published public var projects: [ProjectRecord] = []
    @Published public var activeProject: ProjectRecord?

    @Published public var isAnalyzing: Bool = false
    @Published public var analysisProgress: Double = 0.0
    @Published public var analysisStageText: String = ""
    @Published public var isImporting: Bool = false
    @Published public var importProgress: Double = 0
    @Published public var importStageText: String = ""
    @Published public var lastError: String?
    @Published public var statusBanner: String?

    // Real analysis state populated strictly from native C/C++ engines
    @Published public var machoRawJSON: String = ""
    @Published public var objcRawJSON: String = ""
    @Published public var swiftRawJSON: String = ""
    @Published public var functions: [BinaryFunctionItem] = []
    @Published public var strings: [ExtractedStringItem] = []
    @Published public var cryptoSummary: CryptoAnalysisSummary?
    @Published public var selectedFunction: BinaryFunctionItem?
    @Published public var activeDecompilation: DecompilationResult?
    @Published public var aiMessages: [AIMessage] = []
    @Published public var patchHistoryJSON: String = ""
    @Published public var snapshotsJSON: String = ""
    @Published public var exportedFileURL: URL?

    public let bridge = DylibStudioBridge()
    private var analysisTask: Task<Void, Never>?
    private let projectsIndexURL: URL

    public var isArabicActive: Bool {
        switch language {
        case .arabic: return true
        case .english: return false
        case .system:
            return Locale.preferredLanguages.first?.hasPrefix("ar") ?? false
        }
    }

    public var layoutDirection: LayoutDirection {
        isArabicActive ? .rightToLeft : .leftToRight
    }

    public init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let wsRoot = docs.appendingPathComponent("DylibStudioWorkspace", isDirectory: true)
        try? FileManager.default.createDirectory(at: wsRoot, withIntermediateDirectories: true)
        self.projectsIndexURL = wsRoot.appendingPathComponent("projects_index.json")
        seedImportUITestFixturesIfRequested(in: docs)
        loadSavedProjects()
        observeMemoryWarnings()
    }

    public func L(_ key: String) -> String {
        if language == .system {
            return NSLocalizedString(key, comment: "")
        }
        if let path = Bundle.main.path(forResource: language.rawValue, ofType: "lproj"),
           let bundle = Bundle(path: path) {
            return bundle.localizedString(forKey: key, value: key, table: nil)
        }
        return NSLocalizedString(key, comment: "")
    }

    private func observeMemoryWarnings() {
        NotificationCenter.default.addObserver(
            forName: UIApplication.didReceiveMemoryWarningNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.analysisDepth == .maximum {
                    self.analysisDepth = .quick
                }
                self.statusBanner = self.isArabicActive
                    ? "تم تفعيل وضع تقليل الذاكرة استجابةً لتنبيه النظام."
                    : "Memory pressure detected — lowered analysis depth to preserve stability."
            }
        }
    }

    private func loadSavedProjects() {
        guard let data = try? Data(contentsOf: projectsIndexURL),
              let decoded = try? JSONDecoder().decode([ProjectRecord].self, from: data) else {
            return
        }
        self.projects = decoded
    }

    private func persistProjects() {
        if let data = try? JSONEncoder().encode(projects) {
            try? data.write(to: projectsIndexURL, options: .atomic)
        }
    }

    private func seedImportUITestFixturesIfRequested(in documentsDirectory: URL) {
        guard ProcessInfo.processInfo.arguments.contains("--ui-testing-import-fixtures") else { return }
        do {
            let fixtureDirectory = documentsDirectory.appendingPathComponent("ImportFixtures", isDirectory: true)
            try FileManager.default.createDirectory(at: fixtureDirectory, withIntermediateDirectories: true)
            let invalidURL = fixtureDirectory.appendingPathComponent("invalid-binary.txt")
            try Data("not a Mach-O executable".utf8).write(to: invalidURL, options: .atomic)
            guard let executableURL = Bundle.main.executableURL else {
                throw BinaryImportError.unreadableItem("The app executable is unavailable for UI test fixtures.")
            }
            let executableFixtureURL = fixtureDirectory.appendingPathComponent("DylibStudioUltimate")
            if FileManager.default.fileExists(atPath: executableFixtureURL.path) {
                try FileManager.default.removeItem(at: executableFixtureURL)
            }
            try FileManager.default.copyItem(at: executableURL, to: executableFixtureURL)
        } catch {
            lastError = "Could not prepare file-import UI test fixtures: \(error.localizedDescription)"
        }
    }

    public func importBinary(from url: URL) {
        guard !isImporting else { return }
        isImporting = true
        importProgress = 0
        importStageText = "Starting import"
        lastError = nil

        let documentsDirectory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        let sleighHome = Bundle.main.resourceURL?.appendingPathComponent("sleigh", isDirectory: true)
        let importService = BinaryImportService(bridge: bridge)

        Task { [weak self] in
            guard let self else { return }
            do {
                let imported = try await SerializedNativeWorker.shared.perform {
                    try importService.importItem(
                        at: url,
                        documentsDirectory: documentsDirectory,
                        sleighHome: sleighHome
                    ) { progress, stage in
                        Task { @MainActor [weak self] in
                            self?.importProgress = progress
                            self?.importStageText = stage
                        }
                    }
                }

                var updatedProjects = self.projects
                updatedProjects.insert(imported.record, at: 0)
                let indexURL = self.projectsIndexURL
                try await SerializedNativeWorker.shared.perform {
                    let data = try JSONEncoder().encode(updatedProjects)
                    try data.write(to: indexURL, options: .atomic)
                }
                self.projects = updatedProjects
                self.activeProject = imported.record
                self.patchHistoryJSON = imported.patchHistoryJSON
                self.snapshotsJSON = imported.snapshotsJSON
                self.exportedFileURL = URL(fileURLWithPath: imported.record.workingBinaryPath)
                self.importProgress = 1
                self.importStageText = "Import complete"
                Self.importLogger.info("Import completed: \(url.absoluteString, privacy: .private)")
                self.isImporting = false
                self.runAnalyzeEverything()
            } catch {
                Self.importLogger.error(
                    "Import failed for \(url.absoluteString, privacy: .private): \(error.localizedDescription, privacy: .public)"
                )
                self.isImporting = false
                self.importProgress = 0
                self.importStageText = ""
                self.lastError = "\(error.localizedDescription) If this item is in iCloud, download it in Files first and retry."
            }
        }
    }

    public func openProject(_ project: ProjectRecord) {
        activeProject = project
        lastError = nil
        let nativeBridge = bridge
        let sleighPath = Bundle.main.resourceURL?.appendingPathComponent("sleigh").path
        Task { [weak self] in
            do {
                let workspaceState = try await SerializedNativeWorker.shared.perform {
                    try nativeBridge.openProject(atPath: project.databasePath)
                    try nativeBridge.openSession(forBinary: project.workingBinaryPath, sleighHome: sleighPath)
                    return (nativeBridge.listPatchesJSON(), nativeBridge.listSnapshotsJSON())
                }
                guard let self, self.activeProject?.id == project.id else { return }
                self.patchHistoryJSON = workspaceState.0
                self.snapshotsJSON = workspaceState.1
                self.runAnalyzeEverything()
            } catch {
                guard let self else { return }
                self.lastError = "Could not open \(project.name): \(error.localizedDescription)"
            }
        }
    }

    public func cancelAnalysis() {
        analysisTask?.cancel()
        isAnalyzing = false
        analysisStageText = isArabicActive ? "تم إيقاف التحليل." : "Analysis cancelled."
    }

    public func runAnalyzeEverything() {
        guard let project = activeProject else { return }
        analysisTask?.cancel()
        isAnalyzing = true
        analysisProgress = 0.02
        lastError = nil

        // Respect thermal limits on real iPhone hardware
        var effectiveDepth = analysisDepth
        if ProcessInfo.processInfo.thermalState == .critical && effectiveDepth == .maximum {
            effectiveDepth = .deep
        }

        let bPath = project.workingBinaryPath
        let isAr = isArabicActive

        analysisTask = Task { [weak self] in
            guard let self else { return }
            do {
                let result = try await SerializedNativeWorker.shared.perform {
                    let rawAll = self.bridge.analyzeEverything(with: effectiveDepth) { progress, english, arabic in
                        Task { @MainActor [weak self] in
                            self?.analysisProgress = progress
                            self?.analysisStageText = isAr ? arabic : english
                        }
                        return true
                    }
                    let macho = DylibStudioBridge.analyzeMachO(atPath: bPath)
                    let objectiveC = DylibStudioBridge.recoverObjectiveC(atPath: bPath)
                    let swift = DylibStudioBridge.recoverSwift(atPath: bPath)
                    let stringsJSON = DylibStudioBridge.extractStrings(atPath: bPath, minLength: 3)
                    let crypto = DylibStudioBridge.analyzeCrypto(atPath: bPath, windowSize: 4096)
                    _ = self.bridge.saveAnalysisCacheKey("latest_full_analysis", payloadJSON: rawAll)
                    return (
                        macho,
                        objectiveC,
                        swift,
                        Self.decodeFunctions(from: rawAll),
                        Self.decodeStrings(from: stringsJSON),
                        Self.decodeCrypto(from: crypto)
                    )
                }
                self.machoRawJSON = result.0
                self.objcRawJSON = result.1
                self.swiftRawJSON = result.2
                self.functions = result.3
                self.strings = result.4
                self.cryptoSummary = result.5
                self.isAnalyzing = false
                self.analysisProgress = 1
                self.statusBanner = isAr
                    ? "اكتمل التحليل: \(result.3.count) دالة، \(result.4.count) نص."
                    : "Analysis complete: \(result.3.count) functions, \(result.4.count) strings."
            } catch {
                self.isAnalyzing = false
                self.lastError = "Analysis failed: \(error.localizedDescription)"
            }
        }
    }

    public func decompile(_ fn: BinaryFunctionItem) {
        selectedFunction = fn
        Task { [weak self] in
            guard let self else { return }
            let raw: String
            do {
                raw = try await SerializedNativeWorker.shared.perform {
                    self.bridge.decompileFunction(atVA: fn.offset)
                }
            } catch {
                self.lastError = "Decompilation failed: \(error.localizedDescription)"
                return
            }
            let decoded = try? JSONDecoder().decode(DecompilationResult.self, from: Data(raw.utf8))
            if let decoded, decoded.ok {
                self.activeDecompilation = decoded
            } else {
                self.lastError = "Decompiler error for \(fn.name)"
            }
        }
    }

    public func applyStringPatch(target: ExtractedStringItem, replacement: String, allowExpansion: Bool) -> (Bool, String) {
        guard var proj = activeProject else { return (false, "No active project") }
        let outURL = URL(fileURLWithPath: proj.workingBinaryPath)
            .deletingLastPathComponent()
            .appendingPathComponent("patched_\(Int(Date().timeIntervalSince1970))_\(proj.name)")

        let resJSON = DylibStudioBridge.patchString(
            inBinary: proj.workingBinaryPath,
            outputPath: outURL.path,
            fileOffset: target.fileOffset,
            originalUTF8: target.value,
            replacementUTF8: replacement,
            allowSectionExpansion: allowExpansion
        )

        guard let data = resJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (false, "Invalid native engine response")
        }

        if (obj["ok"] as? Bool) == true {
            _ = bridge.recordPatchJSON(resJSON)
            proj.workingBinaryPath = outURL.path
            activeProject = proj
            exportedFileURL = outURL
            if let idx = projects.firstIndex(where: { $0.id == proj.id }) {
                projects[idx] = proj
                persistProjects()
            }
            patchHistoryJSON = bridge.listPatchesJSON()
            let strsJ = DylibStudioBridge.extractStrings(atPath: outURL.path, minLength: 3)
            strings = Self.decodeStrings(from: strsJ)
            return (true, isArabicActive
                    ? "تم تعديل النص والتحقق من سلامة Mach-O. يتطلب الملف إعادة توقيع معتمدة (مثل ESign)."
                    : "String updated & Mach-O re-validated. Note: Code signature invalidated; authorized re-signing required.")
        } else {
            return (false, (obj["error"] as? String) ?? "Patch rejected safely")
        }
    }

    public func sendAIMessage(_ prompt: String) {
        let trimmed = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        aiMessages.append(AIMessage(isUser: true, text: trimmed, toolsInvoked: [], evidenceJSON: nil, planSteps: []))
        let hint = isArabicActive ? "ar" : "en"

        Task.detached(priority: .userInitiated) { [weak self] in
            guard let self else { return }
            let resp = self.bridge.executeAIRequest(trimmed, languageHint: hint)
            var answer = "Engine did not respond."
            var tools: [String] = []
            var steps: [String] = []
            var evStr: String? = nil

            if let data = resp.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                answer = (obj["answer"] as? String) ?? answer
                tools = (obj["tools_invoked"] as? [String]) ?? []
                if let plan = obj["proposed_plan"] as? [[String: Any]] {
                    steps = plan.compactMap { $0["description"] as? String }
                }
                if let ev = obj["evidence"],
                   let edata = try? JSONSerialization.data(withJSONObject: ev, options: .prettyPrinted) {
                    evStr = String(data: edata, encoding: .utf8)
                }
            }
            await MainActor.run {
                self.aiMessages.append(AIMessage(isUser: false, text: answer, toolsInvoked: tools, evidenceJSON: evStr, planSteps: steps))
            }
        }
    }

    public func exportRecoveredSource(format: String) -> String {
        guard let proj = activeProject else { return "" }
        let outDir = URL(fileURLWithPath: proj.workingBinaryPath)
            .deletingLastPathComponent()
            .appendingPathComponent("RecoveredSource_\(format)")
        let res = bridge.recoverSourceProject(toDir: outDir.path, format: format)
        if format == "zip" {
            exportedFileURL = URL(fileURLWithPath: outDir.path + ".zip")
        }
        return res
    }

    private nonisolated static func decodeFunctions(from rawAll: String) -> [BinaryFunctionItem] {
        guard let data = rawAll.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let fns = obj["functions"] as? [[String: Any]] else {
            return []
        }
        return fns.compactMap { dict in
            guard let name = dict["name"] as? String,
                  let offset = dict["offset"] as? UInt64 ?? (dict["offset"] as? Int).map({ UInt64(max(0, $0)) }) else {
                return nil
            }
            let size = (dict["size"] as? UInt64) ?? (dict["size"] as? Int).map({ UInt64(max(0, $0)) }) ?? 0
            return BinaryFunctionItem(name: name, offset: offset, size: size)
        }
    }

    private nonisolated static func decodeStrings(from rawJSON: String) -> [ExtractedStringItem] {
        struct Wrapper: Codable { let strings: [ExtractedStringItem]? }
        guard let data = rawJSON.data(using: .utf8),
              let w = try? JSONDecoder().decode(Wrapper.self, from: data) else { return [] }
        return w.strings ?? []
    }

    private nonisolated static func decodeCrypto(from rawJSON: String) -> CryptoAnalysisSummary? {
        guard let data = rawJSON.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CryptoAnalysisSummary.self, from: data)
    }

    private static let importLogger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "com.dylibstudio.ultimate",
        category: "DocumentImport"
    )
}
