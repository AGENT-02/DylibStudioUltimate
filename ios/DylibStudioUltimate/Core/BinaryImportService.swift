import Foundation
import OSLog
import UniformTypeIdentifiers

enum BinaryImportFileType: String, Equatable {
    case macho
    case archive
    case folder
}

struct ImportedWorkspaceProject {
    let record: ProjectRecord
    let patchHistoryJSON: String
    let snapshotsJSON: String
}

struct BinaryImportService {
    private static let logger = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "com.dylibstudio.ultimate",
        category: "DocumentImport"
    )
    private let bridge: DylibStudioBridge

    init(bridge: DylibStudioBridge) {
        self.bridge = bridge
    }

    func importItem(
        at sourceURL: URL,
        documentsDirectory: URL,
        sleighHome: URL?,
        reportProgress: @escaping (Double, String) -> Void
    ) throws -> ImportedWorkspaceProject {
        Self.logger.info("Import started for selected URL: \(sourceURL.absoluteString, privacy: .private)")
        Self.logAndReport(0.05, "Preparing selected item", reportProgress)

        let hasSecurityScope = sourceURL.startAccessingSecurityScopedResource()
        defer {
            if hasSecurityScope {
                sourceURL.stopAccessingSecurityScopedResource()
            }
        }

        try waitForICloudDownloadIfNeeded(at: sourceURL) { stage in
            Self.logAndReport(0.12, stage, reportProgress)
        }

        let projectID = UUID()
        let projectDirectory = documentsDirectory
            .appendingPathComponent("DylibStudioWorkspace", isDirectory: true)
            .appendingPathComponent(projectID.uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: projectDirectory, withIntermediateDirectories: true)

        let sourceCopyURL = projectDirectory.appendingPathComponent(
            "source_" + safeFilename(sourceURL.lastPathComponent),
            isDirectory: (try sourceURL.resourceValues(forKeys: [.isDirectoryKey])).isDirectory == true
        )
        Self.logAndReport(0.22, "Copying selected item into the workspace", reportProgress)
        try coordinatedCopy(from: sourceURL, to: sourceCopyURL)

        let fileType = try Self.detectFileType(at: sourceCopyURL)
        Self.logger.info("Detected selected item type: \(fileType.rawValue, privacy: .public)")
        Self.logAndReport(0.38, "Detected \(fileType.rawValue); validating contents", reportProgress)

        let binaryURL: URL
        switch fileType {
        case .macho:
            binaryURL = sourceCopyURL
        case .folder:
            binaryURL = try Self.findMachO(in: sourceCopyURL)
        case .archive:
            let extractionDirectory = projectDirectory.appendingPathComponent("extracted", isDirectory: true)
            try FileManager.default.createDirectory(at: extractionDirectory, withIntermediateDirectories: true)
            let inspected = Self.parseNativeResult(
                DylibStudioBridge.inspectArchive(atPath: sourceCopyURL.path),
                failureMessage: "This ZIP or IPA file could not be opened. Verify that it is a valid, unencrypted archive."
            )
            guard inspected["ok"] as? Bool == true else {
                throw Self.nativeError(inspected, fallback: "The selected archive is invalid or damaged.")
            }
            Self.logAndReport(0.48, "Safely extracting the selected archive", reportProgress)
            let extracted = Self.parseNativeResult(
                DylibStudioBridge.extractArchiveSafely(
                    atPath: sourceCopyURL.path,
                    toDir: extractionDirectory.path,
                    maxBytes: 4 * 1024 * 1024 * 1024
                ),
                failureMessage: "The archive could not be safely extracted."
            )
            guard extracted["ok"] as? Bool == true else {
                throw Self.nativeError(extracted, fallback: "The archive could not be safely extracted.")
            }
            binaryURL = try Self.findMachO(in: extractionDirectory)
        }

        guard Self.hasMachOMagic(at: binaryURL) else {
            throw BinaryImportError.unsupportedFile(
                "No Mach-O executable was found. Select a dylib, framework, IPA/ZIP containing an app, or a folder containing a Mach-O binary."
            )
        }

        let workingURL = projectDirectory.appendingPathComponent(
            "working_" + safeFilename(binaryURL.lastPathComponent)
        )
        if binaryURL.standardizedFileURL != sourceCopyURL.standardizedFileURL {
            Self.logAndReport(0.62, "Preparing the executable for analysis", reportProgress)
            try FileManager.default.copyItem(at: binaryURL, to: workingURL)
        } else {
            try FileManager.default.moveItem(at: sourceCopyURL, to: workingURL)
        }

        let databaseURL = projectDirectory.appendingPathComponent("project.sqlite")
        Self.logAndReport(0.72, "Initializing the project database and native engines", reportProgress)
        try bridge.openProject(atPath: databaseURL.path)
        let importJSON = bridge.importBinary(atPath: workingURL.path, displayName: sourceURL.lastPathComponent)
        let importResult = Self.parseNativeResult(
            importJSON,
            failureMessage: "The native engine could not import this executable."
        )
        guard importResult["ok"] as? Bool == true else {
            throw Self.nativeError(importResult, fallback: "The native engine could not import this executable.")
        }

        Self.logAndReport(0.86, "Opening the analysis session", reportProgress)
        let resolvedSleighPath = sleighHome?.path
        try bridge.openSession(forBinary: workingURL.path, sleighHome: resolvedSleighPath)

        let record = ProjectRecord(
            id: projectID,
            name: sourceURL.lastPathComponent,
            workingBinaryPath: workingURL.path,
            originalBackupPath: (importResult["preserved_copy_path"] as? String) ?? workingURL.path,
            sha256: (importResult["sha256"] as? String) ?? "",
            fileSize: (importResult["file_size"] as? Int64) ?? 0,
            isFavorite: false,
            lastOpened: Date(),
            databasePath: databaseURL.path
        )
        Self.logAndReport(0.96, "Finishing workspace setup", reportProgress)
        return ImportedWorkspaceProject(
            record: record,
            patchHistoryJSON: bridge.listPatchesJSON(),
            snapshotsJSON: bridge.listSnapshotsJSON()
        )
    }

    static func detectFileType(at url: URL) throws -> BinaryImportFileType {
        let values = try url.resourceValues(forKeys: [.isDirectoryKey])
        if values.isDirectory == true {
            return .folder
        }
        let ext = url.pathExtension.lowercased()
        if ext == "ipa" || ext == "zip" || isZipArchive(at: url) {
            return .archive
        }
        if hasMachOMagic(at: url) {
            return .macho
        }
        throw BinaryImportError.unsupportedFile(
            "This file is not a supported Mach-O executable, framework, IPA, or ZIP archive."
        )
    }

    private static func findMachO(in directory: URL) throws -> URL {
        let fileManager = FileManager.default
        if let executable = bundleExecutable(in: directory), hasMachOMagic(at: executable) {
            return executable
        }

        guard let enumerator = fileManager.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey],
            options: [.skipsHiddenFiles, .skipsPackageDescendants]
        ) else {
            throw BinaryImportError.unreadableItem("The selected folder could not be inspected.")
        }

        var candidates: [URL] = []
        for case let candidate as URL in enumerator {
            let values = try candidate.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey])
            if values.isDirectory == true,
               let executable = bundleExecutable(in: candidate),
               hasMachOMagic(at: executable) {
                return executable
            }
            if values.isRegularFile == true, hasMachOMagic(at: candidate) {
                candidates.append(candidate)
            }
        }

        guard let selected = candidates.sorted(by: { $0.path < $1.path }).first else {
            throw BinaryImportError.unsupportedFile(
                "No Mach-O executable was found in the selected folder. Choose a folder containing a dylib, framework, or app executable."
            )
        }
        return selected
    }

    private static func bundleExecutable(in bundleURL: URL) -> URL? {
        let infoURL = bundleURL.appendingPathComponent("Info.plist")
        guard let data = try? Data(contentsOf: infoURL),
              let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let executableName = info["CFBundleExecutable"] as? String,
              !executableName.isEmpty else {
            return nil
        }
        return bundleURL.appendingPathComponent(executableName)
    }

    private static func hasMachOMagic(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let bytes = try? handle.read(upToCount: 4), bytes.count == 4 else { return false }
        let magic = bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return [
            0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE,
            0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA
        ].contains(magic)
    }

    private static func isZipArchive(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let bytes = try? handle.read(upToCount: 4), bytes.count >= 4 else { return false }
        return bytes[0] == 0x50 && bytes[1] == 0x4B &&
            [(UInt8(0x03), UInt8(0x04)), (UInt8(0x05), UInt8(0x06)), (UInt8(0x07), UInt8(0x08))]
            .contains((bytes[2], bytes[3]))
    }

    private static func logAndReport(
        _ progress: Double,
        _ stage: String,
        _ reportProgress: (Double, String) -> Void
    ) {
        logger.info("Import stage: \(stage, privacy: .public)")
        reportProgress(progress, stage)
    }

    private func waitForICloudDownloadIfNeeded(
        at url: URL,
        reportStage: (String) -> Void
    ) throws {
        let keys: Set<URLResourceKey> = [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey]
        guard try url.resourceValues(forKeys: keys).isUbiquitousItem == true else { return }
        reportStage("Waiting for the iCloud file to download")
        try FileManager.default.startDownloadingUbiquitousItem(at: url)

        let deadline = Date().addingTimeInterval(180)
        while Date() < deadline {
            let status = try url.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey])
                .ubiquitousItemDownloadingStatus
            if status == .current { return }
            Thread.sleep(forTimeInterval: 0.25)
        }
        throw BinaryImportError.cloudDownloadTimedOut(
            "The iCloud download did not finish. Check your connection, download the item in Files, and try again."
        )
    }

    private func coordinatedCopy(from sourceURL: URL, to destinationURL: URL) throws {
        var coordinationError: NSError?
        var copyError: Error?
        var didCopy = false
        NSFileCoordinator(filePresenter: nil).coordinate(
            readingItemAt: sourceURL,
            options: [],
            error: &coordinationError
        ) { coordinatedURL in
            do {
                try FileManager.default.copyItem(at: coordinatedURL, to: destinationURL)
                didCopy = true
            } catch {
                copyError = error
            }
        }
        if let coordinationError { throw coordinationError }
        if let copyError { throw copyError }
        guard didCopy else {
            throw BinaryImportError.unreadableItem("File coordination did not provide access to the selected item.")
        }
    }

    private static func parseNativeResult(_ json: String, failureMessage: String) -> [String: Any] {
        guard let data = json.data(using: .utf8),
              let result = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return ["ok": false, "error": failureMessage]
        }
        return result
    }

    private static func nativeError(_ result: [String: Any], fallback: String) -> Error {
        BinaryImportError.nativeFailure((result["error"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? fallback)
    }

    private func safeFilename(_ filename: String) -> String {
        let sanitized = filename.replacingOccurrences(of: "/", with: "_")
        return sanitized.isEmpty ? UUID().uuidString : sanitized
    }
}

enum BinaryImportError: LocalizedError {
    case unsupportedFile(String)
    case unreadableItem(String)
    case cloudDownloadTimedOut(String)
    case nativeFailure(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedFile(let message),
             .unreadableItem(let message),
             .cloudDownloadTimedOut(let message),
             .nativeFailure(let message):
            return message
        }
    }
}
