import Foundation

public enum ExperienceMode: String, CaseIterable, Identifiable, Codable {
    case beginner
    case developer
    case expert

    public var id: String { rawValue }
}

public enum AppLanguage: String, CaseIterable, Identifiable, Codable {
    case system
    case english = "en"
    case arabic = "ar"

    public var id: String { rawValue }
}

public enum DecompilerViewMode: String, CaseIterable, Identifiable {
    case beginner = "Beginner"
    case cPseudocode = "C"
    case objc = "ObjC"
    case objcpp = "ObjC++"
    case swift = "Swift"
    case arm64 = "ARM64"
    case sleighPCode = "SLEIGH"
    case irEsil = "IR"
    case cfg = "CFG"
    case validation = "Validation"

    public var id: String { rawValue }
}

public struct ProjectRecord: Identifiable, Codable, Hashable {
    public let id: UUID
    public var name: String
    public var workingBinaryPath: String
    public var originalBackupPath: String
    public var sha256: String
    public var fileSize: Int64
    public var isFavorite: Bool
    public var lastOpened: Date
    public var databasePath: String
}

public struct BinaryFunctionItem: Identifiable, Codable, Hashable {
    public var id: UInt64 { offset }
    public let name: String
    public let offset: UInt64
    public let size: UInt64

    public var addressHex: String { String(format: "0x%llx", offset) }
}

public struct ExtractedStringItem: Identifiable, Codable, Hashable {
    public var id: String { "\(fileOffset)_\(value)" }
    public let value: String
    public let encoding: String
    public let section: String
    public let category: String
    public let safeUIEditable: Bool
    public let safetyNote: String
    public let fileOffset: UInt64
    public let virtualAddress: String
    public let byteLength: Int
    public let duplicateCount: Int

    enum CodingKeys: String, CodingKey {
        case value, encoding, section, category
        case safeUIEditable = "safe_ui_editable"
        case safetyNote = "safety_note"
        case fileOffset = "file_offset"
        case virtualAddress = "virtual_address"
        case byteLength = "byte_length"
        case duplicateCount = "duplicate_count"
    }
}

public struct DecompilationValidation: Codable, Hashable {
    public let addressStart: String
    public let addressEnd: String
    public let byteSize: Int64
    public let instructionCount: Int
    public let basicBlockCount: Int
    public let knownControlFlowEdges: Int
    public let recoveredInstructionCoverage: Double
    public let unresolvedIndirectBranches: Int
    public let unsupportedInstructions: Int
    public let confidence: String
    public let provenance: String
    public let reconstructionDisclaimer: String

    enum CodingKeys: String, CodingKey {
        case addressStart = "address_start"
        case addressEnd = "address_end"
        case byteSize = "byte_size"
        case instructionCount = "instruction_count"
        case basicBlockCount = "basic_block_count"
        case knownControlFlowEdges = "known_control_flow_edges"
        case recoveredInstructionCoverage = "recovered_instruction_coverage"
        case unresolvedIndirectBranches = "unresolved_indirect_branches"
        case unsupportedInstructions = "unsupported_instructions"
        case confidence, provenance
        case reconstructionDisclaimer = "reconstruction_disclaimer"
    }
}

public struct DecompilationResult: Codable {
    public let ok: Bool
    public let engine: String
    public let functionName: String
    public let address: String
    public let latencyMs: Double
    public let rawGhidraC: String
    public let cPseudocode: String
    public let objcStyle: String
    public let objcppStyle: String
    public let swiftStyle: String
    public let arm64Asm: String
    public let sleighPCode: String
    public let irEsil: String
    public let beginnerEn: String
    public let beginnerAr: String
    public let validation: DecompilationValidation

    enum CodingKeys: String, CodingKey {
        case ok, engine, address, validation
        case functionName = "function_name"
        case latencyMs = "latency_ms"
        case rawGhidraC = "raw_ghidra_c"
        case cPseudocode = "c_pseudocode"
        case objcStyle = "objc_style"
        case objcppStyle = "objcpp_style"
        case swiftStyle = "swift_style"
        case arm64Asm = "arm64_asm"
        case sleighPCode = "sleigh_pcode"
        case irEsil = "ir_esil"
        case beginnerEn = "beginner_en"
        case beginnerAr = "beginner_ar"
    }
}

public struct EntropyWindow: Identifiable, Codable {
    public var id: UInt64 { offset }
    public let offset: UInt64
    public let size: Int
    public let entropy: Double
    public let classification: String
}

public struct CryptoConstantHit: Identifiable, Codable {
    public var id: String { "\(name)_\(fileOffset)" }
    public let name: String
    public let algorithm: String
    public let fileOffset: UInt64
    public let fileOffsetHex: String

    enum CodingKeys: String, CodingKey {
        case name, algorithm
        case fileOffset = "file_offset"
        case fileOffsetHex = "file_offset_hex"
    }
}

public struct CryptoAnalysisSummary: Codable {
    public let ok: Bool
    public let overallEntropy: Double
    public let highEntropyWindowCount: Int
    public let fairplayEncrypted: Bool
    public let classificationNote: String
    public let cryptoConstants: [CryptoConstantHit]
    public let cryptoImports: [String]
    public let entropyWindows: [EntropyWindow]

    enum CodingKeys: String, CodingKey {
        case ok
        case overallEntropy = "overall_entropy"
        case highEntropyWindowCount = "high_entropy_window_count"
        case fairplayEncrypted = "fairplay_encrypted"
        case classificationNote = "classification_note"
        case cryptoConstants = "crypto_constants"
        case cryptoImports = "crypto_imports"
        case entropyWindows = "entropy_windows"
    }
}

public struct AIMessage: Identifiable {
    public let id = UUID()
    public let isUser: Bool
    public let text: String
    public let toolsInvoked: [String]
    public let evidenceJSON: String?
    public let planSteps: [String]
    public let timestamp = Date()
}

public struct ScreenshotOCRMatch: Identifiable {
    public let id = UUID()
    public let recognizedText: String
    public let boundingBox: CGRect
    public let matchedString: ExtractedStringItem?
    public let confidence: Double
}
