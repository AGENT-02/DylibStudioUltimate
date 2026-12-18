import XCTest
@testable import DylibStudioUltimate

final class DylibStudioUltimateTests: XCTestCase {
    func testImportDetectionAcceptsExtensionlessMachOAndArchiveFormats() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("DylibStudioImportTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let extensionlessMachO = directory.appendingPathComponent("executable")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: extensionlessMachO)
        XCTAssertEqual(try BinaryImportService.detectFileType(at: extensionlessMachO), .macho)

        let ipa = directory.appendingPathComponent("application.ipa")
        try Data([0x00]).write(to: ipa)
        XCTAssertEqual(try BinaryImportService.detectFileType(at: ipa), .archive)

        let zip = directory.appendingPathComponent("archive.zip")
        try Data([0x00]).write(to: zip)
        XCTAssertEqual(try BinaryImportService.detectFileType(at: zip), .archive)

        XCTAssertEqual(try BinaryImportService.detectFileType(at: directory), .folder)
    }

    func testImportDetectionRejectsUnrecognizedFiles() throws {
        let invalidFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("invalid-\(UUID().uuidString).txt")
        try Data("not a binary".utf8).write(to: invalidFile)
        defer { try? FileManager.default.removeItem(at: invalidFile) }
        XCTAssertThrowsError(try BinaryImportService.detectFileType(at: invalidFile))
    }

    func testEngineCapabilitiesAndOfflineZeroJIT() throws {
        let capStr = DylibStudioBridge.engineCapabilitiesJSON()
        let data = try XCTUnwrap(capStr.data(using: .utf8))
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["ok"] as? Bool, true)
        XCTAssertEqual(obj["offline_first"] as? Bool, true)
        XCTAssertEqual(obj["jit_required"] as? Bool, false)
    }

    func testKeystoneAndCapstoneARM64RoundTrip() throws {
        let resStr = DylibStudioBridge.assembleARM64("mov x0, #42; ret", baseVA: 0x100004000)
        let data = try XCTUnwrap(resStr.data(using: .utf8))
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["ok"] as? Bool, true)
        XCTAssertEqual(obj["byte_size"] as? Int, 8)
        XCTAssertEqual(obj["aligned_4bytes"] as? Bool, true)
    }

    func testSwift5SymbolDemangling() {
        let demangled = DylibStudioBridge.demangleSwiftSymbol("_$s11DylibStudio12MenuSettingsV5titleSSvg")
        XCTAssertTrue(demangled.contains("DylibStudio.MenuSettings.title"))
    }

    func testCryptoAESGCMRoundTrip() throws {
        let encReq = #"{"operation":"encrypt","algorithm":"aes-256-gcm","input_hex":"44796c6962","key_hex":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","iv_hex":"000102030405060708090a0b"}"#
        let encRes = DylibStudioBridge.cryptoTransform(withRequestJSON: encReq)
        let encObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(encRes.utf8)) as? [String: Any])
        XCTAssertEqual(encObj["ok"] as? Bool, true)
        let ct = try XCTUnwrap(encObj["output_hex"] as? String)
        let tag = try XCTUnwrap(encObj["tag_hex"] as? String)

        let decReq = #"{"operation":"decrypt","algorithm":"aes-256-gcm","input_hex":"\#(ct)","key_hex":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","iv_hex":"000102030405060708090a0b","tag_hex":"\#(tag)"}"#
        let decRes = DylibStudioBridge.cryptoTransform(withRequestJSON: decReq)
        let decObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(decRes.utf8)) as? [String: Any])
        XCTAssertEqual(decObj["ok"] as? Bool, true)
        XCTAssertEqual(decObj["output_hex"] as? String, "44796c6962")
    }

    func testLocalLLMRuntimeStatus() throws {
        let status = DylibStudioBridge.localLLMStatusJSON()
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(status.utf8)) as? [String: Any])
        XCTAssertEqual(obj["ok"] as? Bool, true)
    }
}
