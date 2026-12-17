import Foundation
import UIKit
import Vision

/// Real Apple Vision OCR analyzer powering the Screenshot-to-Editor workflow.
/// Recognizes visible tweak menu labels and matches them against genuine
/// extracted Mach-O binary strings with confidence scoring.
public final class VisionScreenshotAnalyzer {
    public static func analyzeScreenshot(
        _ image: UIImage,
        binaryStrings: [ExtractedStringItem]
    ) async throws -> [ScreenshotOCRMatch] {
        guard let cgImage = image.cgImage else { return [] }

        return try await withCheckedThrowingContinuation { continuation in
            let request = VNRecognizeTextRequest { req, err in
                if let err {
                    continuation.resume(throwing: err)
                    return
                }
                let observations = (req.results as? [VNRecognizedTextObservation]) ?? []
                var matches: [ScreenshotOCRMatch] = []

                for obs in observations {
                    guard let top = obs.topCandidates(1).first else { continue }
                    let text = top.string.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard text.count >= 2 else { continue }

                    // Match recognized UI label against safe editable Mach-O strings
                    let lower = text.lowercased()
                    var best: ExtractedStringItem? = nil
                    var bestScore: Double = 0.0

                    for candidate in binaryStrings where candidate.safeUIEditable {
                        let clow = candidate.value.lowercased()
                        if clow == lower {
                            best = candidate
                            bestScore = 1.0
                            break
                        } else if clow.contains(lower) || lower.contains(clow) {
                            let ratio = Double(min(clow.count, lower.count)) / Double(max(clow.count, lower.count))
                            if ratio > bestScore {
                                bestScore = ratio * 0.9
                                best = candidate
                            }
                        }
                    }

                    matches.append(ScreenshotOCRMatch(
                        recognizedText: text,
                        boundingBox: obs.boundingBox,
                        matchedString: best,
                        confidence: best != nil ? bestScore : Double(top.confidence) * 0.35
                    ))
                }
                continuation.resume(returning: matches)
            }
            request.recognitionLevel = .accurate
            request.recognitionLanguages = ["en-US", "ar-SA"]
            request.usesLanguageCorrection = true

            let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
            do {
                try handler.perform([request])
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}
