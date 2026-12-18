import SwiftUI
import UniformTypeIdentifiers

enum ImportMode: String, Identifiable {
    case single, batch, folder
    var id: String { rawValue }
}

struct DocumentPicker: UIViewControllerRepresentable {
    let mode: ImportMode
    let finish: ([URL]?) -> Void

    func makeCoordinator() -> Handler { Handler(finish) }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let controller = Self.controller(mode)
        controller.delegate = context.coordinator
        return controller
    }

    static func controller(_ mode: ImportMode) -> UIDocumentPickerViewController {
        let folder = mode == .folder
        let picker = UIDocumentPickerViewController(
            forOpeningContentTypes: folder ? [.folder] : [.item],
            asCopy: !folder
        )
        picker.allowsMultipleSelection = mode == .batch
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    @MainActor final class Handler: NSObject, UIDocumentPickerDelegate {
        private var completion: (([URL]?) -> Void)?
        init(_ finish: @escaping ([URL]?) -> Void) { completion = finish }
        private func complete(_ urls: [URL]?) {
            let callback = completion
            completion = nil
            callback?(urls)
        }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            complete(urls)
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            complete(nil)
        }
    }
}

struct ImportedFiles {
    var added = [URL]()
    var failures = [String]()
    init(_ urls: [URL]) {
        for url in urls {
            do {
                guard url.isFileURL else { throw CocoaError(.fileReadUnsupportedScheme) }
                added += try files(coordinatedCopy(url))
            } catch {
                let detail = error as NSError
                failures.append("\(url.lastPathComponent) • \(detail.localizedDescription) (\(detail.domain) \(detail.code))")
            }
        }
    }
}

@MainActor func importTest() throws {
    let source = docs.deletingLastPathComponent().appendingPathComponent("tmp/Example.dylib")
    let picker = DocumentPicker.controller(.single)
    var received = [[URL]?]()
    let handler = DocumentPicker.Handler { received.append($0) }
    handler.documentPicker(picker,didPickDocumentsAt:[source])
    handler.documentPickerWasCancelled(picker)
    guard !picker.allowsMultipleSelection, DocumentPicker.controller(.batch).allowsMultipleSelection,
          received.count == 1, let urls = received[0], urls == [source] else {throw CocoaError(.fileReadUnknown)}
    let batch = ImportedFiles(urls + [source.appendingPathExtension("missing")])
    guard batch.added.count == 1, batch.failures.count == 1, let copy = batch.added.first,
          copy != source, copy.lastPathComponent == source.lastPathComponent,
          try Report(copy).analysis.contains("Mach-O 64  arm64"),
          try Data(contentsOf:copy) == Data(contentsOf:source) else {throw CocoaError(.fileReadCorruptFile)}
    try editTest(copy)
    try editTest(source.deletingLastPathComponent().appendingPathComponent("ExampleE.dylib"))
    print("PASS: picker delegate, single/batch configuration, dylib copy and analysis, partial error")
}
