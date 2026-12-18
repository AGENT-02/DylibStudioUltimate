import OSLog
import SwiftUI
import UniformTypeIdentifiers

struct UnrestrictedDocumentPicker: UIViewControllerRepresentable {
    @Binding var isPresented: Bool
    let initialDirectoryURL: URL?
    let onSelection: ([URL]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(isPresented: $isPresented, onSelection: onSelection)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = false
        picker.directoryURL = initialDirectoryURL
        picker.delegate = context.coordinator
        context.coordinator.retain(picker)
        return picker
    }

    func updateUIViewController(_ picker: UIDocumentPickerViewController, context: Context) {
        picker.delegate = context.coordinator
        context.coordinator.update(isPresented: $isPresented, onSelection: onSelection)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private static let logger = Logger(
            subsystem: Bundle.main.bundleIdentifier ?? "com.dylibstudio.ultimate",
            category: "DocumentPicker"
        )
        private var isPresented: Binding<Bool>
        private var onSelection: ([URL]) -> Void
        private var retainedPicker: UIDocumentPickerViewController?

        init(isPresented: Binding<Bool>, onSelection: @escaping ([URL]) -> Void) {
            self.isPresented = isPresented
            self.onSelection = onSelection
        }

        func retain(_ picker: UIDocumentPickerViewController) {
            retainedPicker = picker
        }

        func update(isPresented: Binding<Bool>, onSelection: @escaping ([URL]) -> Void) {
            self.isPresented = isPresented
            self.onSelection = onSelection
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            Self.logger.info("Picker selection callback received \(urls.count, privacy: .public) URL(s)")
            for url in urls {
                Self.logger.info("Picker selected URL: \(url.absoluteString, privacy: .private)")
            }
            isPresented.wrappedValue = false
            onSelection(urls)
            retainedPicker = nil
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            Self.logger.info("Picker cancellation callback received")
            isPresented.wrappedValue = false
            retainedPicker = nil
        }
    }
}
