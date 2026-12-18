import Foundation

final class SerializedNativeWorker {
    static let shared = SerializedNativeWorker()

    private let queue = DispatchQueue(label: "com.dylibstudio.native-worker", qos: .userInitiated)

    private init() {}

    func perform<T>(_ operation: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                continuation.resume(with: Result(catching: operation))
            }
        }
    }
}
