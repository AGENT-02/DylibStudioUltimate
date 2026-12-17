import SwiftUI

@main
struct DylibStudioUltimateApp: App {
    @StateObject private var store = WorkspaceStore()
    @State private var isUnlocked = true

    var body: some Scene {
        WindowGroup {
            Group {
                if store.faceIDLockEnabled && !isUnlocked {
                    BiometricLockView(store: store) {
                        isUnlocked = true
                    }
                } else {
                    MainTabShellView(store: store)
                }
            }
            .tint(Color(red: 0.545, green: 0.361, blue: 0.965)) // Subtle Royal Purple #8B5CF6
            .environment(\.layoutDirection, store.layoutDirection)
            .onAppear {
                if store.faceIDLockEnabled {
                    isUnlocked = false
                }
            }
        }
    }
}

struct MainTabShellView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var selectedTab: Int = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            WorkspaceView(store: store, selectedTab: $selectedTab)
                .tabItem {
                    Label(store.L("tab_workspace"), systemImage: "folder.fill")
                }
                .tag(0)

            AnalyzeView(store: store)
                .tabItem {
                    Label(store.L("tab_analyze"), systemImage: "cpu")
                }
                .tag(1)

            EditorView(store: store)
                .tabItem {
                    Label(store.L("tab_editor"), systemImage: "slider.horizontal.3")
                }
                .tag(2)

            AIAssistantView(store: store)
                .tabItem {
                    Label(store.L("tab_ai"), systemImage: "sparkles")
                }
                .tag(3)

            SettingsView(store: store)
                .tabItem {
                    Label(store.L("tab_settings"), systemImage: "gearshape.fill")
                }
                .tag(4)
        }
    }
}

struct BiometricLockView: View {
    @ObservedObject var store: WorkspaceStore
    let onUnlock: () -> Void

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 52))
                .foregroundStyle(.tint)
            Text("Dylib Studio Ultimate")
                .font(.title2.weight(.semibold))
            Text(store.L("biometric_prompt"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Button(store.L("unlock_button")) {
                Task {
                    if await KeychainAndAuthService.authenticateBiometrics(reason: store.L("biometric_prompt")) {
                        onUnlock()
                    }
                }
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
    }
}
