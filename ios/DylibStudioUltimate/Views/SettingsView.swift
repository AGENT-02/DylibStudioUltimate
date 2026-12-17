import SwiftUI

struct SettingsView: View {
    @ObservedObject var store: WorkspaceStore
    @State private var capabilitiesJSON = ""

    var body: some View {
        NavigationStack {
            Form {
                Section(store.L("interface_and_language")) {
                    Picker(store.L("experience_mode"), selection: $store.mode) {
                        Text(store.L("mode_beginner")).tag(ExperienceMode.beginner)
                        Text(store.L("mode_developer")).tag(ExperienceMode.developer)
                        Text(store.L("mode_expert")).tag(ExperienceMode.expert)
                    }

                    Picker(store.L("language_label"), selection: $store.language) {
                        Text(store.L("lang_system")).tag(AppLanguage.system)
                        Text("English").tag(AppLanguage.english)
                        Text("العربية").tag(AppLanguage.arabic)
                    }
                }

                Section(store.L("analysis_engine_settings")) {
                    Picker(store.L("analysis_depth"), selection: $store.analysisDepth) {
                        Text(store.L("depth_quick")).tag(DSAnalysisDepth.quick)
                        Text(store.L("depth_deep")).tag(DSAnalysisDepth.deep)
                        Text(store.L("depth_maximum")).tag(DSAnalysisDepth.maximum)
                    }

                    Toggle(store.L("offline_only_mode"), isOn: $store.offlineOnlyMode)
                    Toggle(store.L("external_ai_consent"), isOn: $store.externalAIConsentGranted)
                        .disabled(store.offlineOnlyMode)
                }

                Section(store.L("security_section")) {
                    Toggle(store.L("face_id_lock"), isOn: $store.faceIDLockEnabled)
                }

                Section(store.L("integrated_engines_section")) {
                    Text(DylibStudioBridge.engineVersion())
                        .font(.caption.monospaced())
                        .environment(\.layoutDirection, .leftToRight)
                    Button(store.L("inspect_engine_capabilities")) {
                        capabilitiesJSON = DylibStudioBridge.engineCapabilitiesJSON()
                    }
                    if !capabilitiesJSON.isEmpty {
                        Text(capabilitiesJSON)
                            .font(.caption2.monospaced())
                            .environment(\.layoutDirection, .leftToRight)
                    }
                }

                Section(store.L("esign_notice_title")) {
                    Text(store.L("esign_notice_body"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(store.L("tab_settings"))
        }
    }
}
