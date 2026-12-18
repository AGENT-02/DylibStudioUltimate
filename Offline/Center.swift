import SwiftUI
import CryptoKit
import LocalAuthentication

actor LocalModel {
    static let shared=LocalModel()
    let root=fm.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("LocalModels")
    var model:URL {root.appendingPathComponent("assistant.gguf")}
    var checksum:URL {root.appendingPathComponent("digest.txt")}
    var loaded=false
    func state() throws -> String {
        let data=try decoded(ds_llm_status_json())
        let disk=(try? fm.attributesOfItem(atPath:model.path)[.size] as? NSNumber)?.intValue ?? 0
        return try pretty(["runtime":data["runtime"] ?? "llama.cpp","loaded":loaded,"storage_bytes":disk,"peak_rss_mb":data["peak_rss_mb"] ?? NSNull(),"model":data["model_desc"] ?? ""] as [String:Any])
    }
    func install(_ source:URL,expected:String) throws {
        guard !loaded,source.pathExtension.lowercased()=="gguf",expected.count==64,expected.allSatisfy({$0.isHexDigit}) else {throw EditError.invalid}
        let granted=source.startAccessingSecurityScopedResource()
        defer {if granted {source.stopAccessingSecurityScopedResource()}}
        try fm.createDirectory(at:root,withIntermediateDirectories:true)
        let temp=root.appendingPathComponent(UUID().uuidString)
        defer {try? fm.removeItem(at:temp)}
        try fm.copyItem(at:source,to:temp)
        guard try temp.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey]).isRegularFile==true,
              try temp.resourceValues(forKeys:[.isSymbolicLinkKey]).isSymbolicLink != true else {throw EditError.invalid}
        let data=try Data(contentsOf:temp,options:.alwaysMapped)
        guard data.count>32,data.count<1_500_000_000,data.prefix(4)==Data("GGUF".utf8),hash(data)==expected.lowercased() else {throw EditError.unsafe}
        guard !fm.fileExists(atPath:model.path) else {throw CocoaError(.fileWriteFileExists)}
        try expected.lowercased().write(to:checksum,atomically:true,encoding:.utf8)
        try fm.moveItem(at:temp,to:model)
    }
    func load() throws {
        guard !loaded else {return}
        guard ProcessInfo.processInfo.thermalState.rawValue < ProcessInfo.ThermalState.serious.rawValue,
              try hash(Data(contentsOf:model,options:.alwaysMapped))==String(contentsOf:checksum,encoding:.utf8) else {throw EditError.unsafe}
        _=try decoded(ds_llm_load_model_json(model.path,1024,2,0))
        loaded=true
    }
    func unload(remove:Bool) throws {
        if loaded {_=try decoded(ds_llm_unload_model_json());loaded=false}
        if remove {
            try fm.removeItem(at:model)
            try? fm.removeItem(at:checksum)
        }
    }
    func interpret(_ text:String) throws -> Intent? {
        guard loaded,text.count<=500 else {return nil}
        let result=try decoded(ds_llm_generate_json("Return only the old and new label as old|new. Copy both from the user. Do not translate.",text,96,0))
        guard let raw=result["text"] as? String else {return nil}
        let parts=raw.split(separator:"|").map {String($0).trimmingCharacters(in:.whitespacesAndNewlines)}
        guard parts.count==2,parts.allSatisfy({!$0.isEmpty && text.contains($0)}) else {return nil}
        return Intent(original:parts[0],replacement:parts[1])
    }
}
func nativeCheck() throws -> String {
    let result=try decoded(ds_assemble_arm64_json("add w0, w0, #7",0))
    let encoded=(result["bytes_hex"] as? String)?.replacingOccurrences(of:" ",with:"").lowercased()
    guard encoded=="001c0011",let ops=result["capstone_roundtrip"] as? [String],ops.first?.hasPrefix("add ")==true else {throw EngineFailure("ADD round trip failed")}
    return "Keystone → Capstone ✓ "+ops.joined(separator:" ")
}

struct Center:View {
    let ar:Bool
    let model=LocalModel.shared
    @State var digest=""
    @State var status=""
    @State var message=""
    @State var checking=false
    @State var select=false
    @State var remove=false
    @AppStorage("protectUI") var protect=false
    func l(_ en:String,_ arabic:String)->String {ar ? arabic : en}
    func run(_ action:@escaping () async throws ->String) {
        checking=true;message=""
        Task {
            defer {checking=false}
            do {message=try await action();status=try await model.state()}
            catch {message=error.localizedDescription}
        }
    }
    var body:some View {
        Form {
            Section("ARM64 • ARM64e") {
                Text((try? consume(ds_engine_version())) ?? "Unavailable")
                ForEach(["manifest.json","revisions.txt"],id:\.self) { name in
                    if let url=Bundle.main.url(forResource:name,withExtension:nil),let text=try? String(contentsOf:url,encoding:.utf8) {
                        NavigationLink(name) {Evidence(text:text)}
                    }
                }
                Button(l("Test assembler and decoder","اختبار التجميع والتحليل")) {run {try nativeCheck()}}
            }
            Section("GGUF • llama.cpp") {
                Text(l("Optional text model. Import trusted weights under 1.5 GB and paste the publisher’s SHA-256. Loading verifies compatibility. No automatic downloads.","نموذج نصي اختياري. استخدم ملفاً موثوقاً أصغر من ١٫٥ غيغابايت مع بصمة الناشر. يتم فحص التوافق عند التحميل."))
                TextField("SHA-256",text:$digest).autocorrectionDisabled().textInputAutocapitalization(.never)
                Button(l("Import verified model","استيراد نموذج")) {select=true}.disabled(digest.count != 64)
                Button(l("Load model","تحميل النموذج")) {run {try await model.load();return "✓"}}
                Button(l("Free memory","تحرير الذاكرة")) {run {try await model.unload(remove:false);return "✓"}}
                Button(l("Remove weights","حذف النموذج"),role:.destructive) {remove=true}
                    .confirmationDialog("GGUF",isPresented:$remove) {
                        Button(l("Delete","حذف"),role:.destructive) {run {try await model.unload(remove:true);return "✓"}}
                    }
                Text(status).font(.caption.monospaced()).environment(\.layoutDirection,.leftToRight)
            }
            Section(l("App lock","قفل التطبيق")) {
                Text(l("Files shared in Documents remain accessible in Files.","تبقى المستندات المشتركة متاحة في تطبيق الملفات."))
                Button(protect ? l("Disable lock","إلغاء القفل") : l("Enable biometric or passcode lock","تفعيل القفل")) {
                    run {
                        if try await LAContext().evaluatePolicy(.deviceOwnerAuthentication,localizedReason:l("Change Studio lock","تغيير القفل")) {protect.toggle()}
                        return ""
                    }
                }
            }
        }.disabled(checking)
        .safeAreaInset(edge:.bottom) {
            if checking {ProgressView()} else if !message.isEmpty {Text(message).padding().background(.regularMaterial)}
        }
        .task {status=(try? await model.state()) ?? ""}
        .sheet(isPresented:$select) {
            DocumentPicker(mode:.single) { urls in
                select=false
                guard let url=urls?.first else {return}
                run {try await model.install(url,expected:digest);return "SHA-256 ✓"}
            }
        }
        .navigationTitle(l("Engines & models","المحركات والنماذج"))
    }
}

struct LockedWorkspace: View {
    @Environment(\.scenePhase) var phase
    @AppStorage("protectUI") var protect=false
    @AppStorage("arabic") var ar=false
    @State var unlocked=false
    @State var error=""
    var body:some View {
        Group {
            if protect && !unlocked {
                VStack {
                    Button(ar ? "فتح التطبيق" : "Unlock Studio") {
                        Task {
                            do {unlocked=try await LAContext().evaluatePolicy(.deviceOwnerAuthentication,localizedReason:ar ? "فتح التطبيق" : "Unlock Studio")}
                            catch {self.error=error.localizedDescription}
                        }
                    }.buttonStyle(.borderedProminent)
                    Text(error)
                }
            } else {Home()}
        }
        .onChange(of:phase) { _,value in
            if value == .background {
                unlocked=false
                Task {try? await LocalModel.shared.unload(remove:false)}
            }
        }
        .onChange(of:protect) {_,value in unlocked=value}
    }
}
