import SwiftUI
import CryptoKit
import UniformTypeIdentifiers
import Vision

let fm = FileManager.default
let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
func hash(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format:"%02x",$0) }.joined()
}
func coordinatedCopy(_ source: URL) throws -> URL {
    let granted = source.startAccessingSecurityScopedResource()
    defer { if granted { source.stopAccessingSecurityScopedResource() } }
    let folder = docs.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: folder, withIntermediateDirectories: true)
    let dest = folder.appendingPathComponent(source.lastPathComponent)
    var error: NSError?
    var failure: Error?
    NSFileCoordinator().coordinate(readingItemAt: source, options: [], error: &error) { url in
        do { try fm.copyItem(at: url, to: dest) } catch { failure = error }
    }
    if let problem = error as Error? ?? failure {
        try? fm.removeItem(at: folder)
        throw problem
    }
    return dest
}
func files(_ root: URL) throws -> [URL] {
    let v = try root.resourceValues(forKeys:[.isDirectoryKey,.isSymbolicLinkKey])
    guard v.isSymbolicLink != true else { throw CocoaError(.fileReadNoPermission) }
    if v.isDirectory != true { return [root] }
    var result = [URL]()
    var pending = [root]
    while let dir = pending.popLast() {
        for url in try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys:nil) {
            let info = try url.resourceValues(forKeys:[.isDirectoryKey,.isRegularFileKey,.isSymbolicLinkKey])
            if info.isSymbolicLink == true { continue }
            if info.isDirectory == true { pending.append(url) }
            if info.isRegularFile == true { result.append(url) }
        }
    }
    return result.sorted { $0.path < $1.path }
}
func validate(_ data: Data, ext: String) throws {
    switch ext.lowercased() {
    case "json": _ = try JSONSerialization.jsonObject(with:data, options:.fragmentsAllowed)
    case "plist","strings": _ = try PropertyListSerialization.propertyList(from:data,format:nil)
    default: throw CocoaError(.fileReadUnsupportedScheme)
    }
}
func save(_ data: Data, original: URL) throws -> URL {
    try validate(data, ext: original.pathExtension)
    let dir = docs.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at:dir,withIntermediateDirectories:true)
    let output = dir.appendingPathComponent(original.lastPathComponent)
    try data.write(to:output, options:.atomic)
    guard hash(try Data(contentsOf:output)) == hash(data) else {throw CocoaError(.fileWriteUnknown)}
    return output
}
struct Report {
    let url: URL
    let digest: String
    let analysis: String
    let hex: String
    let editable: String?
    init(_ file: URL) throws {
        let data = try Data(contentsOf:file,options:.mappedIfSafe)
        url = file
        digest = hash(data)
        analysis = data.withUnsafeBytes { raw in
            String(cString:inspectBytes(raw.bindMemory(to:UInt8.self).baseAddress,raw.count))
        }
        hex = stride(from:0,to:min(data.count,4096),by:16).map { offset in
            String(format:"%08x  ",offset) + data[offset..<min(offset+16,data.count)].map { String(format:"%02x",$0) }.joined(separator:" ")
        }.joined(separator:"\n")
        if data.count <= 2_000_000, (try? validate(data,ext:file.pathExtension)) != nil {
            editable = String(data:data,encoding:.utf8)
        } else { editable = nil }
    }
}
@main struct Studio: App {
    init() {
        if CommandLine.arguments.contains("--self-test") {
            do {
                let url = fm.temporaryDirectory.appendingPathComponent("menu.json")
                let d = Data(#"{"menu":"ملف"}"#.utf8)
                try d.write(to:url)
                let copy = try coordinatedCopy(url)
                let edited = try save(Data("{}".utf8),original:copy)
                guard try Report(copy).digest == hash(d), try Report(edited).editable == "{}",
                      (try? save(Data("{".utf8),original:copy)) == nil else { return }
                try Data("PASS: coordinated import, Arabic JSON, verified export, invalid edit rejected\n".utf8).write(to:docs.appendingPathComponent("pass"))
            } catch { print(error) }
        }
    }
    var body: some Scene { WindowGroup { Home().tint(.purple) } }
}
struct Home: View {
    @AppStorage("arabic") var ar = Locale.preferredLanguages.first?.hasPrefix("ar") == true
    @AppStorage("level") var level = 0
    @State var picker = false
    @State var folder = false
    @State var busy = false
    @State var message = ""
    @State var items = [URL]()
    @State var report: Report?
    @State var versions = [URL]()
    @State var index = 0
    @State var draft = ""
    @State var search = ""
    @State var review = false
    func l(_ en:String,_ arabic:String)->String { ar ? arabic : en }
    func work<T>(_ action:@escaping () throws -> T, then:@escaping (T)->Void) {
        busy = true
        Task {
            do {
                let result = try await Task.detached(priority:.userInitiated) {try action()}.value
                busy = false
                then(result)
            } catch {busy = false; message = error.localizedDescription}
        }
    }
    func open(_ url: URL, at position:Int? = nil) {
        work({try Report(url)}) { value in
            report = value
            draft = value.editable ?? ""
            if let position {index = position} else {versions = [url];index = 0}
        }
    }
    func saveVersion(_ url: URL) {
        let data = Data(draft.utf8)
        work({try save(data,original:url)}) { output in
            versions = Array(versions.prefix(index+1)) + [output]
            open(output,at:index+1)
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        }
    }
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label("Dylib Studio Ultimate",systemImage:"square.stack.3d.up.fill")
                        .font(.title2.bold()).foregroundStyle(.purple)
                    Picker("",selection:$level) {
                        Text(l("Beginner","مبتدئ")).tag(0)
                        Text(l("Developer","مطور")).tag(1)
                        Text(l("Expert","خبير")).tag(2)
                    }.pickerStyle(.segmented)
                    Button {folder = false;picker = true} label: {
                        Label(l("Import files","استيراد ملفات"), systemImage:"doc.badge.plus")
                    }
                    Button {folder = true;picker = true} label: {
                        Label(l("Import folder","استيراد مجلد"),systemImage:"folder.badge.plus")
                    }
                    if busy {ProgressView()}
                }
                if let r = report { details(r) }
                Section(l("Local files","الملفات المحلية")) {
                    ForEach(items.filter {search.isEmpty || $0.lastPathComponent.localizedCaseInsensitiveContains(search)},id:\.self) { url in
                        Button {open(url)} label: {
                            VStack(alignment:.leading) {
                                Text(url.lastPathComponent)
                                Text(url.deletingLastPathComponent().lastPathComponent).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .disabled(busy)
            .searchable(text:$search,prompt:l("Find a file","بحث عن ملف"))
            .navigationTitle(l("Workspace","مساحة العمل"))
            .toolbar { Button(ar ? "English" : "العربية") {ar.toggle()} }
            .onAppear {work({try files(docs)}) {items = $0}}
            .fileImporter(isPresented:$picker,allowedContentTypes:folder ? [.folder] : [.item,.data],allowsMultipleSelection:true) { result in
                do {
                    let urls = try result.get()
                    work({
                        var added = [URL](), errors = [String]()
                        for url in urls {
                            do {added += try files(coordinatedCopy(url))}
                            catch {errors.append(url.lastPathComponent+" • "+error.localizedDescription)}
                        }
                        return (added,errors)
                    }) { pair in
                        items.insert(contentsOf:pair.0,at:0)
                        message = pair.1.joined(separator:"\n")
                        if let first = pair.0.first {open(first)}
                    }
                } catch {message = error.localizedDescription}
            }
            .alert(l("Workspace error","خطأ"),isPresented:Binding(get:{!message.isEmpty},set:{if !$0 {message=""}})) {
                Button(l("Close","إغلاق")) {message=""}
            } message: { Text(message) }
        }.environment(\.layoutDirection,ar ? .rightToLeft : .leftToRight)
    }
    @ViewBuilder func details(_ r: Report) -> some View {
        Section(r.url.lastPathComponent) {
            ShareLink(item:r.url) {Label(l("Share current copy","مشاركة النسخة الحالية"),systemImage:"square.and.arrow.up")}
            if let base = r.editable {
                TextEditor(text:$draft).font(.system(.body,design:.monospaced)).frame(minHeight:180)
                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                Button(l("Save verified copy","حفظ نسخة بعد التحقق")) {review = true}
                    .disabled(draft == base)
                    .confirmationDialog(l("Keep original and save these changes?","حفظ التعديلات مع الاحتفاظ بالأصل؟"),isPresented:$review) {
                        Button(l("Save","حفظ")) {saveVersion(r.url)}
                    } message: {Text("\(base.utf8.count) → \(draft.utf8.count) bytes")}
                Button(l("Undo saved edit","تراجع")) {open(versions[index-1],at:index-1)}.disabled(index==0)
                Button(l("Redo","إعادة")) {open(versions[index+1],at:index+1)}.disabled(index+1>=versions.count)
            } else {
                Text(l("Read only. Editing supports UTF-8 JSON, plists and strings up to 2 MB.","للقراءة فقط. يدعم التحرير ملفات JSON و plist و strings بترميز UTF-8 حتى ٢ ميغابايت.")).font(.footnote)
            }
            Text("SHA-256  "+r.digest).font(.caption.monospaced()).textSelection(.enabled)
        }
        Section(l("Inspection","الفحص")) {
            ScrollView([.horizontal,.vertical]) {
                Text(verbatim:level==0 ? String(r.analysis.prefix(300)) : r.analysis)
                    .font(.system(.caption,design:.monospaced)).textSelection(.enabled)
            }.frame(height:level==0 ? 100 : 320).environment(\.layoutDirection,.leftToRight)
            if level==2 {
                ScrollView([.horizontal,.vertical]) {Text(verbatim:r.hex).font(.caption.monospaced()).textSelection(.enabled)}
                    .frame(height:260).environment(\.layoutDirection,.leftToRight)
            }
        }
    }
}
