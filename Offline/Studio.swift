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
    let path = source.resolvingSymlinksInPath().standardizedFileURL.path
    guard !docs.resolvingSymlinksInPath().path.hasPrefix(path+"/"), path != docs.resolvingSymlinksInPath().path else {
        throw CocoaError(.fileReadNoPermission)
    }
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
    let archive: Archive?
    let picture: Picture?
    let hasAbout:Bool
    let editable: String?
    init(_ file: URL) throws {
        let data = try Data(contentsOf:file,options:.mappedIfSafe)
        if ["ipa","zip"].contains(file.pathExtension.lowercased()) {
            archive = try Archive(data)
        } else {archive = nil}
        hasAbout = file.pathExtension.lowercased()=="dylib" && BeegramAbout.state(data) != nil
        picture = try? Picture(file)
        url = file
        digest = hash(data)
        analysis = data.withUnsafeBytes { raw in
            String(cString:inspectBytes(raw.bindMemory(to:UInt8.self).baseAddress,raw.count))
        }
        var lines = [String]()
        for offset in stride(from:0,to:min(data.count,4096),by:16) {
            let row = data[offset..<min(offset+16,data.count)]
            let bytes = row.map { String(format:"%02x",$0) }
            lines.append(String(format:"%08x  ",offset) + bytes.joined(separator:" "))
        }
        hex = lines.joined(separator:"\n")
        if data.count <= 2_000_000, (try? validate(data,ext:file.pathExtension)) != nil {
            editable = String(data:data,encoding:.utf8)
        } else { editable = nil }
    }
}
@main struct Studio: App {
    init() {
        #if targetEnvironment(simulator)
        if CommandLine.arguments.contains("--self-test") {
            do {
                try importTest()
                try cipherTest()
                try imageTest()
                let zip = try Archive(Data(base64Encoded:"UEsDBBQAAAAIAG6Fkl2DFtyMAwAAAAEAAAAKAAAALi4vb3V0c2lkZasAAFBLAwQUAAAACABuhZJdQ7+mowQAAAACAAAAGgAAAFBheWxvYWQvVGVzdC5hcHAvbWVudS5qc29uq64FAFBLAQIUAxQAAAAIAG6Fkl2DFtyMAwAAAAEAAAAKAAAAAAAAAAAAAACAAQAAAAAuLi9vdXRzaWRlUEsBAhQDFAAAAAgAboWSXUO/pqMEAAAAAgAAABoAAAAAAAAAAAAAAIABKwAAAFBheWxvYWQvVGVzdC5hcHAvbWVudS5qc29uUEsFBgAAAAACAAIAgAAAAGcAAAAAAA==")!)
                guard zip.entries.count == 1, let member = zip.entries.first else {return}
                let unpacked = try zip.extract(member)
                guard try Data(contentsOf:unpacked) == Data("{}".utf8) else {return}
                let url = fm.temporaryDirectory.appendingPathComponent("menu.json")
                let d = Data(#"{"menu":"ملف"}"#.utf8)
                try d.write(to:url)
                let copy = try coordinatedCopy(url)
                let edited = try save(Data("{}".utf8),original:copy)
                guard try Report(copy).digest == hash(d), try Report(edited).editable == "{}",
                      (try? save(Data("{".utf8),original:copy)) == nil else { return }
                try Data("PASS: ARM64 + ARM64e bilingual menu edits, longer Arabic title, unchanged adjacent bytes, oversize rejection, byte-exact reversal, picker delegate, dylib copy and analysis, partial error, AES and ChaCha round trips and tamper rejection, ZIP traversal filtering and inflate, reference image ranking and PNG replacement, coordinated import, Arabic JSON, verified export, invalid edit rejected\n".utf8).write(to:docs.appendingPathComponent("pass"))
                Task.detached {await integrationTests()}
            } catch {try? error.localizedDescription.write(to:docs.appendingPathComponent("engine-fail"),atomically:true,encoding:.utf8)}

        }
        #endif
    }
    var body: some Scene { WindowGroup { LockedWorkspace().tint(.purple) } }
}
struct Home: View {
    @AppStorage("arabic") var ar = Locale.preferredLanguages.first?.hasPrefix("ar") == true
    @AppStorage("level") var level = 0
    @State var picker: ImportMode?
    @State var status = ""
    @State var busy = false
    @State var message = ""
    @State var items = [URL]()
    @State var report: Report?
    @State var origin: MemberOrigin?
    @State var versions = [URL]()
    @State var index = 0
    @State var draft = ""
    @State var search = ""
    @State var matches = [URL:Float]()
    @State var replacePicker = false
    @State var replacement: Picture?
    @State var ocr = ""
    @State var review = false
    func l(_ en:String,_ arabic:String)->String { ar ? arabic : en }
    func work<T>(_ action:@escaping () throws -> T, then:@escaping (T)->Void) {
        busy = true
        Task {
            do {
                let result = try await Task.detached(priority:.userInitiated) {try action()}.value
                busy = false
                then(result)
            } catch {busy = false; message = error.localizedDescription; status = message}
        }
    }
    func receive(_ urls: [URL]?) {
        picker = nil
        guard let urls else {return}
        guard !urls.isEmpty else {
            status = l("Files returned no selection. Try copying to the Dylib Studio folder.", "لم يتم تحديد ملف. انسخه إلى مجلد التطبيق.")
            return
        }
        search = ""
        status = l("Importing ","جارٍ استيراد ") + urls[0].lastPathComponent
        work({ ImportedFiles(urls) }) { result in
            let incoming = Set(result.added)
            items.removeAll { incoming.contains($0) }
            items.insert(contentsOf:result.added,at:0)
            message = result.failures.joined(separator:"\n")
            if let first = result.added.first(where:{url in
                let parent=url.deletingLastPathComponent()
                return parent.pathExtension.lowercased()=="framework" && parent.deletingPathExtension().lastPathComponent==url.lastPathComponent
            }) ?? result.added.first {
                open(first)
            } else {
                status = result.failures.first ?? l("Folder contains no files","المجلد فارغ")
            }
        }
    }
    func refresh() {
        guard !busy else {return}
        work({try files(docs)}) { found in
            let known = Set(found)
            items = items.filter {known.contains($0)}
            let current = Set(items)
            items.insert(contentsOf:found.filter {!current.contains($0)},at:0)
        }
    }
    func open(_ url: URL, at position:Int? = nil, from member:MemberOrigin? = nil) {
        status = l("Reading ","جارٍ فتح ") + url.lastPathComponent
        let chain=versions
        work({
            let value=try Report(url)
            if let position,chain.count>1 {try VersionHistory.store(chain,position)}
            return value
        }) { value in
            status = l("Opened ","تم فتح ") + url.lastPathComponent
            matches = [:]; ocr = ""; report = value
            draft = value.editable ?? ""
            if let position {index = position} else {origin=member;versions = [url];index = 0}
        }
    }
    func saveVersion(_ url: URL) {
        let data = Data(draft.utf8)
        work({try save(data,original:url)}) { output in
            items.insert(output,at:0)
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
                    Button {picker = .single} label: {
                        Label(l("Open one file","فتح ملف واحد"), systemImage:"doc.badge.plus")
                    }
                    Button {picker = .batch} label: {
                        Label(l("Import multiple files","استيراد عدة ملفات"),systemImage:"doc.on.doc")
                    }
                    Button {picker = .folder} label: {
                        Label(l("Import folder","استيراد مجلد"),systemImage:"folder.badge.plus")
                    }
                    Button {search = "";refresh()} label: {
                        Label(l("Refresh local files","تحديث الملفات المحلية"),systemImage:"arrow.clockwise")
                    }
                    if fm.fileExists(atPath:VersionHistory.record.path) {
                        Button {
                            work({try VersionHistory.load()}) { saved in
                                origin=nil
                                versions=saved.0
                                open(saved.0[saved.1],at:saved.1)
                            }
                        } label:{Label(l("Resume latest edit history","استئناف سجل التعديلات الأخير"),systemImage:"clock.arrow.circlepath")}
                    }
                    NavigationLink(l("Engines & models","المحركات والنماذج")) { Center(ar:ar) }
                    if busy {ProgressView()}
                    if !status.isEmpty {Text(status).font(.callout).textSelection(.enabled)}
                }
                if !search.isEmpty {
                    NavigationLink {
                        UniversalStrings(files:items,query:search,ar:ar) {original,output in
                            items.insert(output,at:0)
                            origin=nil;versions=[original,output]
                            open(output,at:1)
                        }
                    } label:{Label(l("Search recovered text across files","بحث في نصوص الملفات"),systemImage:"magnifyingglass")}
                }
                if !search.isEmpty,let r=report {
                    NavigationLink {
                        Assistant(file:r.url,ar:ar,initialQuery:search) {output in
                            items.insert(output,at:0)
                            versions=Array(versions.prefix(index+1))+[output]
                            open(output,at:index+1)
                        }
                    } label: {
                        Label(l("Deep search in ","بحث عميق في ")+r.url.lastPathComponent,systemImage:"text.magnifyingglass")
                    }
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
            .searchable(text:$search,prompt:l("Files or recovered text","ملفات أو نص مسترجع"))
            .navigationTitle(l("Workspace","مساحة العمل"))
            .toolbar { Button(ar ? "English" : "العربية") {ar.toggle()} }
            .onAppear { if items.isEmpty {refresh()} }
            .onOpenURL { url in receive([url]) }
            .sheet(item:$picker) { mode in
                DocumentPicker(mode:mode,finish:receive).ignoresSafeArea()
            }
            .alert(l("Workspace error","خطأ"),isPresented:Binding(get:{!message.isEmpty},set:{if !$0 {message=""}})) {
                Button(l("Close","إغلاق")) {message=""}
            } message: { Text(message) }
        }.environment(\.layoutDirection,ar ? .rightToLeft : .leftToRight)
    }
    @ViewBuilder func imageTools(_ r:Report) -> some View {
        if let picture = r.picture {
            Section(l("Image tools","أدوات الصور")) {
                Image(decorative:picture.image,scale:1).resizable().scaledToFit().frame(maxHeight:200)
                Text("\(picture.image.width) × \(picture.image.height) • \(picture.type)")
                NavigationLink(l("Find an icon in this screenshot","تحديد أيقونة في لقطة الشاشة")) {
                    VisualSearch(pic:picture,items:items.filter {$0 != r.url && ["png","jpg","jpeg"].contains($0.pathExtension.lowercased())},ar:ar) {open($0)}
                }
                Button(l("Read text with Vision","قراءة النص")) {
                    work({try picture.recognize()}) {ocr = $0.isEmpty ? l("No text found","لا يوجد نص") : $0}
                }
                if !ocr.isEmpty {Text(ocr).textSelection(.enabled)}
                Button(l("Rank up to 50 local images","ترتيب حتى ٥٠ صورة محلية")) {
                    let candidates = items.filter {$0 != r.url && ["png","jpg","jpeg"].contains($0.pathExtension.lowercased())}
                    work({
                        try visualMatches(picture,candidates:candidates)
                    }) { scores in
                        matches = scores
                        if scores.isEmpty {message = l("No matches available","لا توجد نتائج")}
                    }
                }
                ForEach(matches.keys.sorted {matches[$0,default:0]<matches[$1,default:0]}.prefix(8),id:\.self) { url in
                    Button(url.lastPathComponent + String(format:" • %.3f",matches[url,default:0])) {open(url)}
                }
                Button(l("Choose replacement image","اختيار صورة بديلة")) {replacePicker = true}
                    .fileImporter(isPresented:$replacePicker,allowedContentTypes:[.png,.jpeg]) { response in
                        work({try Picture(coordinatedCopy(response.get()))}) { value in replacement = value }
                    }
            }
            .sheet(isPresented:Binding(get:{replacement != nil},set:{if !$0 {replacement=nil}})) {
                if let value = replacement {
                    VStack(spacing:20) {
                        Text(r.url.lastPathComponent).font(.headline)
                        Image(decorative:value.image,scale:1).resizable().scaledToFit().frame(maxHeight:300)
                        Button(l("Create replacement copy","إنشاء نسخة بديلة")) {
                            replacement = nil
                            work({try value.replacing(r.url)}) { output in
                                items.insert(output,at:0)
                                versions = Array(versions.prefix(index+1)) + [output]
                                open(output,at:index+1)
                            }
                        }.buttonStyle(.borderedProminent)
                        Button(l("Cancel","إلغاء")) {replacement = nil}
                    }.padding()
                }
            }
        }
    }
    @ViewBuilder func details(_ r: Report) -> some View {
        Section {
            if r.url.pathExtension.lowercased()=="dylib" {
                NavigationLink {ExportAuditView(file:r.url,ar:ar)} label:{Label(l("Verify export","التحقق من التصدير"),systemImage:"doc.text.magnifyingglass")}
            }
            if r.hasAbout {
                NavigationLink {
                    AboutEditor(file:r.url,ar:ar) { output in
                        items.insert(output,at:0)
                        versions=Array(versions.prefix(index+1))+[output]
                        open(output,at:index+1)
                    }
                } label:{Label(l("Beegram About","حول Beegram"),systemImage:"person.text.rectangle")}
            }
            NavigationLink {
                ResourceBrowser(file:r.url,archive:r.archive,ar:ar) { output in
                    items.insert(output,at:0)
                    versions=Array(versions.prefix(index+1))+[output]
                    open(output,at:index+1)
                }
            } label: {Label(l("Images & URLs","الصور والروابط"),systemImage:"photo.on.rectangle.angled")}
            NavigationLink {
                Assistant(file:r.url,ar:ar) { output in
                    items.insert(output,at:0)
                    versions = Array(versions.prefix(index+1)) + [output]
                    open(output,at:index+1)
                }
            } label: {Label(l("Edit strings","تعديل النصوص"),systemImage:"bubble.left.and.text.bubble.right")}
        }
        if let archive = r.archive {
            NavigationLink(l("Browse extractable members","عرض عناصر الأرشيف") + " (\(archive.entries.count))") {
                MemberList(entries: archive.entries) { entry in
                    work({ try archive.extract(entry) }) { url in
                        items.insert(url,at:0)
                        open(url,from:MemberOrigin(archive:archive,file:r.url,digest:r.digest,entry:entry))
                    }
                }
            }
        }
        if let origin,index>0 {
            PackageAction(origin:origin,version:r.url,ar:ar) {items.insert($0,at:0)}.id(r.url)
        }
        imageTools(r)
        Section(r.url.lastPathComponent) {
            NavigationLink(l("Native workbench","التحليل المتقدم")) {Workbench(r:r,ar:ar,items:items)}
            NavigationLink(l("Explain report","شرح التقرير")) {ExplainPanel(report:r.analysis,ar:ar)}
            NavigationLink(l("Encrypt or decrypt","تشفير أو فك التشفير")) {CryptoPanel(file:r.url,ar:ar)}
            ShareLink(item:r.url) {Label(l("Share current copy","مشاركة النسخة الحالية"),systemImage:"square.and.arrow.up")}
            if let base = r.editable {
                TextEditor(text:$draft).font(.system(.body,design:.monospaced)).frame(minHeight:180)
                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                Button(l("Save verified copy","حفظ نسخة بعد التحقق")) {review = true}
                    .disabled(draft == base)
                    .confirmationDialog(l("Keep original and save these changes?","حفظ التعديلات مع الاحتفاظ بالأصل؟"),isPresented:$review) {
                        Button(l("Save","حفظ")) {saveVersion(r.url)}
                    } message: {Text("\(base.utf8.count) → \(draft.utf8.count) bytes")}
            }
            if versions.count > 1 {
                Menu(l("Versions","الإصدارات")) {
                    ForEach(versions.indices,id:\.self) { i in
                        Button((i==0 ? l("Original","الأصل") : l("Edit ","تعديل ")+String(i))+(i==index ? " ✓" : "")) {open(versions[i],at:i)}
                    }
                }
                Button(l("Undo saved edit","تراجع")) {open(versions[index-1],at:index-1)}.disabled(index==0)
                Button(l("Redo","إعادة")) {open(versions[index+1],at:index+1)}.disabled(index+1>=versions.count)
            } else if r.editable == nil && r.picture == nil {
                Text(l("Direct text editing supports UTF-8 JSON, plists and strings up to 2 MB.","يدعم التحرير ملفات JSON و plist و strings بترميز UTF-8 حتى ٢ ميغابايت.")).font(.footnote)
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

struct MemberList: View {
    @Environment(\.dismiss) var dismiss
    let entries:[Entry]
    let select:(Entry)->Void
    @State private var query = ""
    var body: some View {
        List(entries.filter {query.isEmpty || $0.name.localizedCaseInsensitiveContains(query)}) { item in
            Button(item.name) {dismiss();select(item)}
        }.searchable(text:$query)
    }
}
