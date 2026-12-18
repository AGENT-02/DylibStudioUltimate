import SwiftUI

struct Evidence:View {
    let text:String
    @State var find=""
    var body:some View {
        VStack {
            TextField("Search • بحث",text:$find).textFieldStyle(.roundedBorder).padding(.horizontal)
            ScrollView([.horizontal,.vertical]) {
                LazyVStack(alignment:.leading,spacing:3) {
                    let lines=text.components(separatedBy:.newlines)
                    ForEach(lines.indices,id:\.self) { i in
                        if find.isEmpty || lines[i].localizedCaseInsensitiveContains(find) {
                            Text(verbatim:lines[i]).font(.system(.caption,design:.monospaced)).textSelection(.enabled)
                        }
                    }
                }
            }.environment(\.layoutDirection,.leftToRight)
        }
    }
}
struct EvidenceSheet:Identifiable {
    let id=UUID()
    let title:String
    let content:String
}
struct FunctionView:View {
    let recovered:Recovery
    let ar:Bool
    @State private var key="C"
    var body:some View {
        VStack {
            Text(recovered.function.display).font(.caption.monospaced())
            Picker("View",selection:$key) {
                ForEach(recovered.views.keys.sorted(),id:\.self) {Text($0).tag($0)}
            }
            Text(ar ? "تحليل تقريبي، راجع التعليمات الأصلية" : "Reconstruction is approximate. Check the assembly.").font(.footnote)
            Evidence(text:recovered.views[key] ?? "")
            NavigationLink(ar ? "شرح" : "Explain") {ExplainPanel(report:recovered.views[key] ?? "",ar:ar)}
        }.navigationTitle(recovered.function.name).navigationBarTitleDisplayMode(.inline)
    }
}

struct Workbench:View {
    let r:Report
    let ar:Bool
    let items:[URL]
    let engine=Analyzer.shared
    @State var level=0
    @State var functions=[Discovered]()
    @State var query=""
    @State var running=false
    @State var job:Task<Void,Never>?
    @State var message=""
    @State var info:EvidenceSheet?
    @State var selected:Recovery?
    @State var output:URL?
    @State var pattern=""
    @State var assembly=""
    @State var progress=""
    func l(_ en:String,_ arabic:String)->String {ar ? arabic : en}
    func run(_ work:@escaping () async throws -> Void) {
        running=true;message="";progress=""
        job=Task { @MainActor in
            let start=Date()
            defer {running=false}
            do {
                try await work()
                try Task.checkCancellation()
                message=String(format:"%.0f ms",Date().timeIntervalSince(start)*1000)
            } catch is CancellationError {message=l("Cancelled","أُلغي")}
            catch {message=error.localizedDescription}
        }
    }
    func show(_ title:String,_ work:@escaping () async throws -> String) {
        run {
            let value=try await work()
            try Task.checkCancellation()
            info=EvidenceSheet(title:title,content:value)
        }
    }
    var body:some View {
        List {
            if r.analysis.contains("Mach-O 64") && !r.analysis.contains("Stopped:") {
                analysis
            }
            Section(l("Inspect","فحص")) {
                ForEach(["Mach-O","Objective-C","Swift","Crypto","Strings","Archive","Decode"],id:\.self) { name in
                    Button(name) {show(name) {try await engine.metadata(r.url,name)}}
                }
                Menu(l("Compare with","مقارنة مع")) {
                    ForEach(items.filter {$0 != r.url},id:\.self) { url in
                        Button(url.lastPathComponent) {show("Diff") {try await engine.compare(r.url,url)}}
                    }
                }.disabled(items.count<2)
                Menu(l("Read crash report","قراءة تقرير التعطل")) {
                    ForEach(items.filter {["ips","crash","txt"].contains($0.pathExtension)},id:\.self) { log in
                        Button(log.lastPathComponent) {show("Crash") {try await engine.crash(log,binary:r.url)}}
                    }
                }.disabled(!items.contains {["ips","crash","txt"].contains($0.pathExtension)})
            }
            Section(l("Byte pattern","نمط البايت")) {
                TextField("AA ?? FF",text:$pattern).autocorrectionDisabled()
                Button(l("Find","البحث")) {
                    let p=pattern
                    show("Hex") {try await Task.detached {try pretty(decoded(ds_hex_search_pattern_json(r.url.path,p,500)))}.value}
                }.disabled(pattern.isEmpty || pattern.count>512)
            }
            Section("Keystone → Capstone") {
                TextField("ARM64",text:$assembly,axis:.vertical).autocorrectionDisabled().textInputAutocapitalization(.never)
                Button(l("Assemble preview at 0","معاينة التجميع عند ٠")) {
                    let input=assembly
                    show("ARM64") {try await Task.detached {try pretty(decoded(ds_assemble_arm64_json(input,0)))}.value}
                }.disabled(assembly.isEmpty || assembly.count>512 || assembly.contains("."))
            }
        }
        .disabled(running)
        .safeAreaInset(edge:.bottom) {
            if running {
                HStack {ProgressView();Text(progress);Button(l("Cancel after current operation","إلغاء بعد العملية الحالية")) {job?.cancel()}}.padding().background(.regularMaterial)
            } else if !message.isEmpty {Text(message).font(.footnote).padding().background(.regularMaterial)}
        }
        .navigationTitle(l("Analysis","التحليل"))
        .sheet(item:$info) { item in NavigationStack {Evidence(text:item.content).navigationTitle(item.title)}}
        .sheet(item:$selected) { value in NavigationStack {FunctionView(recovered:value,ar:ar)}}
        .onDisappear {job?.cancel();Task {await engine.close(r.url)}}
    }
    @ViewBuilder var analysis:some View {
        Section("Rizin • Ghidra") {
            Picker("",selection:$level) {
                Text(l("Quick","سريع")).tag(0)
                Text(l("Deep","عميق")).tag(1)
                Text(l("Maximum","أقصى")).tag(2)
            }.pickerStyle(.segmented).onChange(of:level) {_,_ in functions=[];output=nil}
            Button(l("Discover functions","اكتشاف الدوال")) {
                run {
                    let list=try await engine.load(r.url,r.digest,level)
                    try Task.checkCancellation()
                    functions=list
                    if list.isEmpty {throw EngineFailure(l("No functions found","لم يتم العثور على دوال"))}
                }
            }
            if !functions.isEmpty {
                Button(l("Analysis report","تقرير التحليل")) {show("Report") {try await engine.summary(r.url)}}
                Button(l("Call graph data","بيانات الاستدعاءات")) {show("Calls") {try await engine.graph(r.url)}}
                Button(l("Recover all discovered functions","استعادة كل الدوال المكتشفة")) {
                    run {
                        output=try await engine.export(r.url) { done,total in
                            Task { @MainActor in progress="\(done) / \(total)" }
                        }
                    }
                }
                if let output {ShareLink(item:output)}
            }
        }
        if !functions.isEmpty {
            Section(l("Functions","الدوال")+" (\(functions.count))") {
                TextField(l("Filter","بحث"),text:$query)
                ForEach(functions.filter {query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || $0.display.contains(query)}) { fn in
                    Button {
                        run {
                            let data=try await engine.recover(r.url,fn)
                            try Task.checkCancellation()
                            selected=data
                        }
                    } label: {
                        VStack(alignment:.leading) {Text(fn.name);Text(fn.display).font(.caption.monospaced())}
                    }
                }
            }
        }
    }
}
extension Recovery:Identifiable {var id:Int {function.id}}
