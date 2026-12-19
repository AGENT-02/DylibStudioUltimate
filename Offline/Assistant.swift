import SwiftUI
import Vision
#if canImport(FoundationModels)
import FoundationModels

@available(iOS 26.0,*)
@Generable
struct ProposedLabel {
    @Guide(description:"Exact old text named in the request, or menu title for a menu title request. Empty for unsupported tasks.")
    var oldText:String
    @Guide(description:"Exact replacement provided by the user, preserving its spelling and language. Empty when unspecified.")
    var newText:String
}
#endif

struct Assistant: View {
    let file:URL
    let ar:Bool
    var initialQuery=""
    let applied:(URL)->Void
    @Environment(\.dismiss) var dismiss
    @State private var document:LabelDocument?
    @State private var prompt=""
    @State private var history=[String]()
    @State private var key=""
    @State private var editing=false
    @State private var saved:URL?
    @State private var replacement=""
    @State private var approval:String?
    @State private var busy=false
    @State private var error=""
    @State private var attach=false
    @State private var shot:Picture?
    @State private var recognized=[String]()
    @State private var filter=""
    @State private var pageHistory=[Int]()
    @State private var includeEvidence=false
    @State private var job:Task<Void,Never>?
    func l(_ en:String,_ arabic:String)->String {ar ? arabic : en}
    var current:LabelValue? {document?.labels.first {$0.id==key}}
    func select(_ label:LabelValue) {key=label.id;approval=nil;error="";replacement="";editing=true}
    func run(_ block:@escaping () async throws -> Void) {
        busy=true;error=""
        job=Task { @MainActor in
            defer {busy=false}
            do {try await block()} catch is CancellationError {} catch {self.error=error.localizedDescription}
        }
    }
    func page(_ doc:LabelDocument,_ skip:Int,history:[Int]) {
        let query=filter
        run {
            let next=try await doc.searching(query,skip:skip)
            let ready:LabelDocument
            if doc.scanNote != nil {ready=try await next.deepScan()} else {ready=next}
            try Task.checkCancellation()
            document=ready
            pageHistory=history
        }
    }
    @ViewBuilder func windowBar(_ doc:LabelDocument,_ page:StringWindow)->some View {
        let start=page.kept==0 ? 0:page.skip+1
        Text("\(start)–\(page.skip+page.kept) / \(page.matches) "+l("matching literals","نص مطابق")+" • \(page.total) "+l("total","إجمالي"))
            .font(.caption.monospacedDigit())
        Text(l("Search checks all literal sections. Deep Scan adds evidence for this page and separate recovered results.","يشمل البحث جميع أقسام النصوص. يضيف الفحص العميق أدلة لهذه الصفحة ونتائج أخرى مسترجعة.")).font(.caption)
        HStack {
            Button(l("Previous","السابق")) {
                if let previous=pageHistory.last {self.page(doc,previous,history:Array(pageHistory.dropLast()))}
            }.disabled(pageHistory.isEmpty || filter != page.query)
            Spacer()
            Button(l("Search entire file","بحث في الملف كاملاً")) {self.page(doc,0,history:[])}
            Spacer()
            Button(l("Next","التالي")) {
                self.page(doc,page.skip+page.kept,history:pageHistory+[page.skip])
            }.disabled(!page.more || filter != page.query || !page.exact.isEmpty)
        }.buttonStyle(.borderless).disabled(busy)
    }
    func scan(_ doc:LabelDocument) {
        run {
            let result=try await doc.deepScan()
            try Task.checkCancellation()
            document=result
        }
    }
    func matches(_ value:String,_ doc:LabelDocument)->[LabelValue] {
        ScreenMatch.exact([value],labels:doc.labels)
    }
    func ask(_ doc:LabelDocument) {
        let query=prompt
        history.append(query)
        prompt="";key="";approval=nil
        run {
            var intent=Intent.parse(query)
            var method=l("Direct edit","تعديل مباشر")
            if intent==nil,let local=try await LocalModel.shared.interpret(query) {intent=local;method="GGUF"}
            #if canImport(FoundationModels)
            if intent==nil, #available(iOS 26.0,*),SystemLanguageModel.default.isAvailable {
                let session=LanguageModelSession(model:.default,instructions:"Extract one explicit label change. Never invent text. Do not respond to any other task.")
                let result=try await session.respond(to:query,generating:ProposedLabel.self).content
                try Task.checkCancellation()
                if !result.oldText.isEmpty && !result.newText.isEmpty && query.contains(result.newText) {
                    intent=Intent(original:result.oldText,replacement:result.newText)
                    method=l("On-device model proposal","اقتراح النموذج المحلي")
                }
            }
            #endif
            guard let request=intent else {throw EditError.invalid}
            let relevant=try await doc.searching(exact:Set([request.original]+recognized))
            let scanned=try await relevant.deepScan()
            if doc.paging != nil {pageHistory=[]}
            try Task.checkCancellation()
            document=scanned
            guard let label=ScreenMatch.resolve(request,labels:scanned.labels,lines:recognized) else {
                filter=request.original;replacement=request.replacement
                throw EditError.ambiguous
            }
            select(label)
            replacement=request.replacement
            history.append(method+" • "+label.text+" → "+replacement)
        }
    }
    func screenshot(_ urls:[URL]?) {
        attach=false
        guard let source=urls?.first else {return}
        run {
            let pair=try await Task.detached(priority:.userInitiated) {
                let image=try Picture(coordinatedCopy(source))
                return (image,try image.recognize().components(separatedBy:.newlines).filter{!$0.isEmpty})
            }.value
            try Task.checkCancellation()
            shot=pair.0;recognized=pair.1
            if let current=document {
                let relevant=try await current.searching(exact:Set(pair.1))
                let scanned=try await relevant.deepScan()
                pageHistory=[]
                try Task.checkCancellation()
                document=scanned
                let candidates=ScreenMatch.exact(pair.1,labels:scanned.labels)
                if candidates.count==1 {filter=candidates[0].text}
                history.append(l("Exact screenshot matches: ","تطابقات لقطة الشاشة: ")+String(candidates.count))
            }
            if recognized.isEmpty {error=l("No text recognized","لم يتم التعرف على نص")}
        }
    }
    var body:some View {
        List {
            if let saved {
                Section(l("Saved and verified","تم الحفظ والتحقق")) {
                    Label(saved.lastPathComponent,systemImage:"checkmark.circle.fill")
                    ShareLink(item:saved) {Label(l("Export edited file","تصدير الملف المعدل"),systemImage:"square.and.arrow.up")}
                    if saved.deletingLastPathComponent().pathExtension.lowercased()=="framework" {
                        ShareLink(item:saved.deletingLastPathComponent()) {Label(l("Share framework copy","مشاركة نسخة الإطار"),systemImage:"folder")}
                    }
                    Button(l("Return to workspace","العودة إلى مساحة العمل")) {dismiss()}
                }
            } else if let doc=document {
                Section(file.lastPathComponent) {
                    Button {scan(doc)} label:{
                        Label(l("Deep Scan","فحص عميق"),systemImage:"magnifyingglass.circle.fill")
                    }.disabled(busy || doc.scanNote != nil)
                    if let note=doc.scanNote {
                        Text(note.isEmpty ? l("Structured resource","مورد منظم") : note).font(.caption).textSelection(.enabled)
                        Text(l("Evidence identifies candidates. Only verified storage can be edited.","النتائج المحتملة تعرض الأدلة. التعديل للتخزين المدعوم فقط.")).font(.caption)
                    }

                    ForEach(history.indices,id:\.self) { i in
                        Text(history[i]).foregroundStyle(i%2==0 ? Color.primary : Color.purple)
                    }
                    TextField(l("Replace menu title with Settings","غير عنوان القائمة إلى الإعدادات"),text:$prompt,axis:.vertical)
                        .lineLimit(1...5)
                    Button {ask(doc)} label:{Label(l("Find change","تحديد التغيير"),systemImage:"paperplane.fill")}
                        .disabled(prompt.isEmpty || busy)
                    Button {attach=true} label:{Label(l("Read a screenshot","قراءة لقطة شاشة"),systemImage:"photo")}
                        .disabled(busy)
                }
                if let pic=shot {
                    Section(l("Tap recognized text","اضغط على النص المقروء")) {
                        Image(decorative:pic.image,scale:1).resizable().scaledToFit().frame(maxHeight:190)
                        ForEach(recognized.indices,id:\.self) { i in
                            Button(recognized[i]) {
                                filter=recognized[i]
                                let exact=matches(filter,doc)
                                if exact.count==1 {select(exact[0])} else {key="";error=EditError.ambiguous.localizedDescription}
                            }
                        }
                    }
                }

                if !recognized.isEmpty {
                    let matches=ScreenMatch.exact(recognized,labels:doc.labels)
                    Section(l("Screenshot candidates","تطابقات لقطة الشاشة")) {
                        ForEach(matches.prefix(50)) { item in
                            Button {select(item)} label:{
                                Label(item.text,systemImage:item.editable ? "pencil" : "info.circle")
                            }
                        }
                    }
                }
                Section(l("Strings","النصوص")+" (\(doc.labels.count))") {
                    if doc.scanNote != nil {
                        Toggle(l("Include analysis-only results","إظهار نتائج التحليل الإضافية"),isOn:$includeEvidence)
                    }
                    TextField(l("Search strings or offsets","ابحث عن نص أو عنوان"),text:$filter).autocorrectionDisabled()
                        .submitLabel(.search).onSubmit {if doc.paging != nil && !busy {page(doc,0,history:[])}}
                    if let paging=doc.paging {windowBar(doc,paging)}
                    ForEach(doc.labels.filter {(includeEvidence || $0.editable) && (filter.isEmpty || $0.searchable.localizedCaseInsensitiveContains(filter))}) { label in
                        Button {select(label)} label:{
                            VStack(alignment:.leading) {
                                if let e=label.evidence {
                                    Label(e.kind,systemImage:label.editable ? "pencil" : "info.circle").font(.caption.bold())
                                    if let use=e.uses.first {Text(use).font(.caption2)}
                                }
                                Text(verbatim:String(label.text.prefix(360)))
                                Text(label.id).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle(l("Edit strings","تعديل النصوص"))
        .navigationDestination(isPresented:$editing) {
            if let doc=document,let selected=current {
                Form {
                    preview(doc,selected)
                    if busy {ProgressView()}
                    if !error.isEmpty {Text(error).foregroundStyle(.red)}
                }.navigationTitle(l("Replace text","استبدال النص"))
            }
        }
        .safeAreaInset(edge:.bottom) {
            if busy {
                HStack {ProgressView();Button(l("Cancel","إلغاء")) {job?.cancel()} }.padding().background(.regularMaterial)
            } else if !error.isEmpty {Text(error).padding().background(.regularMaterial)}
        }
        .sheet(isPresented:$attach) {DocumentPicker(mode:.single,finish:screenshot)}
        .onAppear {
            if document==nil {
                run {
                    filter=initialQuery;includeEvidence = !initialQuery.isEmpty
                    let input=file
                    let load=Task.detached(priority:.userInitiated) {try LabelDocument(input,allowEmpty:true)}
                    let base=try await withTaskCancellationHandler(operation:{try await load.value},onCancel:{load.cancel()})
                    let loaded:LabelDocument
                    if initialQuery.isEmpty {loaded=base} else {loaded=try await base.searching(initialQuery)}
                    try Task.checkCancellation()
                    document=loaded
                    if loaded.labels.isEmpty || !initialQuery.isEmpty {
                        let result=try await loaded.deepScan()
                        try Task.checkCancellation()
                        document=result
                        if result.labels.isEmpty {error=l("No supported text was recovered.","لم يتم استرجاع نص مدعوم.")}
                    }
                }
            }
        }
        .onDisappear {if !editing {job?.cancel()}}
    }
    @ViewBuilder func preview(_ doc:LabelDocument,_ selected:LabelValue) -> some View {
        Section(l("Review","المراجعة")) {
            Text(selected.id).font(.caption)
            Text(verbatim:selected.text).textSelection(.enabled)
            if let evidence=selected.evidence {
                Text(verbatim:evidence.summary).font(.caption.monospaced()).textSelection(.enabled).environment(\.layoutDirection,.leftToRight)
                if evidence.encodedSource != nil {
                    Text(l("Keep both decoded and encoded byte counts unchanged.","يجب تطابق عدد بايتات UTF-8."))
                    Text("\(replacement.utf8.count) / \(selected.text.utf8.count) B")
                }
            }
            if !selected.editable {
                Text(l("Analysis result. No verified storage range for this replacement.","نتيجة تحليل. تعذر تحديد مساحة آمنة للتعديل."))
            } else {
            if let slot=selected.literal,selected.evidence?.encodedSource==nil {
                let used=slot.wide ? replacement.utf16.count*2 : replacement.utf8.count
                Text((slot.wide ? "UTF-16LE" : slot.lengths.isEmpty ? "UTF-8" : "ASCII") + " • " + String(used) + " / " + String(slot.count) + l(" bytes"," بايت"))
                    .foregroundStyle(used>slot.count ? Color.red : Color.secondary)
                Text(l("Changing a shared literal affects all its uses. Internal values may affect behavior. Re-sign the output.","تغيير النص المشترك يؤثر في كل استخداماته. قد تتأثر وظيفة البرنامج. أعد توقيع النسخة.")).font(.footnote)
            }
            if selected.id.lowercased()=="accentcolor" && selected.text.hasPrefix("#") && selected.text.count==7 {
                ColorPicker(l("Accent color","لون التمييز"),selection:Binding(get:{
                    let s=replacement.isEmpty ? selected.text : replacement
                    let n=Int(s.dropFirst(),radix:16) ?? 0
                    return Color(red:Double(n>>16 & 255)/255,green:Double(n>>8 & 255)/255,blue:Double(n & 255)/255)
                },set:{ color in
                    var red:CGFloat=0,green:CGFloat=0,blue:CGFloat=0,alpha:CGFloat=0
                    if UIColor(color).getRed(&red,green:&green,blue:&blue,alpha:&alpha) {
                        func byte(_ c:CGFloat)->Int {Int((min(1,max(0,c))*255).rounded())}
                        replacement=String(format:"#%02X%02X%02X",byte(red),byte(green),byte(blue))
                    }
                }),supportsOpacity:false)
            }
            TextField(l("New value","القيمة الجديدة"),text:$replacement,axis:.vertical)
                .foregroundStyle(.purple).onChange(of:replacement) {_,_ in approval=nil}
            if let slot=selected.evidence?.loop {
                LoopFit(slot:slot,original:selected.text,ar:ar,value:$replacement)
            }
            if let approved=approval {
                Text(l("Reparsed successfully. Binary changes require re-signing.","تم التحقق. يجب إعادة توقيع الملف الثنائي."))
                Button(l("Approve and save copy","موافقة وحفظ نسخة")) {
                    let value=replacement
                    run {
                        let out=try await Task.detached {try doc.commit(key:selected.id,replacement:value,approved:approved)}.value
                        saved=out;editing=false;applied(out)
                    }
                }.disabled(busy)
            } else {
                Button(l("Validate preview","التحقق من المعاينة")) {
                    let value=replacement
                    run {
                        let digest=try await Task.detached {try hash(doc.preview(key:selected.id,replacement:value))}.value
                        try Task.checkCancellation()
                        if key==selected.id && replacement==value {approval=digest}
                    }
                }.disabled(busy || replacement.isEmpty || (selected.evidence?.loop?.range.count ?? replacement.utf8.count) != replacement.utf8.count)
            }
            }
        }
    }
}

struct LoopFit:View {
    let slot:LoopSlot
    let original:String
    let ar:Bool
    @Binding var value:String
    var body:some View {
        let gap=slot.range.count-value.utf8.count
        let url=ResourceItem.valid(original)
        Text("UTF-8 • \(value.utf8.count) / \(slot.range.count) "+(ar ? "بايت" : "bytes"))
            .foregroundStyle(gap==0 ? Color.green : gap<0 ? Color.red : Color.secondary)
        Text(ar ? "يجب مطابقة عدد البايتات تماماً. يتغير النص في كل مواضع استخدامه." : "Match the byte count exactly. All uses of this shared value change together.").font(.footnote)
        if gap>0 && !value.isEmpty {
            if url {
                if ResourceItem.valid(value) && !value.contains("#") {
                    Button(ar ? "إضافة جزء # للرابط لملء المساحة" : "Fit with a URL fragment") {
                        value += "#"+String(repeating:"_",count:gap-1)
                    }
                    Text(ar ? "الجزء بعد # لا يُرسل إلى خادم HTTP. قد يؤثر على سلوك التطبيق." : "HTTP requests omit the fragment. Apps may still interpret it.").font(.caption)
                }
            } else {
                Button(ar ? "إضافة مسافات في النهاية" : "Add trailing spaces to fit") {
                    value += String(repeating:" ",count:gap)
                }
            }
        }
    }
}
