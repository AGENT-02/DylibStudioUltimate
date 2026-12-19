import SwiftUI
import PhotosUI

struct ResourceBrowser:View {
    let file:URL
    let archive:Archive?
    let ar:Bool
    let applied:(URL)->Void
    @State private var catalog:ResourceCatalog?
    @State private var category=0
    @State private var filter=""
    @State private var error=""
    @State private var selection:ResourceItem?
    @State private var saved:URL?
    @Environment(\.dismiss) var dismiss
    func l(_ a:String,_ b:String)->String {ar ? b:a}
    var body:some View {
        Group {
            if let saved {
                List {
                    Label(l("Saved and verified","تم الحفظ والتحقق"),systemImage:"checkmark.circle.fill")
                    ShareLink(item:ResourceCatalog.enclosingFramework(saved) ?? saved) {
                        Label(l("Export edited copy","تصدير النسخة المعدلة"),systemImage:"square.and.arrow.up")
                    }
                    Button(l("Return to workspace","العودة إلى مساحة العمل")) {dismiss()}
                }
            } else if let catalog {
                let count=catalog.items.filter {$0.link==nil}.count
                List {
                    Picker("",selection:$category) {
                        Text(l("Images","الصور")+" (\(count))").tag(0)
                        Text(l("URLs","الروابط")+" (\(catalog.items.count-count))").tag(1)
                    }.pickerStyle(.segmented)
                    if catalog.limited || catalog.skipped>0 {
                        Text(l("Partial scan. Some files were unsupported or exceeded the scan limits.","فحص جزئي. بعض الملفات غير مدعومة أو تجاوزت حدود الفحص.")).font(.footnote)
                    }
                    let visible=catalog.items.filter { item in
                        (item.link==nil)==(category==0) && (filter.isEmpty || item.detail.localizedCaseInsensitiveContains(filter) || (item.link ?? "").localizedCaseInsensitiveContains(filter))
                    }
                    if visible.isEmpty {Text(l("No supported matches. Try the main binary, framework folder or IPA.","لا توجد نتائج مدعومة. جرّب الملف التنفيذي أو مجلد الإطار أو الحزمة."))}
                    ForEach(visible) { item in
                        Button {selection=item} label:{
                            HStack {
                                if let thumb=item.thumbnail {
                                    Image(decorative:thumb,scale:1).resizable().scaledToFit().frame(width:66,height:66)
                                }
                                VStack(alignment:.leading,spacing:6) {
                                    if let url=item.link {Text(verbatim:url).environment(\.layoutDirection,.leftToRight)}
                                    Text(verbatim:item.detail).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }.searchable(text:$filter,prompt:l("Search URL or resource","بحث عن رابط أو مورد"))
                .sheet(item:$selection) { item in
                    ResourceReview(catalog:catalog,item:item,ar:ar) { output in
                        selection=nil;saved=output;applied(output)
                    }
                }
            } else if !error.isEmpty {Text(error).padding()}
            else {ProgressView(l("Scanning local files…","جارٍ فحص الملفات…"))}
        }.navigationTitle(l("Images & URLs","الصور والروابط"))
        .task {
            guard catalog==nil else {return}
            let worker=Task.detached(priority:.userInitiated) {try ResourceCatalog(file,archive:archive)}
            do {
                let result=try await withTaskCancellationHandler(operation:{try await worker.value},onCancel:{worker.cancel()})
                category=result.items.contains(where:{$0.link==nil}) ? 0 : 1
                catalog=result
            } catch {self.error=error.localizedDescription}
        }
    }
}

struct ResourceReview:View {
    let catalog:ResourceCatalog
    let item:ResourceItem
    let ar:Bool
    let done:(URL)->Void
    @Environment(\.dismiss) var dismiss
    @State private var picker=false
    @State private var photo:PhotosPickerItem?
    @State private var link=""
    @State private var preview:Data?
    @State private var rendered:Picture?
    @State private var busy=false
    @State private var error=""
    func l(_ a:String,_ b:String)->String {ar ? b:a}
    func prepare(_ load:@escaping () async throws ->Picture?) {
        busy=true;error="";preview=nil;rendered=nil
        let value=link
        Task {
            defer {busy=false}
            do {
                let pair=try await Task.detached(priority:.userInitiated) { () -> (Data,Picture?) in
                    let input=try await load()
                    let result=try catalog.prepare(item,link:value,picture:input)
                    if case .base64(let label,let prefix)=item.location {
                        let doc=try LabelDocument(item.file,data:result,focus:label.literal?.start)
                        guard let changed=doc.labels.first(where:{$0.id==label.id}),
                              let bytes=Data(base64Encoded:String(changed.text.dropFirst(prefix.count))) else {throw EditError.unsafe}
                        return (result,try Picture(data:bytes))
                    }
                    if item.link != nil {return (result,nil)}
                    return (result,try Picture(data:item.imageData(result)))
                }.value
                if link==value {preview=pair.0;rendered=pair.1}
            } catch {self.error=error.localizedDescription}
        }
    }
    var body:some View {
        NavigationStack {
            Form {
                Section(l("Original","الأصل")) {
                    Text(verbatim:item.detail).font(.caption)
                    if let before=item.link {
                        Text(verbatim:before).textSelection(.enabled).environment(\.layoutDirection,.leftToRight)
                    } else if let thumb=item.thumbnail {
                        Image(decorative:thumb,scale:1).resizable().scaledToFit().frame(maxHeight:120)
                    }
                }
                if case .link(let recovered)=item.location,!recovered.editable {
                    Text(l("Analysis result • Unverified storage","نتيجة تحليل • موقع التخزين غير مؤكد"))
                    Text(verbatim:recovered.evidence?.summary ?? "").font(.caption)
                } else if let original=item.link {
                    Section(l("New URL","الرابط الجديد")) {
                        TextField("https://",text:$link,axis:.vertical).keyboardType(.URL).autocorrectionDisabled().textInputAutocapitalization(.never)
                            .environment(\.layoutDirection,.leftToRight).onChange(of:link) {_,_ in preview=nil;error=""}
                        if case .link(let label)=item.location,let slot=label.evidence?.loop {
                            LoopFit(slot:slot,original:original,ar:ar,value:$link)
                        }
                        if case .link(let label)=item.location,let slot=label.literal {
                            Text("\(slot.wide ? link.utf16.count*2 : link.utf8.count) / \(slot.count) "+l("bytes","بايت"))
                        }
                        Button(l("Check replacement","تحقق من الرابط")) {prepare {nil}}
                            .disabled(link==original || !ResourceItem.valid(link))
                    }
                } else {
                    Section(l("New image","الصورة الجديدة")) {
                        PhotosPicker(selection:$photo,matching:.images) {Label(l("Photos","الصور"),systemImage:"photo")}
                            .onChange(of:photo) {_,value in
                                if let value {
                                    prepare {
                                        guard let bytes=try await value.loadTransferable(type:Data.self) else {throw EditError.invalid}
                                        return try Picture(imported:bytes)
                                    }
                                }
                            }
                        Button {picker=true} label:{Label(l("Files","الملفات"),systemImage:"folder")}
                        Text(l("Center crop to original dimensions. Transparent pixels become white on opaque targets.","تُقص الصورة من الوسط بالأبعاد الأصلية. تتحول الشفافية إلى أبيض في الصور المعتمة.")).font(.footnote)
                        if let rendered {
                            Image(decorative:rendered.image,scale:1).resizable().scaledToFit().frame(maxHeight:210)
                            Text("\(rendered.image.width) × \(rendered.image.height) • \(rendered.type)")
                        }
                    }
                }
                if busy {ProgressView()}
                if !error.isEmpty {Text(error).foregroundStyle(.red)}
                if let preview {
                    Section {
                        Text(l("Verified locally. Shared resources can affect several screens. Re-sign changed binaries and packages.","تم التحقق محلياً. قد تتأثر عدة شاشات. أعد توقيع الملفات والحزم المعدلة."))
                        Button(l("Save edited copy","حفظ نسخة معدلة")) {
                            busy=true
                            Task {
                                defer {busy=false}
                                do {
                                    let saved=try await Task.detached {try catalog.save(item,preview:preview)}.value
                                    done(saved)
                                } catch {self.error=error.localizedDescription}
                            }
                        }.buttonStyle(.borderedProminent)
                    }
                }
            }.disabled(busy)
            .navigationTitle(l("Review change","مراجعة التعديل"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {Button(l("Close","إغلاق")) {dismiss()}.disabled(busy)}
            .interactiveDismissDisabled(busy)
            .onAppear {if link.isEmpty {link=item.link ?? ""}}
            .sheet(isPresented:$picker) {
                DocumentPicker(mode:.single) { urls in
                    picker=false
                    if let source=urls?.first {
                        prepare {
                            let copy=try coordinatedCopy(source)
                            defer {try? fm.removeItem(at:copy.deletingLastPathComponent())}
                            return try Picture(imported:Data(contentsOf:copy,options:.mappedIfSafe))
                        }
                    }
                }
            }
        }
    }
}
