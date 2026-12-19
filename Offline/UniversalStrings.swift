import SwiftUI

enum ScreenMatch {
    static func exact(_ lines:[String],labels:[LabelValue])->[LabelValue] {
        let text=Set(lines.map {$0.trimmingCharacters(in:.whitespacesAndNewlines).precomposedStringWithCanonicalMapping}.filter{!$0.isEmpty})
        return labels.filter {label in
            label.evidence?.kind != "Unresolved" && label.evidence?.kind != "Encrypted" && text.contains(label.text.precomposedStringWithCanonicalMapping)
        }
    }
    static func resolve(_ request:Intent,labels:[LabelValue],lines:[String])->LabelValue? {
        if ["this text","this label","the selected text","هذا النص","النص المحدد"].contains(request.original.lowercased()) {
            let hits=exact(lines,labels:labels)
            return hits.count==1 ? hits[0] : nil
        }
        return request.resolve(labels)
    }
}

struct UniversalStrings:View {
    struct Hit:Identifiable {
        let id:URL
        let sample:String
        let count:Int
    }
    let files:[URL]
    let query:String
    let ar:Bool
    let saved:(URL,URL)->Void
    @State private var hits=[Hit]()
    @State private var attempted=0
    @State private var skipped=0
    @State private var job:Task<Void,Never>?
    @State private var finished=false
    var body:some View {
        List {
            Section(query) {
                Text(ar ? "حتى ٣٢ ملفاً مستورداً. افتح عناصر الحزم أولاً." : "Up to 32 imported binaries and configuration files. Extract archive members first.")
                Text("\(attempted) / \(candidates.count) • \(skipped) "+(ar ? "تعذر فحصها" : "skipped"))
                if !finished {
                    ProgressView(value:Double(attempted),total:Double(max(1,candidates.count)))
                    Button(ar ? "إلغاء" : "Cancel") {job?.cancel()}
                }
            }
            if finished && hits.isEmpty {Text(ar ? "لا توجد نتائج" : "No results in scanned files")}
            ForEach(hits) { hit in
                NavigationLink {
                    Assistant(file:hit.id,ar:ar,initialQuery:query) {output in saved(hit.id,output)}
                } label:{
                    VStack(alignment:.leading) {
                        Text(hit.id.lastPathComponent+" (\(hit.count))")
                        Text(verbatim:hit.sample).font(.caption).lineLimit(3)
                    }
                }
            }
        }.navigationTitle(ar ? "بحث في النصوص" : "Search recovered text")
        .onAppear {
            if job==nil {
                job=Task {
                    defer {finished=true}
                    for file in candidates {
                        if Task.isCancelled {return}
                        do {
                            let doc=try await Task.detached {try LabelDocument(file,allowEmpty:true)}.value
                            let relevant=try await doc.searching(query)
                            let result=try await relevant.deepScan()
                            let q=query
                            let found=await Task.detached {result.labels.filter {$0.searchable.localizedCaseInsensitiveContains(q)}}.value
                            if let first=found.first {hits.append(Hit(id:file,sample:String(first.text.prefix(200)),count:found.count+(relevant.paging.map {max(0,$0.matches-$0.kept)} ?? 0)))}
                        } catch is CancellationError {return}
                        catch {skipped+=1}
                        attempted+=1
                    }
                }
            }
        }.onDisappear {job?.cancel()}
    }
    var candidates:[URL] {
        Array(files.lazy.filter {["","dylib","bin","json","plist","strings"].contains($0.pathExtension.lowercased())}.prefix(32))
    }
}
