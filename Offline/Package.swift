import SwiftUI

struct MemberOrigin {
    let archive:Archive
    let file:URL
    let digest:String
    let entry:Entry

    func rebuild(_ version:URL) throws -> URL {
        let input=try Data(contentsOf:version,options:.mappedIfSafe)
        let ext=(entry.name as NSString).pathExtension.lowercased()
        switch ext {
        case "png","jpg","jpeg":
            let original=try archive.extract(entry)
            defer {try? fm.removeItem(at:original.deletingLastPathComponent())}
            let old=try Picture(original),new=try Picture(version)
            guard old.type==new.type,old.image.width==new.image.width,old.image.height==new.image.height else {throw EditError.unsafe}
        case "json","plist","strings":
            try validate(input,ext:ext)
        default:
            let before=try archive.content(entry)
            let prior=try LabelDocument(version,data:before)
            let after=try LabelDocument(version,data:input)
            let labels=Dictionary(uniqueKeysWithValues:prior.labels.map {($0.id,$0.text)})
            let changes=after.labels.filter {labels[$0.id] != $0.text}
            guard changes.count==1,let change=changes.first,
                  try prior.preview(key:change.id,replacement:change.text)==input else {throw EditError.unsafe}
        }
        guard try hash(Data(contentsOf:file,options:.mappedIfSafe))==digest else {throw EditError.changed}
        let result=try archive.replacing(entry,with:input)
        let dir=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        do {
            let output=dir.appendingPathComponent(file.lastPathComponent)
            try result.write(to:output,options:.atomic)
            guard try hash(Data(contentsOf:output,options:.mappedIfSafe))==hash(result) else {throw EditError.unsafe}
            return output
        } catch {try? fm.removeItem(at:dir);throw error}
    }
}

struct PackageAction:View {
    let origin:MemberOrigin
    let version:URL
    let ar:Bool
    let completed:(URL)->Void
    @State var confirm=false
    @State var busy=false
    @State var error=""
    @State var output:URL?
    var body:some View {
        Section(ar ? "تصدير الحزمة" : "Export package") {
            Text(origin.entry.name).font(.caption)
            Text(ar ? "يجب إعادة توقيع الحزمة بعد التعديل." : "Changes invalidate existing signatures. Re-sign before installation.")
            Button(ar ? "إنشاء حزمة جديدة" : "Rebuild a copy") {confirm=true}
                .disabled(busy)
                .confirmationDialog(origin.file.lastPathComponent,isPresented:$confirm) {
                    Button(ar ? "استبدال العنصر المحدد في نسخة" : "Replace this member in a copy") {
                        busy=true;error="";output=nil
                        Task {
                            defer {busy=false}
                            do {
                                let result=try await Task.detached {try origin.rebuild(version)}.value
                                output=result
                                completed(result)
                            } catch {self.error=error.localizedDescription}
                        }
                    }
                }
            if busy {ProgressView()}
            if !error.isEmpty {Text(error)}
            if let output {ShareLink(item:output)}
        }
    }
}
