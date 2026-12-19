import SwiftUI
import CryptoKit

// Verify the code-page slots only. Certificate trust, entitlements, bundle
// resources and any in-app checks are outside this measurement.
enum PageAudit {
    struct Table {
        let algorithm:String
        let pages:Int
        let different:Int
    }
    case unsigned,unsupported,invalid,checked([Table])

    static func inspect(_ d:Data) -> PageAudit {
        guard d.startIndex==0,d.count>=32,d.count<=128*1024*1024 else {return .unsupported}
        func u(_ i:Int,_ big:Bool=false)->Int {
            let w=d.withUnsafeBytes {$0.loadUnaligned(fromByteOffset:i,as:UInt32.self)}
            return Int(big ? UInt32(bigEndian:w):UInt32(littleEndian:w))
        }
        guard u(0)==0xfeedfacf,u(4)==0x0100000c else {return .unsupported}
        let end=32+u(20)
        guard end<=d.count,u(16)<=16384 else {return .invalid}
        var p=32,start=0,size=0
        for _ in 0..<u(16) {
            guard p+8<=end else {return .invalid}
            let n=u(p+4)
            guard n>=8,p+n<=end else {return .invalid}
            if u(p)==29 {
                guard n==16,start==0 else {return .invalid}
                start=u(p+8);size=u(p+12)
                guard start>=end,size>=12,start+size<=d.count else {return .invalid}
            }
            p+=n
        }
        guard p==end else {return .invalid}
        if start==0 {return .unsigned}
        guard u(start,true)==0xfade0cc0 else {return .unsupported}
        let total=u(start+4,true),entries=u(start+8,true)
        guard total<=size,entries<=128,12+entries*8<=total else {return .invalid}
        var tables=[Table](),seen=Set<Int>()
        for i in 0..<entries {
            let entry=start+12+8*i,slot=u(entry,true),offset=u(entry+4,true)
            guard offset>=12+entries*8,offset+8<=total else {return .invalid}
            let base=start+offset,length=u(base+4,true)
            guard length>=8,offset+length<=total else {return .invalid}
            guard slot==0 || (0x1000...0x1005).contains(slot) else {continue}
            guard seen.insert(slot).inserted,tables.count<6,length>=44,u(base,true)==0xfade0c02 else {return .invalid}
            let version=u(base+8,true),first=u(base+16,true),special=u(base+24,true)
            let count=u(base+28,true),limit=u(base+32,true)
            let width=Int(d[base+36]),type=d[base+37],shift=Int(d[base+39])
            guard (12...20).contains(shift),limit==start else {return .unsupported}
            if version>=0x20100 {
                guard length>=48 else {return .invalid}
                if u(base+44,true) != 0 {return .unsupported}
            }
            let stride=1<<shift
            guard count==(limit+stride-1)/stride,first>=44+special*width,
                  first+count*width<=length else {return .invalid}
            let algorithm:String
            switch (type,width) {
            case (1,20):algorithm="SHA-1"
            case (2,32):algorithm="SHA-256"
            case (3,20):algorithm="SHA-256/160"
            case (4,48):algorithm="SHA-384"
            default:return .unsupported
            }
            var mismatches=0
            for page in 0..<count {
                let from=page*stride
                let bytes=d[from..<min(from+stride,limit)]
                let expected=base+first+page*width
                let stored=d[expected..<expected+width]
                let matches:Bool
                switch type {
                case 1:matches=stored.elementsEqual(Insecure.SHA1.hash(data:bytes))
                case 4:matches=stored.elementsEqual(SHA384.hash(data:bytes))
                default:matches=stored.elementsEqual(SHA256.hash(data:bytes).prefix(width))
                }
                if !matches {mismatches+=1}
            }
            tables.append(Table(algorithm:algorithm,pages:count,different:mismatches))
        }
        return seen.contains(0) ? .checked(tables) : .invalid
    }

    func describe(_ ar:Bool)->String {
        switch self {
        case .unsigned:return ar ? "لا يوجد توقيع مضمن" : "No embedded signature"
        case .unsupported:return ar ? "صيغة غير مدعومة لفحص الصفحات" : "Unsupported page or image format"
        case .invalid:return ar ? "تعذر قراءة بنية التوقيع" : "Invalid signature or image structure"
        case .checked(let tables):
            return tables.map { table in
                let counts="\(table.different) / \(table.pages)"
                return table.algorithm+" • "+counts+(ar ? " صفحات مختلفة" : " mismatched pages")
            }.joined(separator:"\n")
        }
    }
}

struct ExportAudit {
    let path:String
    let digest:String
    let pages:PageAudit
    let names:[String]
    let hidden:Bool?
    init(_ bytes:Data,path:String) {
        self.path=path
        digest=hash(bytes)
        pages=PageAudit.inspect(bytes)
        let about=try? BeegramAbout(bytes)
        names=about?.names.map {$0.text} ?? []
        hidden=about?.hidden
    }
    static func package(_ archive:Archive,matching filename:String) throws ->[ExportAudit] {
        let hits=archive.entries.filter {entry in
            let leaf=(entry.name as NSString).lastPathComponent
            return leaf.caseInsensitiveCompare(filename) == .orderedSame ||
                (leaf.lowercased().contains("beegram") && leaf.lowercased().hasSuffix(".dylib"))
        }
        guard hits.count<=16,hits.reduce(0,{$0+$1.size})<=128*1024*1024 else {throw CocoaError(.fileReadTooLarge)}
        return try hits.map {entry in
            try Task.checkCancellation()
            return ExportAudit(try archive.content(entry),path:entry.name)
        }
    }
    func report(_ ar:Bool,relativeTo source:ExportAudit?=nil)->String {
        var parts=[path,pages.describe(ar)]
        if let hidden {
            parts.append((ar ? "الاسمان المحفوظان" : "Stored names")+" • "+names.joined(separator:" / "))
            if Set(names).count>1 {parts.append(ar ? "النسختان مختلفتان" : "The two name fields differ")}
            parts.append(hidden ? (ar ? "صف الإصدار مخفي" : "Version row hidden") : (ar ? "صف الإصدار ظاهر" : "Version row visible"))
        }
        if let source {
            parts.append(source.digest==digest ? (ar ? "تطابق تام" : "Byte-for-byte match") :
                (ar ? "الملف مختلف. إعادة التوقيع قد تغير البايتات." : "File differs. Re-signing can change bytes."))
            if !source.names.isEmpty {
                if names.isEmpty { parts.append(ar ? "تعذر التحقق من الاسمين" : "Name fields could not be verified") }
                else {parts.append(source.names==names ? (ar ? "الاسمان يطابقان التصدير" : "Both fields match the export") : (ar ? "تختلف الأسماء عن التصدير" : "Names differ from the export"))}
            }
        }
        parts.append("SHA-256 • "+digest)
        return parts.joined(separator:"\n")
    }
}

struct ExportAuditView:View {
    let file:URL
    let ar:Bool
    @State private var source:ExportAudit?
    @State private var comparison:[ExportAudit]?
    @State private var error=""
    @State private var busy=false
    @State private var picker=false
    func l(_ en:String,_ arabic:String)->String {ar ? arabic:en}
    var disclaimer:String {
        l("This checks stored data and code-page hashes only. It cannot verify signer trust, identify the loaded library or determine why an app shows a warning.",
          "يفحص البيانات المخزنة وبصمات صفحات الكود فقط. لا يؤكد الثقة بالموقّع أو المكتبة المشغّلة أو سبب التحذير.")
    }
    var body:some View {
        List {
            if let source {
                Section(l("Selected file","الملف المحدد")) {
                    Text(verbatim:source.report(ar)).textSelection(.enabled)
                    Button(l("Compare signed IPA or dylib","مقارنة ملف IPA أو مكتبة موقعة")) {picker=true}.disabled(busy)
                }
                if let comparison {
                    Section(l("Comparison","المقارنة")) {
                        if comparison.isEmpty {
                            Text(l("No supported archive member matched the filename or Beegram name. Select the extracted dylib directly if renamed.",
                                   "لم يوجد ملف مدعوم بالاسم نفسه أو باسم Beegram. اختر المكتبة مباشرة إذا تغير اسمها."))
                        }
                        if comparison.count>1 {Text(l("Multiple candidates found. Loading order is unknown.","عدة نسخ محتملة. ترتيب التحميل غير معروف."))}
                        ForEach(comparison.indices,id:\.self) {i in
                            Text(verbatim:comparison[i].report(ar,relativeTo:source)).textSelection(.enabled)
                        }
                    }
                }
                Section {
                    Text(disclaimer).font(.footnote)
                    ShareLink(item:([source.report(ar)]+(comparison ?? []).map {$0.report(ar,relativeTo:source)}+[disclaimer]).joined(separator:"\n\n")) {
                        Label(l("Share report","مشاركة التقرير"),systemImage:"square.and.arrow.up")
                    }
                }
            }
            if busy {ProgressView()}
            if !error.isEmpty {Text(error).foregroundStyle(.red)}
        }.navigationTitle(l("Verify export","التحقق من التصدير"))
        .task {
            guard source==nil else {return}
            let url=file
            busy=true
            defer {busy=false}
            do {source=try await Task.detached {
                ExportAudit(try Data(contentsOf:url,options:.mappedIfSafe),path:url.lastPathComponent)
            }.value} catch {self.error=error.localizedDescription}
        }
        .sheet(isPresented:$picker) {
            DocumentPicker(mode:.single) { urls in
                picker=false
                guard let url=urls?.first else {return}
                busy=true;error="";comparison=nil
                let name=file.lastPathComponent
                Task {
                    defer {busy=false}
                    do {
                        comparison=try await Task.detached { () throws -> [ExportAudit] in
                            let scoped=url.startAccessingSecurityScopedResource()
                            defer {if scoped {url.stopAccessingSecurityScopedResource()}}
                            let data=try Data(contentsOf:url,options:.mappedIfSafe)
                            if ["ipa","zip"].contains(url.pathExtension.lowercased()) {
                                return try ExportAudit.package(Archive(data),matching:name)
                            }
                            guard data.count<=128*1024*1024,data.prefix(4)==Data([0xcf,0xfa,0xed,0xfe]) else {throw EditError.unsupported}
                            return [ExportAudit(data,path:url.lastPathComponent)]
                        }.value
                    } catch {self.error=error.localizedDescription}
                }
            }
        }
    }
}
