import Foundation

enum EditError: LocalizedError {
    case ascii, unsafe, changed, capacity, unsupported, invalid, ambiguous
    var errorDescription: String? {
        switch self {
        case .ascii: return "This CFString requires ASCII. هذا النص يقبل ASCII فقط"
        case .unsafe: return "Structure cannot be verified. تعذر التحقق من البنية"
        case .changed: return "File changed. Reopen it. تغير الملف، أعد فتحه"
        case .capacity: return "The text exceeds the reserved field. النص أطول من المساحة المتاحة"
        case .unsupported: return "No supported string section found. Open the framework executable or an unencrypted ARM64 binary. لا يوجد نص قابل للتعديل بأمان"
        case .invalid: return "Invalid replacement. قيمة غير صالحة"
        case .ambiguous: return "Choose an exact label. اختر نصاً محدداً"
        }
    }
}

// This section is a producer-defined contract, not an inference from runs of zeroes.
// A single NUL-terminated UTF-8 title owns the entire regular __DATA,__ui_title section.
struct MenuField {
    let range: Range<Int>
    let text: String

    init(_ data: Data) throws {
        let bad = EditError.unsafe
        func u32(_ p: Int) throws -> Int {
            guard p >= 0, p <= data.count-4 else {throw bad}
            return data.withUnsafeBytes { Int(UInt32(littleEndian:$0.loadUnaligned(fromByteOffset:p,as:UInt32.self))) }
        }
        func u64(_ p: Int) throws -> Int {
            let hi = try u32(p+4)
            guard hi < 0x80000000 else {throw bad}
            return try (hi << 32) | u32(p)
        }
        func name(_ p:Int) -> String {
            String(decoding:data[p..<p+16].prefix(while:{$0 != 0}),as:UTF8.self)
        }
        guard try u32(0)==0xfeedfacf,try u32(4)==0x0100000c,try u32(12)==6 else {throw EditError.unsupported}
        let count = try u32(16), end = try 32+u32(20)
        guard end <= data.count,count<=4096 else {throw bad}
        var pos=32
        var fields=[Range<Int>]()
        var occupied=[Range<Int>]()
        var segments=[Range<Int>]()
        for _ in 0..<count {
            let cmd=try u32(pos), length=try u32(pos+4)
            guard length>=8,length%8==0,pos+length<=end else {throw bad}
            if cmd==0x21 || cmd==0x2c {
                guard length>=20,try u32(pos+16)==0 else {throw bad}
            }
            if cmd==0x19 {
                guard length>=72 else {throw bad}
                let sections=try u32(pos+64)
                guard sections<=4096,length==72+sections*80 else {throw bad}
                let base=try u64(pos+40), size=try u64(pos+48), vm=try u64(pos+24)
                guard base<=data.count,size<=data.count-base else {throw bad}
                let segment=base..<base+size
                if size>0 {
                    guard !segments.contains(where:{$0.overlaps(segment)}) else {throw bad}
                    segments.append(segment)
                }
                for i in 0..<sections {
                    let s=pos+72+i*80
                    let flags=try u32(s+64)
                    if [1,12,18].contains(flags & 255) {continue}
                    let off=try u32(s+48), len=try u64(s+40)
                    guard off>=base,off<=segment.upperBound,len<=segment.upperBound-off else {throw bad}
                    let r=off..<off+len
                    if name(s)=="__ui_title" {
                        let addr=try u64(s+32)
                        guard name(pos+8)=="__DATA",name(s+16)=="__DATA",flags==0,
                              off>=end,addr>=vm,addr-vm==off-base,
                              try u32(s+60)==0,try u32(pos+60)&4==0,(2...4096).contains(len) else {throw bad}
                        fields.append(r)
                    } else {occupied.append(r)}
                }
            }
            pos+=length
        }
        guard pos==end else {throw bad}
        guard fields.count==1,let field=fields.first else {throw EditError.unsupported}
        guard !occupied.contains(where:{$0.overlaps(field)}),
              let nul=data[field].firstIndex(of:0),nul>field.lowerBound,
              data[nul..<field.upperBound].allSatisfy({$0==0}),
              let label=String(data:data[field.lowerBound..<nul],encoding:.utf8) else {throw bad}
        range=field
        text=label
    }
}

struct LabelValue: Identifiable {
    let id:String
    let text:String
    var literal:Literal? = nil
    var evidence:StringEvidence? = nil
    var searchable:String { text+" "+id+" "+(evidence?.summary ?? "") }
    var editable:Bool { evidence?.readOnly != true }
}

struct LabelDocument {
    let bytes:Data
    let url:URL
    let digest:String
    var labels:[LabelValue]
    var scanNote:String?
    var paging:StringWindow?
    private let field:MenuField?
    private let values:[String:Any]
    private let json:Bool
    private let format:PropertyListSerialization.PropertyListFormat

    init(_ source:URL, data:Data? = nil, allowEmpty:Bool = false,focus:Int?=nil) throws {
        let input=try data ?? Data(contentsOf:source,options:.alwaysMapped)
        bytes=input;url=source;digest=hash(input)
        let ext=source.pathExtension.lowercased()
        json=ext=="json"
        var fmt=PropertyListSerialization.PropertyListFormat.xml
        if ["json","plist","strings"].contains(ext) {
            guard input.count<=4_000_000 else {throw CocoaError(.fileReadTooLarge)}
            let object:Any
            if ext=="json" {object=try JSONSerialization.jsonObject(with:input)}
            else {object=try PropertyListSerialization.propertyList(from:input,format:&fmt)}
            guard let dictionary=object as? [String:Any] else {throw EditError.unsupported}
            values=dictionary; field=nil
            let keys=Set(["title","menutitle","menu_title","label","subtitle","buttontext","accentcolor","font","cfbundledisplayname","cfbundlename"])
            labels=dictionary.keys.sorted().compactMap { key in
                guard let value=dictionary[key] as? String,ext=="strings" || keys.contains(key.lowercased()) || value.lowercased().hasPrefix("https://") || value.lowercased().hasPrefix("http://") || value.hasPrefix("data:image/") else {return nil}
                return LabelValue(id:key,text:value)
            }
        } else {
            let slot=try? MenuField(input)
            field=slot; values=[:]
            let page=StringWindow(focus:focus,limit:input.count>32*1024*1024 ? 2048:12000)
            var all=try LiteralIndex.read(input,window:page)
            if page.more && focus==nil {paging=page}
            if let slot { all.insert(LabelValue(id:"menuTitle",text:slot.text),at:0) }
            labels=all
        }
        format=fmt == .binary ? .binary : .xml
        guard allowEmpty || !labels.isEmpty else {throw EditError.unsupported}
    }
    func preview(key:String, replacement:String) throws -> Data {
        guard let original=labels.first(where:{$0.id==key}),!replacement.isEmpty,
              replacement != original.text,!replacement.contains("\0"),replacement.utf8.count<=max(16384,original.text.utf8.count) else {throw EditError.invalid}
        guard original.editable else {throw EditError.unsafe}
        if let slot=original.evidence?.loop {
            if BeegramAbout.state(bytes)?.layout.fields.contains(slot.range.lowerBound)==true {
                let about=try BeegramAbout(bytes)
                return try about.apply(bytes,name:replacement,hide:about.hidden)
            }
            return try slot.replace(bytes,old:original.text,new:replacement)
        }
        if let info=original.evidence,let source=info.encodedSource {
            let plain=try LabelDocument(url,data:bytes,focus:original.literal?.start)
            guard let saved=plain.labels.first(where:{$0.id==source}),let slot=saved.literal,
                  info.encoded(original.text)==saved.text,
                  original.text.utf8.count==replacement.utf8.count else {throw EditError.capacity}
            let encoded=info.encoded(replacement)
            guard encoded.utf8.count==saved.text.utf8.count else {throw EditError.capacity}
            let output=try plain.preview(key:source,replacement:encoded)
            let checked=try LabelDocument(url,data:output,focus:slot.start)
            guard let label=checked.labels.first(where:{$0.id==source}),label.literal?.lengths==slot.lengths,
                  label.text==encoded else {throw EditError.unsafe}
            let probe=DeepIndex(output,ordinary:[label])
            probe.decode(label.text,info:StringEvidence(kind:"Plaintext",storage:source,method:"UTF-8",confidence:"Parsed literal"),index:0)
            guard probe.rows.contains(where:{$0.evidence?.encodedSource==source && $0.text.utf8.elementsEqual(replacement.utf8)}) else {throw EditError.unsafe}
            return output
        }
        var result=bytes
        if let literal=original.literal {
            try literal.write(replacement,to:&result)
            guard result.count==bytes.count else {throw EditError.unsafe}
        } else if let field {
            var encoded=Data(replacement.utf8)
            guard encoded.count<field.range.count else {throw EditError.capacity}
            encoded.append(Data(count:field.range.count-encoded.count))
            result.replaceSubrange(field.range,with:encoded)
            guard result.count==bytes.count,try MenuField(result).range==field.range else {throw EditError.unsafe}
            let report=result.withUnsafeBytes { raw in String(cString:inspectBytes(raw.bindMemory(to:UInt8.self).baseAddress,raw.count)) }
            guard !report.contains("Stopped:") else {throw EditError.unsafe}
        } else {
            var next=values
            next[key]=replacement
            if json {result=try JSONSerialization.data(withJSONObject:next,options:[.prettyPrinted,.sortedKeys])}
            else {result=try PropertyListSerialization.data(fromPropertyList:next,format:format,options:0)}
            let check=try LabelDocument(url,data:result)
            guard NSDictionary(dictionary:next).isEqual(to:check.values) else {throw EditError.unsafe}
        }
        guard try LabelDocument(url,data:result,focus:original.literal?.start).labels.contains(where:{$0.id==key && $0.text==replacement}) else {throw EditError.unsafe}
        return result
    }
    func commit(key:String,replacement:String,approved:String) throws -> URL {
        let output=try preview(key:key,replacement:replacement)
        guard hash(output)==approved,try hash(Data(contentsOf:url,options:.mappedIfSafe))==digest else {throw EditError.changed}
        let directory=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:directory,withIntermediateDirectories:true)
        do {
            let parent=url.deletingLastPathComponent()
            let framework=parent.pathExtension.lowercased()=="framework" && parent.deletingPathExtension().lastPathComponent==url.lastPathComponent
            let container=framework ? directory.appendingPathComponent(parent.lastPathComponent,isDirectory:true) : directory
            if framework {
                let keys:Set<URLResourceKey>=[.isSymbolicLinkKey,.isRegularFileKey]
                let info=try url.resourceValues(forKeys:keys)
                guard info.isRegularFile==true,info.isSymbolicLink != true else {throw EditError.unsafe}
                try fm.copyItem(at:parent,to:container)
            }
            let dest=container.appendingPathComponent(url.lastPathComponent)
            try output.write(to:dest,options:.atomic)
            if let mode=try fm.attributesOfItem(atPath:url.path)[.posixPermissions] as? NSNumber {
                try fm.setAttributes([.posixPermissions:mode.intValue & 0o777],ofItemAtPath:dest.path)
            }
            let verified=try LabelDocument(dest,allowEmpty:true,focus:labels.first(where:{$0.id==key})?.literal?.start)
            guard verified.digest==approved else {throw EditError.unsafe}
            if let slot=labels.first(where:{$0.id==key})?.evidence?.loop {
                _=try slot.verify(verified.bytes,value:replacement)
                return dest
            }
            if let info=labels.first(where:{$0.id==key})?.evidence,let source=info.encodedSource {
                guard verified.labels.contains(where:{$0.id==source && info.encoded(replacement)==$0.text}) else {throw EditError.unsafe}
            } else if !verified.labels.contains(where:{$0.id==key && $0.text==replacement}) {throw EditError.unsafe}
            return dest
        } catch {try? fm.removeItem(at:directory);throw error}
    }
}

struct Intent {
    let original:String
    let replacement:String
    static func parse(_ input:String) -> Intent? {
        let line=input.trimmingCharacters(in:.whitespacesAndNewlines)
        let pairs=[("replace "," with "),("change "," to "),("rename "," to "),("استبدل "," بـ "),("استبدل "," بــ "),("غير "," إلى "),("غيّر "," إلى "),("تغيير "," إلى ")]
        for (prefix,separator) in pairs where line.lowercased().hasPrefix(prefix) {
            let suffix=String(line.dropFirst(prefix.count))
            guard let split=suffix.range(of:separator,options:.caseInsensitive) else {continue}
            let quotes=CharacterSet(charactersIn:" \"“”«»")
            let a=String(suffix[..<split.lowerBound]).trimmingCharacters(in:quotes)
            let b=String(suffix[split.upperBound...]).trimmingCharacters(in:quotes)
            if !a.isEmpty && !b.isEmpty {return Intent(original:a,replacement:b)}
        }
        return nil
    }
    func resolve(_ labels:[LabelValue]) -> LabelValue? {
        let aliases=["this menu title","menu title","the menu title","عنوان القائمة","عنوان هذه القائمة"]
        let exact=labels.filter {$0.text==original || $0.id==original}
        if !exact.isEmpty {return exact.count==1 ? exact.first : nil}
        guard aliases.contains(original.lowercased()) else {return nil}
        let titles=labels.filter {["menutitle","title","menu_title"].contains($0.id.lowercased())}
        return titles.count==1 ? titles.first : nil
    }
}

func editTest(_ source:URL) throws {
    let started=Date()
    let original=try LabelDocument(source)
    guard let english=Intent.parse("Replace this menu title with ASJ Settings"),
          let arabic=Intent.parse("غير عنوان القائمة إلى إعدادات القائمة الرئيسية"),
          let label=arabic.resolve(original.labels),english.resolve(original.labels)?.id==label.id,
          label.text=="Menu" else {throw EditError.ambiguous}
    let preview=try original.preview(key:label.id,replacement:arabic.replacement)
    let saved=try original.commit(key:label.id,replacement:arabic.replacement,approved:hash(preview))
    let reopened=try LabelDocument(saved)
    let slot=try MenuField(original.bytes)
    guard original.bytes.count==preview.count,
          original.bytes[..<slot.range.lowerBound]==preview[..<slot.range.lowerBound],
          original.bytes[slot.range.upperBound...]==preview[slot.range.upperBound...],
          reopened.labels.first?.text==arabic.replacement,
          (try? original.preview(key:label.id,replacement:String(repeating:"س",count:120)))==nil,
          (try? MenuField(Data(original.bytes.prefix(80))))==nil,
          try LabelDocument(source).digest==original.digest else {throw EditError.unsafe}
    let restored=try reopened.preview(key:label.id,replacement:label.text)
    guard restored==original.bytes else {throw EditError.unsafe}
    try fm.removeItem(at:saved.deletingLastPathComponent())
    print("Title transaction ms",Date().timeIntervalSince(started)*1000)
}
