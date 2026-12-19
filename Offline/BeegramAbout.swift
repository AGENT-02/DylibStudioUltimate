import SwiftUI

// These offsets are valid only for this exact ARM64 code layout. Signing,
// avatar and label data are outside the fingerprinted instruction section.
struct BeegramAbout {
    struct Layout {
        let code:Range<Int>
        let fields:[Int]
        let sites:[[UInt64]]
        let shown:String
        let hidden:String
    }
    static let layouts=[
        Layout(code:0x4000..<0x2a789c,fields:[0x2ed0c0,0x3781b2],
               sites:[[0x2eee8,0x31368,0x32e70,0x34284,0x3524c],[0x204ee8,0x2064e0]],
               shown:"87b6eac064538fccb07735fac50c4d4278bf23748e2a789e57be351c190cb2fd",
               hidden:"733841073b61f2518730882282cb7d8b5ce8f58ac47d2bc4a864156b77cbec40"),
        Layout(code:0x4000..<0x1782fc,fields:[0x1a2360,0x21d84a],
               sites:[[0x14ffc,0x174dc,0x18ff4,0x1a348,0x1b978],[0x16f13c,0x170734]],
               shown:"d1a234959f3f8aa9e6df5439f033d9696aa69190674e467cb8c584a4ee2aac29",
               hidden:"c7269ab905dfca75377cffc54e6df83b6dabfa2922e3c09e953ed3a81e3f0bac")
    ]
    let layout:Layout
    let hidden:Bool
    let names:[LabelValue]
    let digest:String

    static func state(_ data:Data)->(layout:Layout,hidden:Bool)? {
        guard data.prefix(4)==Data([0xcf,0xfa,0xed,0xfe]) else {return nil}
        for item in layouts where data.count>=item.code.upperBound {
            let fingerprint=hash(Data(data[item.code]))
            if fingerprint==item.shown {return (item,false)}
            if fingerprint==item.hidden {return (item,true)}
        }
        return nil
    }
    init(_ data:Data) throws {
        guard let state=Self.state(data) else {throw EditError.unsupported}
        layout=state.layout
        let index=DeepIndex(data,ordinary:[])
        _=try LiteralIndex.read(data,loops:index)
        var found=[LabelValue]()
        for (i,start) in state.layout.fields.enumerated() {
            let hits=index.rows.filter {$0.evidence?.loop?.range.lowerBound==start}
            guard hits.count==1,let hit=hits.first,hit.editable,
                  hit.evidence?.loop?.range.count==15,hit.evidence?.references==state.layout.sites[i] else {throw EditError.unsafe}
            found.append(hit)
        }
        names=found
        hidden=state.hidden
        digest=hash(data)
    }
    func apply(_ data:Data,name:String?,hide:Bool) throws ->Data {
        guard hash(data)==digest else {throw EditError.changed}
        var result=data
        if let name {
            guard name.utf8.count==15 else {throw EditError.capacity}
            guard DeepIndex.plausible(name),!name.contains("\n") else {throw EditError.invalid}
            for label in names where !label.text.utf8.elementsEqual(name.utf8) {
                guard let slot=label.evidence?.loop else {throw EditError.unsafe}
                result.replaceSubrange(slot.range,with:try slot.encode(name))
            }
        }
        if hide != hidden {
            var code=Data(data[layout.code])
            let ok=code.withUnsafeMutableBytes { (raw:UnsafeMutableRawBufferPointer) in
                studioAboutLayout(raw.bindMemory(to:UInt8.self).baseAddress,raw.count,hide ? 1:0)
            }
            guard ok==1 else {throw EditError.unsafe}
            result.replaceSubrange(layout.code,with:code)
        }
        guard result != data,result.count==data.count else {throw EditError.invalid}
        let checked=try Self(result)
        guard checked.hidden==hide else {throw EditError.unsafe}
        for i in names.indices {
            guard checked.names[i].text.utf8.elementsEqual((name ?? names[i].text).utf8) else {throw EditError.unsafe}
        }
        return result
    }
    func save(_ file:URL,name:String?,hide:Bool,approved:String) throws ->URL {
        let result=try apply(Data(contentsOf:file),name:name,hide:hide)
        guard hash(result)==approved else {throw EditError.changed}
        let dir=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        let target=dir.appendingPathComponent(file.lastPathComponent)
        do {
            try result.write(to:target,options:.atomic)
            if let mode=try fm.attributesOfItem(atPath:file.path)[.posixPermissions] as? NSNumber {
                try fm.setAttributes([.posixPermissions:mode.intValue & 0o777],ofItemAtPath:target.path)
            }
            guard try Self(Data(contentsOf:target)).digest==approved else {throw EditError.unsafe}
            return target
        } catch {try? fm.removeItem(at:dir);throw error}
    }
}

struct AboutEditor:View {
    let file:URL
    let ar:Bool
    let applied:(URL)->Void
    @State private var model:BeegramAbout?
    @State private var name=""
    @State private var hide=false
    @State private var approval:String?
    @State private var saved:URL?
    @State private var busy=false
    @State private var error=""
    func l(_ en:String,_ arabic:String)->String {ar ? arabic:en}
    var body:some View {
        Form {
            if let saved {
                Label(l("Saved and verified","تم الحفظ والتحقق"),systemImage:"checkmark.circle")
                NavigationLink(l("Verify export","التحقق من التصدير")) {ExportAuditView(file:saved,ar:ar)}
                ShareLink(item:saved) {Text(l("Export edited dylib","تصدير الملف المعدل"))}
            } else if let model {
                Section(l("Developer name","اسم المطور")) {
                    ForEach(model.names) {label in
                        Text(verbatim:label.text)
                        Text(label.id).font(.caption).foregroundStyle(.secondary)
                    }
                    if model.names[0].text != model.names[1].text {
                        Text(l("These copies differ. Enter the name to use for both.","النسختان مختلفتان. أدخل الاسم لاستخدامه في النسختين.")).foregroundStyle(.orange)
                    }
                    TextField(l("New name for both copies","اسم جديد للنسختين"),text:$name)
                        .autocorrectionDisabled().onChange(of:name) {_,_ in approval=nil;error=""}
                    if let slot=model.names.first?.evidence?.loop,!name.isEmpty {
                        LoopFit(slot:slot,original:model.names[0].text,ar:ar,value:$name)
                    }
                    Text(l("Leave blank to keep the current names.","اتركه فارغاً للإبقاء على الأسماء الحالية.")).font(.caption)
                }
                Section(l("About","حول")) {
                    Toggle(l("Hide Beegram version row","إخفاء صف إصدار Beegram"),isOn:$hide)
                        .onChange(of:hide) {_,_ in approval=nil;error=""}
                    Text(l("Only changes the About list. Test the signed copy before replacing your working version.","يعدّل قائمة حول فقط. اختبر النسخة الموقعة قبل اعتمادها.")).font(.footnote)
                }
                Section {
                    if approval != nil {
                        Text(l("Both fields and the layout were checked. Re-sign the exported copy.","تم فحص الحقلين والتخطيط. أعد توقيع النسخة المصدرة."))
                    }
                    Button(approval==nil ? l("Validate preview","فحص المعاينة"):l("Approve and save copy","الموافقة وحفظ نسخة")) {
                        run(model)
                    }.disabled((name.isEmpty && hide==model.hidden) || (!name.isEmpty && name.utf8.count != 15))
                }
            }
            if busy {ProgressView()}
            if !error.isEmpty {Text(error).foregroundStyle(.red)}
        }.disabled(busy).navigationTitle(l("Beegram About","حول Beegram"))
        .task {
            guard model==nil else {return}
            do {
                let url=file
                let value=try await Task.detached {try BeegramAbout(Data(contentsOf:url))}.value
                hide=value.hidden;model=value
            } catch {self.error=error.localizedDescription}
        }
    }
    func run(_ value:BeegramAbout) {
        let proposed=name.isEmpty ? nil:name, hidden=hide, url=file, prior=approval
        busy=true;error=""
        Task {
            defer {busy=false}
            do {
                if let prior {
                    let output=try await Task.detached {try value.save(url,name:proposed,hide:hidden,approved:prior)}.value
                    saved=output;applied(output)
                } else {
                    approval=try await Task.detached {
                        try hash(value.apply(Data(contentsOf:url),name:proposed,hide:hidden))
                    }.value
                }
            } catch {self.error=error.localizedDescription}
        }
    }
}
