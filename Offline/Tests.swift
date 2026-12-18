import Foundation

func integrationTests() async {
    let engine=Analyzer.shared
    let log=docs.appendingPathComponent("engine-results.txt")
    var results=""
    func record(_ text:String) {
        results+=text+"\n"
        try? results.write(to:log,atomically:true,encoding:.utf8)
    }
    do {
        record(try nativeCheck())
        let tmp=docs.deletingLastPathComponent().appendingPathComponent("tmp")
        record(try ordinaryTest(tmp.appendingPathComponent("Ordinary.dylib")))
        record(try ordinaryTest(tmp.appendingPathComponent("Ordinary.framework/Ordinary")))
        let source=docs.deletingLastPathComponent().appendingPathComponent("tmp/Example.dylib")
        let input=try LabelDocument(source)
        let started=Date()
        guard let request=Intent.parse("Replace this menu title with إعدادات القائمة"),
              let label=request.resolve(input.labels) else {throw EditError.unsupported}
        let preview=try input.preview(key:label.id,replacement:request.replacement)
        let updated=try input.commit(key:label.id,replacement:request.replacement,approved:hash(preview))
        let ms=Date().timeIntervalSince(started)*1000
        record("PASS: Arabic commit, verified export, \(ms) ms")
        let zipURL=source.deletingLastPathComponent().appendingPathComponent("Package.ipa")
        let zip=try Archive(Data(contentsOf:zipURL))
        guard let item=zip.entries.first(where:{$0.name.hasSuffix("Example.dylib")}),
              try zip.content(item)==input.bytes else {throw EditError.invalid}
        let out=try MemberOrigin(archive:zip,file:zipURL,digest:hash(zip.bytes),entry:item).rebuild(updated)
        let final=try Archive(Data(contentsOf:out))
        for e in final.entries {
            guard let original=zip.entries.first(where:{$0.name==e.name}) else {throw EditError.unsafe}
            let expected = e.name == item.name ? preview : try zip.content(original)
            guard try final.content(e)==expected else {throw EditError.unsafe}
        }
        record("PASS: repacked ZIP32 IPA fixture, CRC and byte equality of all members")
        let comparison=try await engine.compare(source,updated)
        guard !comparison.isEmpty,try LabelDocument(source).digest==input.digest else {throw EditError.changed}
        record("PASS: binary comparison returned \(comparison.utf8.count) bytes, original SHA-256 unchanged")
        let begin=Date()
        let functions=try await engine.load(source,input.digest,1)
        record("Rizin functions: "+functions.map(\.name).joined(separator:", "))
        guard let fn=functions.first(where:{$0.name.contains("plus_seven")}) else {throw EngineFailure("Missing fixture symbol")}
        let decomp=try await engine.recover(source,fn)
        guard let c=decomp.views["C"] else {throw EditError.unsupported}
        record(c)
        guard c.contains("7"),c.contains("return") else {throw EngineFailure("Ghidra output did not contain expected return and constant")}
        let output=try await engine.export(source) {_,_ in}
        record("PASS: Rizin discovery and Ghidra recovery archive \(output.lastPathComponent), \(Date().timeIntervalSince(begin)*1000) ms")
        await engine.close(source)
        var usage=rusage()
        getrusage(RUSAGE_SELF,&usage)
        record("Peak process RSS bytes \(usage.ru_maxrss)")
        try results.write(to:docs.appendingPathComponent("engine-pass"),atomically:true,encoding:.utf8)
    } catch {
        record("FAIL: "+error.localizedDescription)
        try? results.write(to:docs.appendingPathComponent("engine-fail"),atomically:true,encoding:.utf8)
    }
}

func ordinaryTest(_ source:URL) throws -> String {
    let original=try LabelDocument(source)
    let pairs=[("Ordinary menu title","القائمة"),("Objective-C label","Settings"),("الخيارات المتقدمة","خيارات")]
    var notes=[String]()
    for (text,new) in pairs {
        guard let label=original.labels.first(where:{$0.text==text}),let slot=label.literal else {
            throw EngineFailure("Missing "+text+" in "+original.labels.prefix(20).map(\.text).joined(separator:" / "))
        }
        if text != "Ordinary menu title" && slot.lengths.isEmpty {throw EngineFailure("No CFString reference "+text)}
        let preview=try original.preview(key:label.id,replacement:new)
        let output=try original.commit(key:label.id,replacement:new,approved:hash(preview))
        if source.deletingLastPathComponent().pathExtension=="framework" {
            guard output.deletingLastPathComponent().lastPathComponent=="Ordinary.framework",
                  try String(contentsOf:output.deletingLastPathComponent().appendingPathComponent("resource.txt"),encoding:.utf8)=="preserved" else {throw EditError.changed}
        }
        let check=try LabelDocument(output)
        guard check.labels.contains(where:{$0.id==label.id && $0.text==new}),
              (try? original.preview(key:label.id,replacement:String(repeating:"Z",count:slot.count+1)))==nil,
              try LabelDocument(source).digest==original.digest else {throw EditError.unsafe}
        notes.append(label.id+" → "+new)
    }
    return "PASS: "+source.lastPathComponent+" "+notes.joined(separator:", ")
}
