import Foundation
import UIKit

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
        let largeFixture=docs.deletingLastPathComponent().appendingPathComponent("tmp/Large.dylib")
        record(try await largeFileTest(largeFixture))
        let tmp=docs.deletingLastPathComponent().appendingPathComponent("tmp")
        record(try ordinaryTest(tmp.appendingPathComponent("Ordinary.dylib")))
        record(try ordinaryTest(tmp.appendingPathComponent("Ordinary.framework/Ordinary")))
        for cpu in ["arm64","arm64e"] {record(try await testDeep(tmp.appendingPathComponent("Deep-"+cpu+".dylib")))}
        guard studioLiefLogOpens()>0 else {throw EngineFailure("LIEF did not reach the sandbox-safe log sink")}
        record("PASS: LIEF logger redirected to memory during Deep Scan, opens: \(studioLiefLogOpens())")
        try testResources(tmp)
        record("PASS: binary URL replacement, rejection of oversized URLs, embedded PNG replacement, Base64 discovery, framework logo, IPA image and longer config URL")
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
        let auditBytes=try Data(contentsOf:tmp.appendingPathComponent("Audit.dylib"))
        guard case .checked(let clean)=PageAudit.inspect(auditBytes),
              !clean.isEmpty,clean.allSatisfy({$0.different==0}) else {throw EngineFailure("Signed fixture verification failed")}
        var altered=auditBytes
        altered[24] ^= 1
        guard case .checked(let changes)=PageAudit.inspect(altered),
              changes.allSatisfy({$0.different==1}),
              case .invalid=PageAudit.inspect(Data(auditBytes.dropLast())),
              try ExportAudit.package(zip,matching:"Example.dylib").first?.digest==input.digest,
              try ExportAudit.package(zip,matching:"Absent.dylib").isEmpty else {throw EngineFailure("Export audit mutation, truncation or package mismatch")}
        record("PASS: signed Mach-O page hashes, changed page, truncated signature and IPA comparison")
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

func testResources(_ tmp:URL) throws {
    let image=try Picture(tmp.appendingPathComponent("New.png"))
    let source=tmp.appendingPathComponent("Ordinary.dylib")
    let catalog=try ResourceCatalog(source,archive:nil)
    guard let item=catalog.items.first(where:{if case .embedded=$0.location {return true};return false}),
          catalog.items.contains(where:{if case .base64=$0.location {return true};return false}),
          let link=catalog.items.first(where:{$0.link=="https://example.org/old/project"}) else {throw EngineFailure("Missing embedded resource or URL")}
    let before=try catalog.read(item)
    let result=try catalog.prepare(item,link:"",picture:image)
    let file=try catalog.save(item,preview:result)
    guard case .embedded(let span)=item.location,
          result.count==before.count,try Data(contentsOf:file)==result,
          result[..<span.lowerBound]==before[..<span.lowerBound],result[span.upperBound...]==before[span.upperBound...],
          try Picture(data:Data(result[span])).image.width==64,
          try Data(contentsOf:source)==before else {throw EditError.unsafe}
    let url="https://example.net/new"
    let changed=try catalog.prepare(link,link:url,picture:nil)
    let saved=try catalog.save(link,preview:changed)
    guard try ResourceCatalog(saved,archive:nil).items.contains(where:{$0.link==url}),
          (try? catalog.prepare(link,link:"https://example.net/"+String(repeating:"x",count:50),picture:nil))==nil,
          !ResourceItem.valid("file:///private") else {throw EditError.invalid}
    let framework=tmp.appendingPathComponent("Ordinary.framework/Ordinary")
    let bundle=try ResourceCatalog(framework,archive:nil)
    guard let logo=bundle.items.first(where:{$0.path=="Logo.png"}) else {throw EditError.unsafe}
    let first=try Picture(tmp.appendingPathComponent("Icon.png"))
    let replacement=try bundle.prepare(logo,link:"",picture:first)
    let bundleCopy=try bundle.save(logo,preview:replacement)
    guard try Data(contentsOf:bundleCopy)==Data(contentsOf:framework),
          try Data(contentsOf:bundleCopy.deletingLastPathComponent().appendingPathComponent("Logo.png"))==replacement else {throw EditError.changed}
    let ipa=tmp.appendingPathComponent("Package.ipa")
    let package=try ResourceCatalog(ipa,archive:Archive(Data(contentsOf:ipa)))
    guard let icon=package.items.first(where:{$0.path.hasSuffix("Icon.png")}),
          let site=package.items.first(where:{$0.link=="https://example.org"}) else {throw EditError.invalid}
    let newIcon=try package.prepare(icon,link:"",picture:image)
    let output=try package.save(icon,preview:newIcon)
    let checked=try Archive(Data(contentsOf:output))
    guard let member=checked.entries.first(where:{$0.name==icon.path}),try checked.content(member)==newIcon else {throw EditError.unsafe}
    let config=try package.prepare(site,link:"https://example.org/longer/path",picture:nil)
    _=try package.save(site,preview:config)
}

func testDeep(_ file:URL) async throws ->String {
    let doc=try LabelDocument(file)
    let result=try await doc.deepScan()
    let catalog=try ResourceCatalog(file,archive:nil)
    for (before,after) in [("Title menu","Label menu"),("Change color","Select color")] {
        guard let row=result.labels.first(where:{$0.text==before && $0.editable}) else {throw EditError.unsafe}
        let patched=try result.preview(key:row.id,replacement:after)
        guard patched.count==doc.bytes.count,patched != doc.bytes else {throw EditError.unsafe}
    }
    // Put the fixture instructions beyond the old cutoff while preserving
    // virtual addresses for PC-relative loads. The prefix contains no code.
    let pad=2_100_000
    let magic=Int(doc.bytes.withUnsafeBytes {UInt32(littleEndian:$0.loadUnaligned(fromByteOffset:0,as:UInt32.self))})
    guard magic==0xfeedfacf else {throw EditError.invalid}
    var large=Data(count:pad)
    large.append(doc.bytes)
    let enlarged=DeepIndex(large,ordinary:[])
    let header=DeepIndex(doc.bytes,ordinary:[])
    var sections=[DeepIndex.Section]()
    var command=32
    for _ in 0..<header.word(16) {
        if header.word(command)==25 {
            for j in 0..<Int(header.word(command+64)) {
                let s=command+72+80*j
                let key=String(decoding:doc.bytes[s..<s+16].prefix(while:{$0 != 0}),as:UTF8.self)
                guard key=="__text" || key=="__const" else {continue}
                let start=Int(header.word(s+48)),end=start+Int(header.long(s+40))
                let shift=key=="__text" ? pad:0
                sections.append(DeepIndex.Section(name:key,range:(pad+start-shift)..<(pad+end),
                    address:header.long(s+32) &- UInt64(shift),segment:"__TEXT",rawName:key,flags:0,indirect:0,stride:0))
            }
        }
        command+=Int(header.word(command+4))
    }
    try enlarged.loopText(sections,arch:"arm64")
    guard enlarged.rows.filter({$0.text=="بحث جديد" && $0.editable}).count==2 else {throw EngineFailure("Large loop scan failed")}
    let duplicates=result.labels.filter {$0.text=="بحث جديد" && $0.evidence?.loop != nil}
    guard duplicates.count==2,let title=duplicates.first, title.editable,
          title.searchable.localizedCaseInsensitiveContains("جديد"), title.evidence?.references.isEmpty==false,
          let link=result.labels.first(where:{$0.text=="https://example.org/picture.png?a=12800"}),
          link.editable,let resource=catalog.items.first(where:{$0.link==link.text}),
          (try? result.preview(key:title.id,replacement:"Test"))==nil else {throw EngineFailure("ARM64 runtime text or URL lookup failed")}
    let renamed="اسم جديد"
    let site="https://example.org/picture.png?a=25800"
    let changed=try result.preview(key:title.id,replacement:renamed)
    let saved=try result.commit(key:title.id,replacement:renamed,approved:hash(changed))
    let fresh=try await LabelDocument(saved).deepScan()
    guard let restored=fresh.labels.first(where:{$0.text==renamed}),
          try fresh.preview(key:restored.id,replacement:title.text)==doc.bytes,
          try LabelDocument(file).digest==doc.digest,
          (try? result.preview(key:title.id,replacement:renamed+"!"))==nil else {throw EditError.unsafe}
    let fromBrowser=try catalog.prepare(resource,link:site,picture:nil)
    let fromEditor=try result.preview(key:link.id,replacement:site)
    guard fromBrowser==fromEditor else {throw EditError.unsafe}
    let editedURL=try catalog.save(resource,preview:fromBrowser)
    guard try ResourceCatalog(editedURL,archive:nil).items.contains(where:{$0.link==site}) else {throw EditError.unsafe}
    let notes=result.labels.prefix(24).map {String($0.text.prefix(50))+" • "+($0.evidence?.kind ?? "-")}.joined(separator:", ")
    guard let hidden=result.labels.first(where:{$0.text=="Advanced controls"}),
          hidden.evidence?.storage.contains("__TEXT,__const")==true,
          hidden.evidence?.references.isEmpty==false,
          result.labels.contains(where:{$0.text=="Display preferences" && $0.evidence?.storage.contains("__DATA_CONST")==true}),
          result.labels.contains(where:{$0.text=="خيارات إضافية" && $0.evidence?.kind=="Decoded"}),
          let combined=result.labels.first(where:{$0.text=="Account options" && $0.evidence?.kind=="Reconstructed"}),
          !combined.editable,
          (try? result.preview(key:combined.id,replacement:"Not allowed"))==nil,
          let resolved=Intent(original:"Update menu",replacement:"Review menu").resolve(result.labels),
          resolved.evidence?.kind=="Decoded",resolved.editable else {
        throw EngineFailure("Deep discovery failure \(file.lastPathComponent) \(result.scanNote ?? "") • "+notes)
    }
    let screen=try await MainActor.run { () throws ->Picture in
        let fmt=UIGraphicsImageRendererFormat()
        fmt.scale=1
        let renderer=UIGraphicsImageRenderer(size:CGSize(width:880,height:220),format:fmt)
        let image=renderer.image { ctx in
            UIColor.white.setFill()
            ctx.fill(CGRect(x:0,y:0,width:880,height:220))
            ("Update menu" as NSString).draw(at:CGPoint(x:60,y:40),withAttributes:[.font:UIFont.systemFont(ofSize:96),.foregroundColor:UIColor.black])
        }
        guard let cg=image.cgImage else {throw EditError.invalid}
        return Picture(crop:cg)
    }
    let lines=try screen.recognize().components(separatedBy:.newlines)
    guard let prompt=Intent.parse("Replace this label with Review menu"),
          ScreenMatch.resolve(prompt,labels:result.labels,lines:lines)?.id==resolved.id,
          ScreenMatch.resolve(prompt,labels:result.labels,lines:["Account options","Update menu"])==nil else {
        throw EngineFailure("Screenshot matching failed: "+lines.joined(separator:", "))
    }
    let output=try result.preview(key:resolved.id,replacement:prompt.replacement)
    let copy=try result.commit(key:resolved.id,replacement:"Review menu",approved:hash(output))
    let reread=try LabelDocument(copy)
    guard reread.labels.contains(where:{Data(base64Encoded:$0.text)==Data("Review menu".utf8)}),
          try LabelDocument(file).digest==doc.digest,
          (try? result.preview(key:resolved.id,replacement:"Proposed much longer title"))==nil else {throw EditError.unsafe}
    let usage=result.labels.compactMap {$0.evidence?.uses.joined(separator:" ")}.filter{!$0.isEmpty}
    return "PASS: \(file.lastPathComponent) hex/percent edits, large ARM64 duplicate loop discovery, Arabic and URL edit, export, reversal, const, DATA_CONST, zlib Arabic, runtime concatenation, Vision OCR → proposed change, ambiguity refusal, Base64 re-encode, unsafe refusal • \(result.scanNote ?? "") • \(usage.joined(separator:", "))"
}

func largeFileTest(_ file:URL) async throws ->String {
    let started=Date()
    let doc=try LabelDocument(file)
    guard doc.bytes.count>128*1024*1024,let page=doc.paging,page.total>=250050,
          page.more,page.kept<=2048 else {throw EngineFailure("Large file was not paged")}
    let second=try await doc.searching(skip:page.kept)
    guard second.labels.first?.id != doc.labels.first?.id else {throw EngineFailure("Page repeated")}
    let end=try await doc.searching(skip:page.total-1)
    guard let last=end.labels.last,last.text.hasPrefix("Navigation item") else {throw EngineFailure("Missing final literal")}
    let found=try await doc.searching(last.text)
    guard found.labels.count==1,found.labels.first?.id==last.id else {throw EngineFailure("Full search missed final literal")}
    let exact=try await doc.searching(exact:[last.text])
    guard exact.labels.first?.id==last.id else {throw EngineFailure("Exact match failed")}
    let replacement="القائمة"
    let preview=try found.preview(key:last.id,replacement:replacement)
    let saved=try found.commit(key:last.id,replacement:replacement,approved:hash(preview))
    defer {try? fm.removeItem(at:saved.deletingLastPathComponent())}
    let reopened=try LabelDocument(saved)
    let match=try await reopened.searching(replacement)
    guard match.labels.first?.id==last.id,match.labels.first?.text==replacement,
          preview.count==doc.bytes.count,reopened.digest==hash(preview),
          hash(try Data(contentsOf:file,options:.alwaysMapped))==doc.digest else {throw EngineFailure("Large export mismatch")}
    return "PASS: large ARM64 dylib • \(doc.bytes.count) bytes • \(page.total) strings • \(page.kept) on first page • last literal search, Arabic preview, commit and reopen • original preserved • \(Date().timeIntervalSince(started)) s"
}
