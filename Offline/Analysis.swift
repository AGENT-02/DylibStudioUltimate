import Foundation

struct EngineFailure:LocalizedError {
    let description:String
    var errorDescription:String? {description}
    init(_ description:String) {self.description=description}
}

func consume(_ ptr:UnsafeMutablePointer<CChar>?) throws -> String {
    guard let ptr else {throw EngineFailure("No engine response")}
    defer {ds_free_string(ptr)}
    guard let text=String(validatingUTF8:ptr) else {throw EditError.invalid}
    return text
}
func decoded(_ ptr:UnsafeMutablePointer<CChar>?) throws -> [String:Any] {
    let raw=try consume(ptr)
    guard let result=try JSONSerialization.jsonObject(with:Data(raw.utf8)) as? [String:Any] else {throw EditError.invalid}
    if result["ok"] as? Bool == false {throw EngineFailure(String(raw.prefix(800)))}
    return result
}
func pretty(_ object:Any) throws -> String {
    String(decoding:try JSONSerialization.data(withJSONObject:object,options:[.prettyPrinted,.sortedKeys,.fragmentsAllowed]),as:UTF8.self)
}
struct Discovered: Identifiable {
    var id:Int
    let name:String
    let address:UInt64?
    let size:UInt64?
    var display:String {address.map {"0x"+String($0,radix:16)} ?? "?"}
}
struct Recovery {
    let views:[String:String]
    let function:Discovered
}

actor Analyzer {
    static let shared=Analyzer()
    private var session:OpaquePointer?
    private var opened:URL?
    private var digest=""
    private var depth = -1
    private var functions=[Discovered]()
    private var report=""
    private var cache=[Int:Recovery]()
    private func release() {
        if let session {ds_session_close(session)}
        session=nil;opened=nil;functions=[];report="";cache=[:];depth = -1
    }
    func close(_ file:URL) {
        if file==opened {release()}
    }
    func load(_ file:URL,_ expected:String,_ mode:Int) throws -> [Discovered] {
        let bytes=try Data(contentsOf:file,options:.mappedIfSafe)
        guard bytes.count<=256*1024*1024,hash(bytes)==expected else {throw EditError.changed}
        if opened==file,digest==expected,depth==mode {return functions}
        release()
        guard let specs=Bundle.main.url(forResource:"sleigh",withExtension:nil) else {throw EngineFailure("Missing SLEIGH resources")}
        var err:UnsafeMutablePointer<CChar>?
        guard let handle=ds_session_open(file.path,specs.path,&err) else {throw EngineFailure(try consume(err))}
        session=handle
        do {
            let levels=[DS_DEPTH_QUICK,DS_DEPTH_DEEP,DS_DEPTH_MAXIMUM]
            let payload=try decoded(ds_session_analyze_all_json(handle,levels[mode],nil,nil))
            try Task.checkCancellation()
            let listing=try decoded(ds_session_list_functions_json(handle))
            guard let list=listing["functions"] as? [[String:Any]] else {throw EngineFailure("Function list unavailable")}
            functions=list.enumerated().map { i,f in
                Discovered(id:i,name:f["name"] as? String ?? "?",address:((f["offset"] ?? f["addr"]) as? NSNumber)?.uint64Value,size:(f["size"] as? NSNumber)?.uint64Value)
            }
            report=try pretty(payload)
            depth=mode;opened=file;digest=expected
            return functions
        } catch {release();throw error}
    }
    func summary(_ file:URL) throws -> String {
        guard file==opened else {throw EditError.changed}
        return report
    }
    func recover(_ file:URL,_ fn:Discovered) throws -> Recovery {
        guard file==opened,let handle=session,let va=fn.address,
              functions.indices.contains(fn.id),functions[fn.id].address==va else {throw EditError.unsafe}
        if let prior=cache[fn.id] {return prior}
        let result=try decoded(ds_session_decompile_function_json(handle,va))
        guard let c=result["raw_ghidra_c"] as? String,c.contains("{"),c.contains("}"),
              (result["address_int"] as? NSNumber)?.uint64Value==va else {throw EngineFailure("Unresolved Ghidra output")}
        var views=["C":c]
        for (label,key) in [("Assembly","arm64_asm"),("P-code","sleigh_pcode"),("Annotated","annotated_c_with_offsets"),("IR","ir_esil"),("Objective-C style","objc_style")] {
            if let text=result[key] as? String,!text.isEmpty {views[label]=text}
        }
        for key in ["cfg","xrefs_to","xrefs_from"] {
            if let value=result[key] {views[key]=try pretty(value)}
        }
        let recovery=Recovery(views:views,function:fn)
        if cache.count>=12 {cache.removeAll()}
        cache[fn.id]=recovery
        return recovery
    }
    func graph(_ file:URL) throws -> String {
        guard file==opened,let s=session else {throw EditError.changed}
        return try pretty(decoded(ds_session_get_callgraph_json(s)))
    }
    func export(_ file:URL, progress:@Sendable (Int,Int)->Void) throws -> URL {
        guard opened==file,!functions.isEmpty else {throw EditError.unsupported}
        let root=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:root,withIntermediateDirectories:true)
        defer {try? fm.removeItem(at:root)}
        var records=[[String:Any]]()
        for fn in functions {
            try Task.checkCancellation()
            var entry:[String:Any]=["symbol":fn.name,"address":fn.display,"coverage":"unmeasured","confidence":"unrated","status":"unresolved"]
            if let size=fn.size {entry["reportedBytes"]=size}
            let value:Recovery?
            do {value=try recover(file,fn)} catch {value=nil;entry["reason"]=error.localizedDescription}
            if let value {
                let path="Function-\(fn.id)"
                let folder=root.appendingPathComponent(path)
                try fm.createDirectory(at:folder,withIntermediateDirectories:true)
                for (key,text) in value.views {
                    try text.write(to:folder.appendingPathComponent(key+".txt"),atomically:true,encoding:.utf8)
                }
                entry["folder"]=path
                entry["status"]="Ghidra pseudocode, semantics unverified"
                entry["unresolvedBehavior"]="Indirect targets, types and control flow require verification"
            }
            records.append(entry)
            progress(records.count,functions.count)
        }
        try report.write(to:root.appendingPathComponent("analysis.json"),atomically:true,encoding:.utf8)
        let manifest:[String:Any]=["sha256":digest,"compilation":"not tested","functions":records]
        try pretty(manifest).write(to:root.appendingPathComponent("manifest.json"),atomically:true,encoding:.utf8)
        let dest=docs.appendingPathComponent("Recovery-"+UUID().uuidString+".zip")
        do {
            _=try decoded(ds_archive_repack_zip_json(root.path,dest.path))
            let zip=try Archive(Data(contentsOf:dest,options:.mappedIfSafe))
            guard zip.entries.contains(where:{$0.name=="manifest.json"}) else {throw EditError.unsafe}
            return dest
        } catch {try? fm.removeItem(at:dest);throw error}
    }
    func compare(_ first:URL,_ second:URL) throws -> String {
        let a=try Data(contentsOf:first,options:.mappedIfSafe)
        let b=try Data(contentsOf:second,options:.mappedIfSafe)
        var result:[String:Any]=["originalSHA256":hash(a),"otherSHA256":hash(b),"originalBytes":a.count,"otherBytes":b.count]
        if ["zip","ipa"].contains(first.pathExtension.lowercased()) {
            let lhs=try Archive(a),rhs=try Archive(b)
            func index(_ archive:Archive) throws -> [String:String] {
                var entries=[String:String]()
                for item in archive.entries {
                    guard entries[item.name]==nil else {throw EditError.ambiguous}
                    entries[item.name]=String(item.size)+"-"+String(item.crc)
                }
                return entries
            }
            let left=try index(lhs),right=try index(rhs)
            result["scope"]="Extractable members only. Central directory CRC and length comparison."
            result["changed"]=left.keys.filter {right[$0] != nil && left[$0] != right[$0]}.sorted()
            result["added"]=right.keys.filter {left[$0]==nil}.sorted()
            result["removed"]=left.keys.filter {right[$0]==nil}.sorted()
        } else if a.prefix(4)==Data([0xcf,0xfa,0xed,0xfe]) || a.prefix(4)==Data([0xca,0xfe,0xba,0xbe]) {
            result["machO"]=try decoded(ds_compare_binaries_json(first.path,second.path))
        }
        let common=min(a.count,b.count)
        var count=abs(a.count-b.count)
        var offsets=[Int]()
        for i in 0..<common where a[i] != b[i] {
            count+=1
            if offsets.count<128 {offsets.append(i)}
        }
        result["differentBytePositions"]=count
        result["firstDifferingOffsets"]=offsets
        return try pretty(result)
    }
    func metadata(_ file:URL,_ tool:String) throws -> String {
        let path=file.path
        switch tool {
        case "Mach-O":return try pretty(decoded(ds_macho_analyze_json(path)))
        case "Objective-C":return try pretty(decoded(ds_objc_recover_json(path)))
        case "Swift":return try pretty(decoded(ds_swift_recover_json(path)))
        case "Crypto":return try pretty(decoded(ds_crypto_analyze_json(path,4096)))
        case "Strings":return try pretty(decoded(ds_strings_extract_json(path,4)))
        case "Decode":
            let input=try Data(contentsOf:file,options:.mappedIfSafe)
            guard !input.isEmpty,input.count<=4*1024*1024 else {throw EditError.unsupported}
            return try input.withUnsafeBytes { raw in
                try pretty(decoded(ds_encoding_decode_chain_json(raw.bindMemory(to:CChar.self).baseAddress,raw.count,6)))
            }
        case "Archive":return try pretty(decoded(ds_archive_inspect_json(path)))
        default:throw EditError.invalid
        }
    }
    func crash(_ file:URL,binary:URL) throws -> String {
        let log=try Data(contentsOf:file,options:.mappedIfSafe)
        guard log.count<=8_000_000,let text=String(data:log,encoding:.utf8) else {throw EditError.invalid}
        return try pretty(decoded(ds_crash_analyze_json(text,binary.path,nil)))
    }
}

extension Analyzer {
    // Native passes share the same serialized Rizin session with the workbench.
    func annotate(_ doc:LabelDocument) throws -> LabelDocument {
        let list=try load(doc.url,doc.digest,1)
        guard let handle=session else {throw EditError.unsafe}
        var result=doc
        let ranges=list.compactMap { fn -> (UInt64,UInt64,Discovered)? in
            guard let a=fn.address,let size=fn.size,size>0,size<=262144,a<=UInt64.max-size else {return nil}
            return (a,a+size,fn)
        }.sorted {$0.0<$1.0}
        func owner(_ pc:UInt64)->Discovered? {
            var l=0,r=ranges.count
            while l<r {
                let mid=(l+r)/2
                if ranges[mid].0<=pc {l=mid+1} else {r=mid}
            }
            guard l>0,pc<ranges[l-1].1 else {return nil}
            return ranges[l-1].2
        }
        var queries=0,recovered=[Int:Recovery](),attempted=Set<Int>()
        var refs=0
        let ids=doc.labels.indices.filter { doc.labels[$0].evidence?.address != nil }
        let priority=ids.filter { !(doc.labels[$0].evidence?.references.isEmpty ?? true) }
        let rest=ids.filter { doc.labels[$0].evidence?.references.isEmpty==true }
        for index in (priority+rest).prefix(256) {
            try Task.checkCancellation()
            guard var info=result.labels[index].evidence,let address=info.address else {continue}
            queries+=1
            var sources=[String]()
            if let evidence=try? decoded(ds_session_get_xrefs_json(handle,address)),
               let incoming=evidence["xrefs_to"] as? [[String:Any]] {
                for xref in incoming.prefix(8) {
                    guard let pc=(xref["from"] as? NSNumber)?.uint64Value else {continue}
                    if !info.references.contains(pc) {info.references.append(pc)}
                    sources.append("Rizin xref "+hx(pc))
                    refs+=1
                }
            }
            for pc in info.references.prefix(4) {
                guard let fn=owner(pc) else {continue}
                sources.append(fn.name+" "+fn.display)
                if attempted.count<8,attempted.insert(fn.id).inserted {
                    recovered[fn.id]=try? recover(doc.url,fn)
                }
                guard let recovery=recovered[fn.id],let c=recovery.views["C"] else {continue}
                let text=result.labels[index].text
                let lines=c.split(separator:"\n")
                let line=lines.first {$0.contains("\""+text+"\"") || $0.contains(hx(address))}
                if let line {
                    sources.append("Ghidra: "+String(line.prefix(240)))
                } else if info.kind=="Reconstructed",let call=info.method.split(separator:" ").first,
                          let line=lines.first(where:{$0.contains(call.drop(while:{$0=="_"}))}) {
                    sources.append("Ghidra call: "+String(line.prefix(240)))
                }
                if let ir=recovery.views["P-code"],let line=ir.split(separator:"\n").first(where:{$0.contains(hx(address))}) {
                    sources.append("SLEIGH: "+String(line.prefix(160)))
                }
                break
            }
            info.native=sources.joined(separator:"\n")
            result.labels[index].evidence=info
        }
        result.scanNote=(result.scanNote ?? "")+" • Rizin: \(refs) references / \(queries) queries • Ghidra: \(recovered.count) functions"
        return result
    }
}
