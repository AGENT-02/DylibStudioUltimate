import Foundation

extension DeepIndex {
    // Also used by the URL browser without starting a native decompiler session.
    func loopText(_ sections:[Section],arch:String) throws {
        var seen=[Int:Int]()
        var budget=2_000_000, limit=512
        let pools=sections.filter {$0.name=="__const" && $0.segment=="__TEXT"}
        for code in sections where code.segment=="__TEXT" && code.rawName=="__text" {
            for pool in pools {
                let length=min(budget,code.range.count)
                guard length>0,limit>0 else {return}
                budget-=length
                var cursor=0, offset=0
                var buffer=[UInt8](repeating:0,count:512)
                while cursor<length && limit>0 {
                    try Task.checkCancellation()
                    let size=data.withUnsafeBytes { (raw:UnsafeRawBufferPointer) -> UInt32 in
                        let start=raw.bindMemory(to:UInt8.self).baseAddress!
                        return studioLoopText(start+code.range.lowerBound,length,code.address,&cursor,
                                              start+pool.range.lowerBound,pool.range.count,pool.address,
                                              &offset,&buffer,512)
                    }
                    if size==0 {break}
                    limit-=1
                    guard let text=String(bytes:buffer.prefix(Int(size)),encoding:.utf8),Self.plausible(text) else {continue}
                    let pc=code.address &+ UInt64(cursor-76)
                    let file=pool.range.lowerBound+offset
                    if let i=seen[file],rows[i].text==text {
                        rows[i].evidence?.references.append(pc)
                        continue
                    }
                    let va=pool.address &+ UInt64(offset)
                    let storage=arch+" • __TEXT,__const • file "+hx(file)+" VA "+hx(va)
                    var info=StringEvidence(kind:"Reconstructed",storage:storage,
                        method:"ARM64 indexed byte loop • rotate, XOR, add • UTF-8 (\(size) bytes)",
                        confidence:"Static loop match",address:va)
                    info.references=[pc]
                    if ResourceItem.valid(text) {info.uses=["URL"]}
                    if let i=add(text,info) {seen[file]=i}
                }
            }
        }
        if !seen.isEmpty {notes.append("\(arch) • ARM64 loop strings: \(seen.count)")}
    }
}
