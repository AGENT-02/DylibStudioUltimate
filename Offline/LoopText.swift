import Foundation

extension DeepIndex {
    // Also used by the URL browser without starting a native decompiler session.
    func loopText(_ sections:[Section],arch:String) throws {
        var seen=[Int:Int]()
        var spans=[(Range<Int>,UInt32)]()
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
                    var recipe:UInt32=0
                    let size=data.withUnsafeBytes { (raw:UnsafeRawBufferPointer) -> UInt32 in
                        let start=raw.bindMemory(to:UInt8.self).baseAddress!
                        return studioLoopText(start+code.range.lowerBound,length,code.address,&cursor,
                                              start+pool.range.lowerBound,pool.range.count,pool.address,
                                              &offset,&buffer,512,&recipe)
                    }
                    if size==0 {break}
                    limit-=1
                    let range=(pool.range.lowerBound+offset)..<(pool.range.lowerBound+offset+Int(size))
                    spans.append((range,recipe))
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
                    info.loop=LoopSlot(range:range,recipe:recipe)
                    if ResourceItem.valid(text) {info.uses=["URL"]}
                    if let i=add(text,info) {seen[file]=i}
                }
            }
        }
        guard limit>0,budget>0 else {return}
        for i in seen.values {
            guard let slot=rows[i].evidence?.loop else {continue}
            let conflict=spans.contains {span,recipe in
                span.overlaps(slot.range) && (span != slot.range || recipe != slot.recipe)
            }
            if !conflict {rows[i].evidence?.readOnly=false}
        }
        if !seen.isEmpty {notes.append("\(arch) • ARM64 loop strings: \(seen.count)")}
    }
}

struct LoopSlot:Equatable {
    let range:Range<Int>
    let recipe:UInt32

    func encode(_ text:String) throws ->Data {
        let input=Array(text.utf8)
        guard input.count==range.count else {throw EditError.capacity}
        var encoded=[UInt8](repeating:0,count:range.count)
        guard studioEncodeLabel(recipe,input,input.count,&encoded,range.count)==1 else {throw EditError.unsafe}
        return Data(encoded)
    }

    func verify(_ bytes:Data,value:String) throws ->[UInt64] {
        let index=DeepIndex(bytes,ordinary:[])
        _=try LiteralIndex.read(bytes,loops:index)
        let matches=index.rows.filter {$0.evidence?.loop==self}
        guard matches.count==1,let label=matches.first,label.editable,
              label.text.utf8.elementsEqual(value.utf8),
              let pcs=label.evidence?.references,!pcs.isEmpty else {throw EditError.unsafe}
        return pcs
    }

    func replace(_ bytes:Data,old:String,new:String) throws ->Data {
        guard !new.isEmpty,new != old,DeepIndex.plausible(new),
              !ResourceItem.valid(old) || ResourceItem.valid(new) else {throw EditError.invalid}
        guard range.lowerBound>=0,range.upperBound<=bytes.count,
              try bytes[range].elementsEqual(encode(old)) else {throw EditError.changed}
        let payload=try encode(new)
        let pcs=try verify(bytes,value:old)
        var result=bytes
        result.replaceSubrange(range,with:payload)
        guard result.count==bytes.count,try verify(result,value:new)==pcs else {throw EditError.unsafe}
        return result
    }
}
