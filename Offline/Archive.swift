import Foundation

struct Entry: Identifiable {
    let id:Int
    let name:String
    let start:Int
    let length:Int
    let size:Int
    let method:Int
    let crc:Int
}
struct Archive {
    let central:Int
    let trailer:Int
    let bytes:Data
    let entries:[Entry]
    init(_ d:Data) throws {
        let bad = CocoaError(.fileReadCorruptFile)
        func number(_ at:Int,_ count:Int=2) throws -> Int {
            guard at>=0,at+count<=d.count else {throw bad}
            var v=0
            for i in 0..<count {v |= Int(d[at+i]) << (8*i)}
            return v
        }
        var end=d.count-22
        while end>=max(0,d.count-65557) {
            if try number(end,4)==0x06054b50,try number(end+20)+end+22==d.count {break}
            end-=1
        }
        guard end>=max(0,d.count-65557),try number(end+4,4)==0 else {throw bad}
        let count=try number(end+10)
        var p=try number(end+16,4)
        guard count<=20000,try number(end+8)==count,try number(end+12,4)+p==end else {throw bad}
        let limit=p
        var all=[Entry]()
        for _ in 0..<count {
            guard try number(p,4)==0x02014b50 else {throw bad}
            let flags=try number(p+8),method=try number(p+10)
            let crc=try number(p+16,4),length=try number(p+20,4),size=try number(p+24,4)
            let n=try number(p+28),local=try number(p+42,4)
            let next=try p+46+n+number(p+30)+number(p+32)
            guard n>0,n<=1024,next<=end,try number(local,4)==0x04034b50,
                  try number(local+6)==flags,try number(local+8)==method,try number(local+26)==n else {throw bad}
            let start=try local+30+n+number(local+28)
            guard start+length<=limit,d[p+46..<p+46+n]==d[local+30..<local+30+n] else {throw bad}
            let name=String(decoding:d[p+46..<p+46+n],as:UTF8.self)
            if size>0,size<=67108864,length>0,flags&1==0,[0,8].contains(method),
               !name.hasPrefix("/"),!name.contains("\\"),!name.contains("\0"),
               !name.split(separator:"/").contains(".."),!name.hasSuffix("/") {
                all.append(Entry(id:p,name:name,start:start,length:length,size:size,method:method,crc:crc))
            }
            p=next
        }
        guard p==end else {throw bad}
        bytes=d;entries=all;central=limit;trailer=end
    }
    func content(_ entry:Entry) throws -> Data {
        var output=Data(count:entry.size)
        let ok=bytes.withUnsafeBytes { src in
            output.withUnsafeMutableBytes { dst in
                unpackEntry(src.bindMemory(to:UInt8.self).baseAddress?.advanced(by:entry.start),UInt32(entry.length),
                            dst.bindMemory(to:UInt8.self).baseAddress,UInt32(entry.size),UInt32(entry.method),UInt32(entry.crc))
            }
        }
        guard ok==1 else {throw CocoaError(.fileReadCorruptFile)}
        return output
    }
    func extract(_ entry:Entry) throws -> URL {
        let output=try content(entry)
        let dir=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        let ext=(entry.name as NSString).pathExtension
        let safe=ext.count<=12 && ext.allSatisfy({$0.isASCII && ($0.isLetter || $0.isNumber)})
        let url=dir.appendingPathComponent("Member-"+String(entry.id)+(safe && !ext.isEmpty ? "."+ext : ""))
        try output.write(to:url,options:.atomic)
        return url
    }
}

extension Archive {
    // Copy all other local records exactly. Only simple, non-spanned ZIP32 containers qualify.
    func replacing(_ target:Entry, with data:Data) throws -> Data {
        let bad=EditError.unsafe
        guard bytes.count<=256*1024*1024,data.count>0,data.count<=64*1024*1024,
              let original=entries.first(where:{$0.id==target.id}),original.name==target.name,
              try content(original) != data else {throw bad}
        func n(_ pos:Int,_ len:Int=2) -> Int {
            var v=0
            for i in 0..<len {v |= Int(bytes[pos+i])<<(i*8)}
            return v
        }
        var p=central
        var seen=Set<String>()
        var records=[(header:Int,offset:Int,end:Int)]()
        while p<trailer {
            let local=n(p+42,4),nameSize=n(p+28),length=n(p+20,4)
            let start=local+30+nameSize+n(local+28)
            let flags=n(p+8)
            guard let name=String(data:bytes[p+46..<p+46+nameSize],encoding:.utf8),
                  !name.hasPrefix("/"),!name.contains("\\"),!name.contains("\0"),!name.contains("//"),
                  !name.split(separator:"/").contains(where:{$0==".." || $0=="."}),
                  seen.insert(name.lowercased()).inserted,
                  flags & ~0x806 == 0,n(p+34)==0,n(p+38,4)>>28 != 10,
                  [0,8].contains(n(p+10)),n(p+6)<45,
                  n(local+14,4)==n(p+16,4),n(local+18,4)==length,n(local+22,4)==n(p+24,4)
            else {throw bad}
            records.append((p,local,start+length))
            p+=46+nameSize+n(p+30)+n(p+32)
        }
        var boundary=0
        for record in records.sorted(by:{$0.offset<$1.offset}) {
            guard record.offset==boundary else {throw bad}
            boundary=record.end
        }
        guard boundary==central else {throw bad}
        let crc=data.withUnsafeBytes {studioCRC($0.bindMemory(to:UInt8.self).baseAddress,UInt32(data.count))}
        var payload=data
        if original.method==8 {
            let capacity=data.count+data.count/100+256
            var compressed=Data(count:capacity)
            let written=data.withUnsafeBytes { input in
                compressed.withUnsafeMutableBytes { output in
                    studioDeflate(input.bindMemory(to:UInt8.self).baseAddress,UInt32(data.count),output.bindMemory(to:UInt8.self).baseAddress,UInt32(capacity))
                }
            }
            guard written>0 else {throw bad}
            payload=Data(compressed.prefix(Int(written)))
        }
        let delta=payload.count-original.length
        var result=bytes
        result.replaceSubrange(original.start..<original.start+original.length,with:payload)
        func put(_ at:Int,_ value:Int) {
            for i in 0..<4 {result[at+i]=UInt8(truncatingIfNeeded:value>>(8*i))}
        }
        for record in records {
            let header=record.header+delta
            if record.header==original.id {
                for dest in [record.offset+14,header+16] {
                    put(dest,Int(crc));put(dest+4,payload.count);put(dest+8,data.count)
                }
            } else if record.offset>original.start {put(header+42,record.offset+delta)}
        }
        put(trailer+delta+16,central+delta)
        let check=try Archive(result)
        guard let member=check.entries.first(where:{$0.name==original.name}),
              check.entries.map(\.name)==entries.map(\.name),try check.content(member)==data else {throw bad}
        return result
    }
}
