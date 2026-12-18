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
        bytes=d;entries=all
    }
    func extract(_ entry:Entry) throws -> URL {
        var output=Data(count:entry.size)
        let ok=bytes.withUnsafeBytes { src in
            output.withUnsafeMutableBytes { dst in
                unpackEntry(src.bindMemory(to:UInt8.self).baseAddress?.advanced(by:entry.start),UInt32(entry.length),
                            dst.bindMemory(to:UInt8.self).baseAddress,UInt32(entry.size),UInt32(entry.method),UInt32(entry.crc))
            }
        }
        guard ok==1 else {throw CocoaError(.fileReadCorruptFile)}
        let dir=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        let ext=(entry.name as NSString).pathExtension
        let safe=ext.count<=12 && ext.allSatisfy({$0.isASCII && ($0.isLetter || $0.isNumber)})
        let url=dir.appendingPathComponent("Member-"+String(entry.id)+(safe && !ext.isEmpty ? "."+ext : ""))
        try output.write(to:url,options:.atomic)
        return url
    }
}
