import Foundation

struct Literal {
    let start:Int
    let count:Int
    let wide:Bool
    let arch:String
    let lengths:[Int]
    var id:String {arch+" • "+(wide ? "__ustring" : "__cstring")+" • 0x"+String(start,radix:16)}
    func encode(_ value:String) throws -> Data {
        if !wide && !lengths.isEmpty && !value.utf8.allSatisfy({$0<128}) {
            throw EditError.ascii
        }
        guard let encoded=value.data(using:wide ? .utf16LittleEndian : .utf8),encoded.count<=count else {throw EditError.capacity}
        return encoded
    }
    func write(_ value:String,to data:inout Data) throws {
        var encoded=try encode(value)
        let size=encoded.count/(wide ? 2 : 1)
        encoded.append(Data(count:count-encoded.count))
        data.replaceSubrange(start..<start+count,with:encoded)
        for offset in lengths {
            for i in 0..<8 {data[offset+i]=UInt8(truncatingIfNeeded:size>>(8*i))}
        }
    }
}

enum LiteralIndex {
    struct Section {
        let name:String
        let range:Range<Int>
        let address:UInt64
        let segment:String
        let rawName:String
        let flags:Int
        let indirect:Int
        let stride:Int
    }
    static func read(_ d:Data, deep:DeepIndex? = nil, loops:DeepIndex? = nil, media:((Range<Int>)->Void)? = nil) throws -> [LabelValue] {
        let bad=EditError.unsafe
        func word(_ at:Int)->Int {
            d.withUnsafeBytes {Int(UInt32(littleEndian:$0.loadUnaligned(fromByteOffset:at,as:UInt32.self)))}
        }
        func long(_ at:Int)->UInt64 {
            d.withUnsafeBytes {UInt64(littleEndian:$0.loadUnaligned(fromByteOffset:at,as:UInt64.self))}
        }
        func name(_ at:Int)->String {String(decoding:d[at..<at+16].prefix(while:{$0 != 0}),as:UTF8.self)}
        guard d.count>=32 else {throw EditError.unsupported}
        var slices=[0..<d.count]
        if word(0)==0xbebafeca {
            func be(_ p:Int)->Int {Int(UInt32(word(p)).byteSwapped)}
            let n=be(4)
            guard n>0,n<=32,d.count>=8+20*n else {throw bad}
            slices=[]
            for i in 0..<n {
                let p=8+i*20,off=be(p+8),size=be(p+12)
                guard off>=8+20*n,size>=32,off+size<=d.count,!slices.contains(where:{$0.overlaps(off..<off+size)}) else {throw bad}
                slices.append(off..<off+size)
            }
        }
        var result=[LabelValue]()
        for slice in slices {
            let base=slice.lowerBound
            guard word(base)==0xfeedfacf,word(base+4)==0x0100000c,[2,6,8].contains(word(base+12)) else {continue}
            let arch=(word(base+8)&255)==2 ? "arm64e" : "arm64"
            let n=word(base+16),end=base+32+word(base+20)
            guard n<=16384,end<=slice.upperBound else {throw bad}
            var p=base+32,sections=[Section](),imageBase:UInt64=0
            var segments=[Range<Int>]()
            var encrypted=false
            for _ in 0..<n {
                guard p+8<=end else {throw bad}
                let cmd=word(p),length=word(p+4)
                guard length>=8,length%8==0,p+length<=end else {throw bad}
                if cmd==0x21 || cmd==0x2c {
                    guard length>=20 else {throw bad}
                    if word(p+16) != 0 {
                        encrypted=true
                        deep?.encrypted(arch,offset:base+word(p+8),size:word(p+12))
                    }
                }
                if cmd==0x19 {
                    guard length>=72 else {throw bad}
                    let count=word(p+64),file=long(p+40),size=long(p+48),vm=long(p+24)
                    guard count<=4096,length==72+80*count,file<=UInt64(slice.count),size<=UInt64(slice.count)-file else {throw bad}
                    if file==0,size>0 {imageBase=vm}
                    let first=base+Int(file),last=first+Int(size)
                    if size>0 {segments.append(first..<last)}
                    for j in 0..<count {
                        let s=p+72+80*j
                        if [1,12,18].contains(word(s+64)&255) {continue}
                        let address=long(s+32),len=long(s+40),start=base+word(s+48)
                        if len==0 {continue}
                        guard start>=max(first,end),start<=last,len<=UInt64(last-start),address>=vm,address-vm==UInt64(start-first) else {throw bad}
                        let section=name(s),segment=name(s+16)
                        let allowed=(segment==name(p+8) && word(s+60)==0 && word(s+64)&0x80000400==0)
                        let text=segment=="__TEXT" && ["__cstring","__ustring"].contains(section)
                        let cf=["__DATA","__DATA_CONST","__AUTH_CONST","__AUTH"].contains(segment) && section=="__cfstring"
                        let assets=["__TEXT","__DATA","__DATA_CONST"].contains(segment) && ["__data","__const","__images","__assets","__image"].contains(section) && word(s+64)&255==0
                        sections.append(Section(name:allowed && (text || cf || assets) ? section : "",range:start..<start+Int(len),address:address,segment:segment,rawName:section,flags:word(s+64),indirect:word(s+68),stride:word(s+72)))
                    }
                }
                p+=length
            }
            guard p==end else {throw bad}
            if encrypted {continue}
            for ranges in [segments,sections.map(\.range)] {
                let ordered=ranges.sorted {$0.lowerBound<$1.lowerBound}
                for (a,b) in zip(ordered,ordered.dropFirst()) where a.overlaps(b) {throw bad}
            }
            try loops?.loopText(sections,arch:arch)
            if let deep {
                try deep.slice(slice,arch:arch,sections:sections,base:imageBase)
            }
            for section in sections where ["__data","__const","__images","__assets","__image"].contains(section.name) {
                media?(section.range)
            }
            var references=[UInt64:[Int]]()
            for section in sections where section.name=="__cfstring" {
                guard section.range.count%32==0,section.range.count<=16*1024*1024 else {throw bad}
                for record in stride(from:section.range.lowerBound,to:section.range.upperBound,by:32) {
                    let raw=long(record+16)
                    // Absolute targets and the low target field of common chained rebases.
                    for target in Set([raw,raw&0xfffffffff,imageBase &+ (raw&0xfffffffff),imageBase &+ (raw&0xffffffff)]) {
                        references[target,default:[]].append(record)
                    }
                }
            }
            let targets=references.keys.sorted()
            for section in sections where section.name=="__cstring" || section.name=="__ustring" {
                let wide=section.name=="__ustring",step=wide ? 2 : 1
                var offset=section.range.lowerBound
                var next=0
                while offset+step<=section.range.upperBound {
                    let start=offset
                    while offset+step<=section.range.upperBound && (d[offset] != 0 || (wide && d[offset+1] != 0)) {offset+=step}
                    let count=offset-start
                    offset+=step
                    guard count>0,count<=4_000_000,offset<=section.range.upperBound else {continue}
                    let va=section.address &+ UInt64(start-section.range.lowerBound)
                    while next<targets.count && targets[next]<va {next+=1}
                    let records=references[va] ?? []
                    let idx=next+(records.isEmpty ? 0 : 1)
                    if idx<targets.count,targets[idx]<va &+ UInt64(count) {continue}
                    guard records.allSatisfy({long($0+24)==UInt64(count/step) && word($0+8)&0xffff==(wide ? 0x7d0 : 0x7c8)}),
                          let text=String(data:d[start..<start+count],encoding:wide ? .utf16LittleEndian : .utf8),
                          !text.isEmpty,!text.contains("\0") else {continue}
                    let literal=Literal(start:start,count:count,wide:wide,arch:arch,lengths:records.map {$0+24})
                    result.append(LabelValue(id:literal.id,text:text,literal:literal))
                    if result.count>250000 {throw CocoaError(.fileReadTooLarge)}
                }
            }
        }
        return result
    }
}
