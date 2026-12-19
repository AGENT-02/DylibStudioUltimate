import Foundation

func hx<T:BinaryInteger>(_ v:T)->String {"0x"+String(v,radix:16)}

struct StringEvidence {
    var kind:String
    var storage:String
    var method:String
    var confidence:String
    var address:UInt64?
    var readOnly=true
    var encodedSource:String?
    var encodingSteps=[TextEncodingStep]()
    var loop:LoopSlot?
    var references=[UInt64]()
    var uses=[String]()
    var native=""
    var summary:String {
        [kind,confidence,storage,method,uses.joined(separator:" • "),references.map{hx($0)}.joined(separator:", "),native].filter{!$0.isEmpty}.joined(separator:"\n")
    }
}

extension LabelDocument {
    func deepScan() async throws -> LabelDocument {
        if scanNote != nil {return self}
        let worker=Task.detached(priority:.userInitiated) { () throws -> LabelDocument in
            var result=self
            let index=DeepIndex(bytes,ordinary:labels)
            if ["json","plist","strings"].contains(url.pathExtension.lowercased()) {
                for (i,key) in labels.enumerated() {
                    let type=["CFBundleDisplayName","CFBundleName"].contains(key.id) ? "Display name" : url.pathExtension.lowercased()=="strings" ? "Localization" : "Configuration"
                    index.rows[i].evidence=StringEvidence(kind:"Plaintext",storage:url.lastPathComponent+" • "+key.id,method:type,confidence:"Parsed field",readOnly:false)
                }
            } else {
                _=try LiteralIndex.read(bytes,deep:index)
            }
            try Task.checkCancellation()
            for i in index.rows.indices {
                guard let source=index.rows[i].evidence?.encodedSource,
                      let start=index.rows[i].literal?.start,let j=index.ordinary[start],
                      index.rows[j].id==source,let sourceInfo=index.rows[j].evidence else {continue}
                index.rows[i].evidence?.references=sourceInfo.references
                index.rows[i].evidence?.uses=sourceInfo.uses.map {"Encoded storage • "+$0}
                if sourceInfo.readOnly {index.rows[i].evidence?.readOnly=true}
            }
            result.labels=index.rows
            result.scanNote=index.notes.joined(separator:"\n")
            return result
        }
        var result=try await withTaskCancellationHandler(operation:{try await worker.value},onCancel:{worker.cancel()})
        try Task.checkCancellation()
        if bytes.prefix(4)==Data([0xcf,0xfa,0xed,0xfe]),bytes.count<=32*1024*1024,
           !result.labels.contains(where:{$0.evidence?.kind=="Encrypted"}) {
            do {
                let annotated=try await Analyzer.shared.annotate(result)
                result=annotated
            } catch is CancellationError {throw CancellationError()}
            catch {result.scanNote=(result.scanNote ?? "")+" • Native analysis: "+error.localizedDescription}
        } else if result.labels.contains(where:{$0.evidence?.address != nil}) {
            result.scanNote=(result.scanNote ?? "")+" • Native enrichment limited to thin images up to 32 MiB"
        }
        return result
    }
}

final class DeepIndex {
    typealias Section=LiteralIndex.Section
    let data:Data
    var rows:[LabelValue]
    var notes=[String]()
    var ordinary=[Int:Int]()
    var byVA=[UInt64:Int]()
    var selectors=[UInt64:String]()
    var aliases=[UInt64:UInt64]()
    var arch=""
    var remaining=24*1024*1024
    var extra=0,streams=0
    init(_ data:Data,ordinary labels:[LabelValue]) {
        self.data=data
        rows=labels
        for (i,label) in labels.enumerated() {
            if let literal=label.literal {ordinary[literal.start]=i}
        }
    }
    func word(_ at:Int)->UInt32 {data.withUnsafeBytes {UInt32(littleEndian:$0.loadUnaligned(fromByteOffset:at,as:UInt32.self))}}
    func long(_ at:Int)->UInt64 {data.withUnsafeBytes {UInt64(littleEndian:$0.loadUnaligned(fromByteOffset:at,as:UInt64.self))}}
    func encrypted(_ arch:String,offset:Int,size:Int) {
        let e=StringEvidence(kind:"Encrypted",storage:arch+" • "+hx(offset)+" + "+String(size),method:"LC_ENCRYPTION_INFO cryptid ≠ 0. No decryption attempted.",confidence:"Declared by loader")
        rows.append(LabelValue(id:"encrypted \(offset)",text:"Encrypted region",evidence:e))
    }
    func add(_ text:String,_ evidence:StringEvidence)->Int? {
        guard extra<12000,text.utf8.count<=8192 else {return nil}
        extra+=1
        rows.append(LabelValue(id:"Deep \(extra) • "+evidence.storage,text:text,evidence:evidence))
        return rows.count-1
    }
    static func plausible(_ s:String)->Bool {
        guard (3...8192).contains(s.utf8.count),s.unicodeScalars.contains(where:{CharacterSet.letters.contains($0)}) else {return false}
        return !s.unicodeScalars.contains { ($0.value<32 && ![9,10,13].contains($0.value)) || $0.value==127 || $0.value==0xfffd }
    }
    func slice(_ bounds:Range<Int>,arch:String,sections:[Section],base:UInt64) throws {
        self.arch=arch;byVA=[:];selectors=[:];aliases=[:]
        let ordered=sections.sorted {$0.range.lowerBound<$1.range.lowerBound}
        try loopText(ordered,arch:arch)
        if let about=BeegramAbout.state(data) {
            for i in rows.indices {
                if let slot=rows[i].evidence?.loop,about.layout.fields.contains(slot.range.lowerBound) {
                    rows[i].evidence?.uses.append("Beegram About • changes both name copies • يغيّر نسختي الاسم")
                }
            }
        }
        let keys=ordinary.keys.sorted()
        var cursor=0
        for s in ordered {
            try Task.checkCancellation()
            let title=arch+" • "+s.segment+","+s.rawName
            while cursor<keys.count && keys[cursor]<s.range.lowerBound {cursor+=1}
            while cursor<keys.count && keys[cursor]<s.range.upperBound {
                let start=keys[cursor];cursor+=1
                guard let i=ordinary[start],let literal=rows[i].literal else {continue}
                let va=s.address &+ UInt64(start-s.range.lowerBound)
                let cf=literal.lengths.map {"CFString record "+hx($0-24)}.joined(separator:", ")
                let info=StringEvidence(kind:"Plaintext",storage:title+" • file "+hx(start)+" VA "+hx(va),method:(literal.wide ? "UTF-16LE " : "UTF-8 ")+cf,confidence:"Parsed literal",address:va,readOnly:false)
                rows[i].evidence=info
                byVA[va]=i
                if rows[i].text.utf8.count<=8192 {decode(rows[i].text,info:info,index:i)}
            }
            if s.rawName=="__objc_methname" {
                var p=s.range.lowerBound
                while p<s.range.upperBound && selectors.count<50000 {
                    let stop=data[p..<s.range.upperBound].firstIndex(of:0) ?? s.range.upperBound
                    if stop-p<256,let name=String(data:data[p..<stop],encoding:.utf8) {selectors[s.address &+ UInt64(p-s.range.lowerBound)]=name}
                    p=stop+1
                }
            }
            guard remaining>0,extra<12000,s.flags&0x80000400==0,
                  ["__TEXT","__DATA","__DATA_CONST","__AUTH","__AUTH_CONST"].contains(s.segment),
                  ["__const","__data","__literal8","__literal16","__rodata","__str","__strings","__swift5_reflstr","__swift5_typeref","__swift5_fieldmd","__swift5_assocty","__swift5_builtin","__swift5_types"].contains(s.rawName) || s.rawName.hasPrefix("__swift5_") else {continue}
            let hi=s.range.lowerBound+min(remaining,s.range.count)
            remaining-=hi-s.range.lowerBound
            try scan(s,hi:hi,title:title)
        }
        for s in ordered where s.rawName=="__cfstring" || s.rawName=="__objc_selrefs" {
            let step=s.rawName=="__cfstring" ? 32 : 8
            for p in stride(from:s.range.lowerBound,to:s.range.upperBound,by:step) where p+step<=s.range.upperBound {
                if aliases.count>100000 {break}
                let raw=long(p+(step==32 ? 16:0))
                let matches=Set([raw,raw&0xfffffffff,base &+ (raw&0xfffffffff),base &+ (raw&0xffffffff)]).filter { byVA[$0] != nil || selectors[$0] != nil }
                if matches.count==1,let target=matches.first {
                    aliases[s.address &+ UInt64(p-s.range.lowerBound)]=target
                }
            }
        }
        try interpret(bounds:bounds,sections:ordered)
        if remaining==0 || extra>=12000 {notes.append("Partial scan • 24 MiB data or 12,000 additional records reached")}
    }
    func scan(_ s:Section,hi:Int,title:String) throws {
        let lo=s.range.lowerBound
        func evidence(_ p:Int,_ encoding:String)->StringEvidence {
            let va=s.address &+ UInt64(p-lo)
            let type=s.rawName.hasPrefix("__swift5_") ? "Swift metadata • identifier" : "Data candidate"
            return StringEvidence(kind:"Plaintext",storage:title+" • file "+hx(p)+" VA "+hx(va),method:encoding,confidence:type,address:va)
        }
        var p=lo
        while p<hi && extra<12000 && streams<128 {
            if p&4095==0 {try Task.checkCancellation()}
            if streams<128,p+2<hi,(data[p]==0x78 && [1,94,156,218].contains(data[p+1]) || data[p]==31 && data[p+1]==139) {
                streams+=1
                var output=Data(count:262144),consumed:UInt32=0
                let length=data.withUnsafeBytes { src in output.withUnsafeMutableBytes { dst in
                    studioExpand(src.bindMemory(to:UInt8.self).baseAddress?.advanced(by:p),UInt32(min(hi-p,262144)),dst.bindMemory(to:UInt8.self).baseAddress,262144,&consumed)
                }}
                if length>0,consumed>0 {
                    var info=evidence(p,"zlib/gzip • \(consumed) bytes, checksum validated")
                    info.kind="Decoded";info.confidence="Validated stream"
                    for line in output.prefix(Int(length)).split(separator:0,maxSplits:32).prefix(32) {
                        if let value=String(data:line,encoding:.utf8),Self.plausible(value) {_=add(value,info)}
                    }
                    p+=Int(consumed);continue
                }
            }
            p+=1
        }
        p=lo
        while p<hi && extra<12000 {
            if p&4095==0 {try Task.checkCancellation()}
            if data[p]<32 {p+=1;continue}
            let start=p
            while p<hi && data[p]>=32 {p+=1}
            guard p-start>=3,p-start<=8192,let text=String(data:data[start..<p],encoding:.utf8),Self.plausible(text) else {continue}
            let info=evidence(start,"UTF-8 data run")
            if let i=add(text,info),let va=info.address {byVA[va]=i;decode(text,info:info,index:i)}
        }
        guard !s.rawName.hasPrefix("__swift5_") else {return}
        p=lo+(lo%2)
        while p+1<hi && extra<12000 {
            if p&4095==0 {try Task.checkCancellation()}
            let start=p
            var likely=0
            while p+1<hi && (data[p] != 0 || data[p+1] != 0) {
                if [0,5,6,7].contains(data[p+1]) {likely+=1}
                p+=2
            }
            let count=p-start
            p+=2
            guard count>=6,count<=4096,likely*4>=count,
                  let value=String(data:data[start..<start+count],encoding:.utf16LittleEndian),Self.plausible(value) else {continue}
            let info=evidence(start,"UTF-16LE candidate")
            if let i=add(value,info),let va=info.address,byVA[va]==nil {byVA[va]=i}
        }
    }
    func decode(_ text:String,info:StringEvidence,index:Int) {
        guard text.utf8.count>=6,text.utf8.count<=8192,!info.storage.contains("__swift5_") else {return}
        var current=text
        var layers=[TextEncodingStep]()
        for _ in 0..<3 {
            let bytes=Array(current.utf8)
            let value:String
            if current.contains("%"),let plain=current.removingPercentEncoding,plain != current {
                value=plain;layers.append(.percent)
            } else if bytes.count%2==0,bytes.count>=8,current.allSatisfy({$0.isHexDigit && $0.isASCII}) {
                var raw=Data()
                for k in stride(from:0,to:bytes.count,by:2) {
                    guard let x=UInt8(String(decoding:bytes[k...k+1],as:UTF8.self),radix:16) else {return}
                    raw.append(x)
                }
                guard let plain=String(data:raw,encoding:.utf8) else {return}
                value=plain;layers.append(current==current.uppercased() ? .upperHex : .lowerHex)
            } else if bytes.count%4==0,let raw=Data(base64Encoded:current),raw.base64EncodedString()==current,let plain=String(data:raw,encoding:.utf8) {
                value=plain;layers.append(.base64)
            } else {return}
            guard Self.plausible(value) else {return}
            var evidence=info
            evidence.kind="Decoded";evidence.method=layers.map {$0.rawValue}.joined(separator:" → ")+" → UTF-8"
            evidence.confidence="Canonical encoding candidate";evidence.readOnly=true
            evidence.encodingSteps=layers
            if let literal=rows[index].literal,!literal.wide,literal.lengths.isEmpty,
               evidence.encoded(value)==text {
                evidence.encodedSource=rows[index].id
                evidence.readOnly=false
            }
            if let added=add(value,evidence),evidence.encodedSource != nil {
                rows[added].literal=rows[index].literal
            }
            current=value
        }
    }
}

enum TextEncodingStep:String {
    case percent="URL percent escapes", upperHex="Hex uppercase", lowerHex="Hex lowercase", base64="Base64"
    func apply(_ value:String)->String {
        switch self {
        case .base64:return Data(value.utf8).base64EncodedString()
        case .lowerHex,.upperHex:
            let alphabet=Array((self == .upperHex ? "0123456789ABCDEF":"0123456789abcdef").utf8)
            var output=[UInt8]()
            for byte in value.utf8 {
                output.append(alphabet[Int(byte>>4)])
                output.append(alphabet[Int(byte&15)])
            }
            return String(decoding:output,as:UTF8.self)
        case .percent:
            let allowed=CharacterSet(charactersIn:"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            return value.addingPercentEncoding(withAllowedCharacters:allowed) ?? ""
        }
    }
}

extension StringEvidence {
    func encoded(_ value:String)->String {
        encodingSteps.reversed().reduce(value) { current,step in step.apply(current) }
    }
}
