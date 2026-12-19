import Foundation

extension DeepIndex {
    private enum Value {
        case address(UInt64)
        case string(Int)
    }
    // Resolve imported calls from LC_DYSYMTAB and the actual stub section, including authenticated stubs.
    private func imports(_ bounds:Range<Int>,_ sections:[Section])->[UInt64:String] {
        let base=bounds.lowerBound
        var p=base+32,symbols=0,n=0,str=0,size=0,table=0,total=0
        for _ in 0..<word(base+16) {
            let length=Int(word(p+4))
            if word(p)==2,length>=24 {
                symbols=base+Int(word(p+8));n=Int(word(p+12));str=base+Int(word(p+16));size=Int(word(p+20))
            }
            if word(p)==11,length>=80 {table=base+Int(word(p+56));total=Int(word(p+60))}
            p+=length
        }
        guard n>0,total>0,table+total*4<=bounds.upperBound,symbols+n*16<=bounds.upperBound,str+size<=bounds.upperBound else {return [:]}
        var names=[UInt64:String]()
        for s in sections where s.flags&255==8 && s.stride>=4 {
            for j in 0..<min(50000,s.range.count/s.stride) {
                guard s.indirect+j<total else {break}
                let symbol=Int(word(table+4*(s.indirect+j)))
                guard symbol<n else {continue}
                let offset=Int(word(symbols+16*symbol))
                guard offset<size else {continue}
                let bytes=data[str+offset..<str+min(size,offset+512)].prefix(while:{$0 != 0})
                if let name=String(bytes:bytes,encoding:.utf8) {names[s.address &+ UInt64(j*s.stride)]=name}
            }
        }
        return names
    }

    func interpret(bounds:Range<Int>,sections:[Section]) throws {
        let names=imports(bounds,sections)
        var reg=[Int:Value]()
        var uses=0,operations=0,joins=0,unresolved=0
        var codeStart:UInt64=0
        var startOffset=0
        func unknown(_ role:String,_ pc:UInt64) {
            guard unresolved<128 else {return}
            unresolved+=1
            let loc=arch+" • __text • file "+hx(UInt64(startOffset) &+ (pc &- codeStart))+" VA "+hx(pc)
            var e=StringEvidence(kind:"Unresolved",storage:loc,method:"No supported constant for the argument",confidence:"Call site only",address:pc)
            e.references=[pc]
            e.uses=[role]
            _=self.add(role,e)
        }
        func smallString(_ first:UInt64,_ last:UInt64)->String? {
            let tag=Int(last>>56)
            let count=tag&15
            guard [0xe0,0xa0].contains(tag&240),count>=3 else {return nil}
            var raw=[UInt8]()
            for word in [first,last] {
                for byte in 0..<8 {raw.append(UInt8(truncatingIfNeeded:word>>(byte*8)))}
            }
            guard raw[count..<15].allSatisfy({$0==0}),let value=String(bytes:raw.prefix(count),encoding:.utf8),
                  Self.plausible(value),value.utf8.allSatisfy({$0<128})==(tag&0x40 != 0) else {return nil}
            return value
        }
        func literal(_ value:Value?)->Int? {
            switch value {
            case .address(let pointer):return byVA[aliases[pointer] ?? pointer]
            case .string(let index):return index
            default:return nil
            }
        }
        func reference(_ i:Int,_ pc:UInt64,_ use:String?=nil) {
            if (rows[i].evidence?.references.count ?? 99)<12,rows[i].evidence?.references.contains(pc)==false {
                rows[i].evidence?.references.append(pc)
            }
            if let use,(rows[i].evidence?.uses.count ?? 99)<6 {
                rows[i].evidence?.uses.append(use+" @ "+hx(pc))
                uses+=1
            }
        }
        func assign(_ r:Int,_ value:Value?,_ pc:UInt64) {
            guard r != 31 else {return}
            reg[r]=value
            if let i=literal(value) {reference(i,pc)}
        }
        func join(_ a:Int,_ b:Int,_ pc:UInt64,_ operation:String)->Value? {
            guard joins<512 else {return nil}
            let text=rows[a].text+rows[b].text
            guard text.utf8.count<=4096 else {return nil}
            joins+=1
            let parts=[a,b].map {String((rows[$0].evidence?.storage ?? rows[$0].id).prefix(160))}
            var evidence=StringEvidence(kind:"Reconstructed",storage:arch+" • "+parts.joined(separator:" + "),method:operation+" • two constant inputs",confidence:"Bounded straight-line data flow",address:pc)
            evidence.references=[pc]
            guard let i=self.add(text,evidence) else {return nil}
            return .string(i)
        }
        func signed(_ v:UInt32,_ bits:Int)->Int64 {Int64(Int32(bitPattern:v<<(32-bits))>>(32-bits))}
        func add(_ address:UInt64,_ displacement:Int64)->UInt64 {address &+ UInt64(bitPattern:displacement)}
        func selectorStub(_ target:UInt64)->String? {
            guard let s=sections.first(where:{$0.rawName=="__objc_stubs" && target >= $0.address && target-$0.address < UInt64($0.range.count)}) else {return nil}
            let pos=s.range.lowerBound+Int(target-s.address)
            guard pos+8<=s.range.upperBound else {return nil}
            let a=word(pos),b=word(pos+4)
            guard a&0x9f00001f==0x90000001,b&0xffc003ff==0xf9400021 else {return nil}
            let page=add(target & ~4095,signed(((a>>5&0x7ffff)<<2)|(a>>29&3),21)*4096)
            let slot=page &+ UInt64((b>>10&4095)*8)
            return aliases[slot].flatMap{selectors[$0]}
        }
        for s in sections where s.rawName=="__text" {
            codeStart=s.address;startOffset=s.range.lowerBound
            reg.removeAll()
            for p in stride(from:s.range.lowerBound,to:s.range.upperBound-3,by:4) {
                operations+=1
                if operations>500000 {notes.append("Instruction budget reached");break}
                if operations%2048==0 {try Task.checkCancellation()}
                let pc=s.address &+ UInt64(p-s.range.lowerBound)
                let op=word(p),rd=Int(op&31),rn=Int(op>>5&31)
                if op&0x1f000000==0x10000000 {
                    let imm=signed(((op>>5&0x7ffff)<<2)|(op>>29&3),21)
                    let page=op>>31==1
                    let address=add(page ? pc & ~4095 : pc,page ? imm*4096 : imm)
                    reg[rd] = .address(address)
                    if !page {assign(rd,.address(address),pc)}
                    reg[31]=nil
                } else if op&0xff800000==0x91000000 {
                    if case .address(let a)=reg[rn],rn != 31 {
                        assign(rd,.address(a &+ UInt64(op>>10&4095) * (op&0x400000==0 ? 1:4096)),pc)
                    } else {reg[rd]=nil}
                } else if op&0xffe0ffe0==0xaa0003e0 {
                    assign(rd,reg[Int(op>>16&31)],pc)
                } else if op&0xffc00000==0xf9400000 {
                    if case .address(let a)=reg[rn],rn != 31,let target=aliases[a &+ UInt64(op>>10&4095)*8] {
                        assign(rd,.address(target),pc)
                    } else {reg[rd]=nil}
                } else if op&0x7c000000==0x14000000 {
                    let target=add(pc,signed(op&0x3ffffff,26)*4)
                    let symbol=names[target] ?? ""
                    var selector=selectorStub(target)
                    if symbol.hasPrefix("_objc_msgSend$") {selector=String(symbol.dropFirst("_objc_msgSend$".count))}
                    if symbol=="_objc_msgSend",case .address(let addr)=reg[1] {selector=selectors[addr]}
                    var output:Value?
                    if ["_strcpy","___strcpy_chk"].contains(symbol),let b=literal(reg[1]) {
                        output = .string(b);reference(b,pc,symbol)
                    } else if ["_strcat","___strcat_chk"].contains(symbol),let a=literal(reg[0]),let b=literal(reg[1]) {
                        output=join(a,b,pc,symbol)
                    } else if let sel=selector {
                        if sel=="stringByAppendingString:",let a=literal(reg[0]),let b=literal(reg[2]) {
                            output=join(a,b,pc,"Foundation "+sel)
                        } else if let i=literal(reg[2]) {
                            let roles=["setTitle:":"Title","setText:":"Label","setTitle:forState:":"Button title","setMessage:":"Alert message","alertControllerWithTitle:message:preferredStyle:":"Alert title","actionWithTitle:style:handler:":"Action title","stringWithUTF8String:":"Foundation UTF-8 conversion","initWithUTF8String:":"Foundation UTF-8 conversion","localizedStringForKey:value:table:":"Localization key"]
                            if let role=roles[sel] {
                                reference(i,pc,role+" • Objective-C "+sel)
                                if sel.contains("UTF8String") {output = .string(i)}
                                if sel.hasPrefix("alertController"),let j=literal(reg[3]) {reference(j,pc,"Alert message • "+sel)}
                                if sel.hasPrefix("localizedString") {rows[i].evidence?.readOnly=true}
                            }
                        }
                        if literal(reg[2])==nil,["setTitle:","setText:","setTitle:forState:","setMessage:","alertControllerWithTitle:message:preferredStyle:","actionWithTitle:style:handler:"].contains(sel) {
                            unknown("Objective-C "+sel,pc)
                        }
                    } else if symbol.contains("SwiftUI") || symbol.hasPrefix("_$s7SwiftUI") {
                        var resolved=false
                        for register in 0...3 {
                            let use="SwiftUI call argument x\(register) • "+String(symbol.prefix(120))
                            if let i=literal(reg[register]) {
                                reference(i,pc,use);resolved=true
                            } else if case .address(let first)=reg[register],case .address(let last)=reg[register+1],let text=smallString(first,last) {
                                var info=StringEvidence(kind:"Reconstructed",storage:arch+" • call "+hx(pc),method:"Swift small String ABI • UTF-8 register pair",confidence:"ABI candidate",address:pc)
                                info.uses=[use];info.references=[pc]
                                _=self.add(text,info);resolved=true
                            }
                        }
                        if !resolved {unknown("SwiftUI "+String(symbol.prefix(120)),pc)}
                    }
                    for i in 0...18 {reg[i]=nil}
                    reg[0]=output
                    if op>>31==0 {reg.removeAll()}
                } else if op&0xffe0fc00==0xca000000 {
                    // A concrete EOR between two known immediate register values.
                    if case .address(let lhs)=reg[rn],case .address(let rhs)=reg[Int(op>>16&31)] {
                        assign(rd,.address(lhs^rhs),pc)
                    } else {reg[rd]=nil}
                } else if op==0xd503201f || op&0xffc00000==0xf9000000 {
                    continue
                } else if op&0xff800000==0xd2800000 || op&0xff800000==0xf2800000 {
                    let shift=Int(op>>21&3)*16
                    var v=UInt64(op>>5&0xffff)<<shift
                    if op&0x20000000 != 0 {
                        guard case .address(let old)=reg[rd] else {reg[rd]=nil;continue}
                        v |= old & ~(UInt64(0xffff)<<shift)
                    }
                    assign(rd,.address(v),pc)
                } else {
                    // Unmodelled instructions, conditional flow and indirect calls are barriers.
                    reg.removeAll()
                }
            }
        }
        notes.append("\(arch) • \(operations) instructions • \(joins) joins • \(uses) call arguments")
    }
}
