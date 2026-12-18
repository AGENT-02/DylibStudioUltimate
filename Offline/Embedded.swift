import Foundation
import ImageIO
import UniformTypeIdentifiers
import CoreGraphics

enum Embedded {
    static let png=Data([137,80,78,71,13,10,26,10])
    static let jpg=Data([255,216,255])
    static func crc(_ data:Data)->UInt32 {
        data.withUnsafeBytes {studioCRC($0.bindMemory(to:UInt8.self).baseAddress,UInt32(data.count))}
    }
    static func end(_ data:Data,start:Int,limit:Int) -> Int? {
        let stop=min(limit,start+16_777_216)
        guard start>=0,stop<=data.count,stop-start>=12 else {return nil}
        if data[start..<start+8]==png {
            var p=start+8
            func big(_ pos:Int)->Int {
                data.withUnsafeBytes {Int(UInt32(bigEndian:$0.loadUnaligned(fromByteOffset:pos,as:UInt32.self)))}
            }
            while p+12<=stop {
                let size=big(p)
                guard p+12+size<=stop else {return nil}
                let type=big(p+4)
                if p==start+8 && (type != 0x49484452 || size != 13) {return nil}
                if type==0x6163544c {return nil}
                guard Int(crc(Data(data[p+4..<p+8+size])))==big(p+8+size) else {return nil}
                p+=12+size
                if type==0x49454e44 {return size==0 ? p : nil}
            }
        } else if data[start..<start+3]==jpg {
            var p=start+2
            var scan=false
            while p<stop {
                if data[p] != 255 {
                    if !scan {return nil}
                    p+=1;continue
                }
                while p<stop && data[p]==255 {p+=1}
                guard p<stop else {return nil}
                let tag=data[p];p+=1
                if tag==217 {return scan ? p : nil}
                if scan && (tag==0 || (208...215).contains(tag)) {continue}
                guard tag != 216,p+2<=stop else {return nil}
                let size=Int(data[p])*256+Int(data[p+1])
                guard size>=2,p+size<=stop else {return nil}
                if tag==218 {scan=true}
                p+=size
            }
        }
        return nil
    }
    static func find(_ data:Data,in section:Range<Int>) -> [Range<Int>] {
        var found=[Range<Int>]()
        for signature in [png,jpg] {
            var p=section.lowerBound
            var tries=0
            while p<section.upperBound,tries<256,let hit=data.range(of:signature,in:p..<section.upperBound) {
                tries+=1
                p=hit.upperBound
                if let last=end(data,start:hit.lowerBound,limit:section.upperBound) {
                    found.append(hit.lowerBound..<last)
                    p=last
                }
            }
        }
        return found.filter { a in !found.contains(where:{$0 != a && a.overlaps($0)}) }
    }
    static func padded(_ image:Data,count:Int) throws -> Data {
        let gap=count-image.count
        guard gap>=0,end(image,start:0,limit:image.count)==image.count else {throw EditError.capacity}
        if gap==0 {return image}
        var out=image
        if image.starts(with:png) {
            guard gap>=12 else {throw EditError.capacity}
            func be(_ n:UInt32)->Data {withUnsafeBytes(of:n.bigEndian) {Data($0)}}
            let payload=Data("dsTu".utf8)+Data(count:gap-12)
            out.insert(contentsOf:be(UInt32(gap-12))+payload+be(crc(payload)),at:image.count-12)
        } else {
            // JPEG permits fill bytes before the end-of-image marker.
            out.insert(contentsOf:Data(repeating:255,count:gap),at:image.count-2)
        }
        guard out.count==count,end(out,start:0,limit:count)==count else {throw EditError.unsafe}
        return out
    }
    static func render(_ replacement:Picture,for old:Picture,capacity:Int?) throws -> Data {
        let w=old.image.width,h=old.image.height
        guard let ctx=CGContext(data:nil,width:w,height:h,bitsPerComponent:8,bytesPerRow:0,space:CGColorSpaceCreateDeviceRGB(),bitmapInfo:old.hasAlpha ? CGImageAlphaInfo.premultipliedLast.rawValue : CGImageAlphaInfo.noneSkipLast.rawValue) else {throw EditError.unsafe}
        if !old.hasAlpha {
            ctx.setFillColor(gray:1,alpha:1)
            ctx.fill(CGRect(x:0,y:0,width:w,height:h))
        }
        let sw=CGFloat(replacement.image.width),sh=CGFloat(replacement.image.height)
        let scale=max(CGFloat(w)/sw,CGFloat(h)/sh)
        ctx.interpolationQuality = .high
        ctx.draw(replacement.image,in:CGRect(x:(CGFloat(w)-sw*scale)/2,y:(CGFloat(h)-sh*scale)/2,width:sw*scale,height:sh*scale))
        guard let rendered=ctx.makeImage() else {throw EditError.unsafe}
        for quality in old.type==UTType.jpeg.identifier ? [0.96,0.86,0.74,0.6,0.45] : [1.0] {
            let encoded=NSMutableData()
            guard let dest=CGImageDestinationCreateWithData(encoded,old.type as CFString,1,nil) else {throw EditError.invalid}
            CGImageDestinationAddImage(dest,rendered,[kCGImageDestinationLossyCompressionQuality:quality] as CFDictionary)
            guard CGImageDestinationFinalize(dest) else {throw EditError.invalid}
            var result=encoded as Data
            if let capacity {
                guard let exact=try? padded(result,count:capacity) else {continue}
                result=exact
            }
            let verify=try Picture(data:result)
            guard verify.type==old.type,verify.image.width==w,verify.image.height==h,verify.hasAlpha==old.hasAlpha else {throw EditError.unsafe}
            return result
        }
        throw EditError.capacity
    }
}
