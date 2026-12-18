import SwiftUI
import Vision
import ImageIO
import UniformTypeIdentifiers

struct Picture {
    let image: CGImage
    let type: String
    init(crop:CGImage) { image=crop;type=UTType.png.identifier }
    var hasAlpha:Bool { [.first,.last,.premultipliedFirst,.premultipliedLast,.alphaOnly].contains(image.alphaInfo) }
    init(_ url: URL) throws {
        try self.init(source:CGImageSourceCreateWithURL(url as CFURL,nil))
    }
    init(data:Data) throws {
        try self.init(source:CGImageSourceCreateWithData(data as CFData,nil))
    }
    private init(source:CGImageSource?) throws {
        guard let src=source,
              CGImageSourceGetCount(src) == 1,
              let kind = CGImageSourceGetType(src) as String?,
              [UTType.png.identifier,UTType.jpeg.identifier].contains(kind),
              let props = CGImageSourceCopyPropertiesAtIndex(src,0,nil) as? [String:Any],
              let w = props[kCGImagePropertyPixelWidth as String] as? Int,
              let h = props[kCGImagePropertyPixelHeight as String] as? Int,
              w>0,h>0,w<=8192,h<=8192,w*h<=16000000,
              (props[kCGImagePropertyOrientation as String] as? Int ?? 1)==1,
              let decoded = CGImageSourceCreateImageAtIndex(src,0,[kCGImageSourceShouldCacheImmediately:true] as CFDictionary),
              CGImageSourceGetStatusAtIndex(src,0) == .statusComplete
        else {throw CocoaError(.fileReadCorruptFile)}
        image = decoded
        type = kind
    }
    func printVector() throws -> VNFeaturePrintObservation {
        let request = VNGenerateImageFeaturePrintRequest()
        try VNImageRequestHandler(cgImage:image,options:[:]).perform([request])
        guard let vector = request.results?.first as? VNFeaturePrintObservation else {throw CocoaError(.fileReadUnknown)}
        return vector
    }
    func recognize() throws -> String {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.automaticallyDetectsLanguage = true
        try VNImageRequestHandler(cgImage:image,options:[:]).perform([request])
        return (request.results ?? []).compactMap {$0.topCandidates(1).first?.string}.joined(separator:"\n")
    }
    func replacing(_ target: URL) throws -> URL {
        let old = try Picture(target)
        guard old.image.width == image.width,old.image.height == image.height else {throw ImageIssue.size}
        guard old.hasAlpha==hasAlpha else {throw ImageIssue.alpha}
        let dir = docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        let url = dir.appendingPathComponent(target.lastPathComponent)
        do {
            let bytes = NSMutableData()
            guard let dest = CGImageDestinationCreateWithData(bytes,old.type as CFString,1,nil) else {throw CocoaError(.fileWriteUnknown)}
            CGImageDestinationAddImage(dest,image,nil)
            guard CGImageDestinationFinalize(dest) else {throw CocoaError(.fileWriteUnknown)}
            try (bytes as Data).write(to:url,options:.atomic)
            let check = try Picture(url)
            guard check.hasAlpha==old.hasAlpha, check.type == old.type, check.image.width == image.width, check.image.height == image.height,
                  try hash(Data(contentsOf:url)) == hash(bytes as Data) else {throw CocoaError(.fileWriteUnknown)}
            return url
        } catch {try? fm.removeItem(at:dir);throw error}
    }
}
enum ImageIssue: LocalizedError {
    case size,alpha
    var errorDescription: String? {
        switch self {
        case .size:return "Pixel dimensions must match. يجب تطابق أبعاد الصورة"
        case .alpha:return "Alpha channels must match. يجب تطابق قناة الشفافية"
        }
    }
}
func imageTest() throws {
    let dir = fm.temporaryDirectory
    func make(_ name:String,_ color:UIColor) throws -> URL {
        let url = dir.appendingPathComponent(name)
        let bytes = UIGraphicsImageRenderer(size:CGSize(width:80,height:80)).pngData { ctx in
            color.setFill()
            ctx.fill(CGRect(x:0,y:0,width:80,height:80))
            UIColor.black.setFill()
            ctx.fill(CGRect(x:name=="a.png" ? 0 : 50,y:0,width:30,height:80))
        }
        try bytes.write(to:url)
        return url
    }
    let a = try make("a.png",.red), b = try make("b.png",.blue)
    let before = try Data(contentsOf:a)
    let ref = dir.appendingPathComponent("reference.png")
    try before.write(to:ref)
    let scores=try visualMatches(Picture(ref),candidates:[b,a])
    guard let best=scores[a],let other=scores[b],best<other else {throw EditError.ambiguous}
    let output = try Picture(b).replacing(a)
    guard try Data(contentsOf:a)==before,try Data(contentsOf:output) != before else {throw CocoaError(.fileWriteUnknown)}
    try fm.removeItem(at:output.deletingLastPathComponent())
}

extension Picture {
    func differenceHash() throws -> UInt64 {
        var gray=[UInt8](repeating:0,count:72)
        try gray.withUnsafeMutableBytes { raw in
            guard let context=CGContext(data:raw.baseAddress,width:9,height:8,bitsPerComponent:8,bytesPerRow:9,space:CGColorSpaceCreateDeviceGray(),bitmapInfo:CGImageAlphaInfo.none.rawValue) else {throw ImageIssue.size}
            context.interpolationQuality = .high
            context.draw(image,in:CGRect(x:0,y:0,width:9,height:8))
        }
        var value:UInt64=0
        for y in 0..<8 {
            for x in 0..<8 {
                let i=9*y+x
                value = (value<<1) | (gray[i]>gray[i+1] ? 1 : 0)
            }
        }
        return value
    }
}

func visualMatches(_ ref:Picture, candidates:[URL]) throws -> [URL:Float] {
    let signature=try ref.differenceHash()
    let vector=try? ref.printVector()
    var scores=[URL:Float]()
    for url in candidates.prefix(50) {
        try Task.checkCancellation()
        autoreleasepool {
            guard let pic=try? Picture(url),let fingerprint=try? pic.differenceHash() else {return}
            let distance=Float((signature ^ fingerprint).nonzeroBitCount)/64
            var feature:Float=0
            if let vector,let other=try? pic.printVector(),(try? vector.computeDistance(&feature,to:other)) != nil {
                scores[url]=distance+feature/(1+feature)
            } else {scores[url]=distance}
        }
    }
    return scores
}

extension Picture {
    init(imported bytes:Data) throws {
        guard bytes.count<=64*1024*1024,
              let src=CGImageSourceCreateWithData(bytes as CFData,nil),
              CGImageSourceGetCount(src)==1,
              let image=CGImageSourceCreateThumbnailAtIndex(src,0,[
                kCGImageSourceCreateThumbnailFromImageAlways:true,
                kCGImageSourceCreateThumbnailWithTransform:true,
                kCGImageSourceThumbnailMaxPixelSize:4096] as CFDictionary) else {throw EditError.invalid}
        self.init(crop:image)
    }
}
