import Foundation
import ImageIO
import CoreGraphics

struct ResourceItem:Identifiable {
    enum Location {
        case whole
        case embedded(Range<Int>)
        case base64(LabelValue,String)
        case link(LabelValue)
    }
    let id=UUID()
    let file:URL
    let entry:Entry?
    let digest:String
    let path:String
    let location:Location
    let thumbnail:CGImage?
    var link:String? {
        if case let .link(label)=location {return label.text}
        return nil
    }
    var detail:String {
        switch location {
        case .whole:return path
        case .embedded(let span):return path+" • 0x"+String(span.lowerBound,radix:16)+" • \(span.count) B"
        case .base64(let label,_):return path+" • Base64 • "+label.id
        case .link(let label):return path+" • "+label.id
        }
    }
    static func valid(_ value:String)->Bool {
        guard !value.contains(where:{$0.isWhitespace}),let c=URLComponents(string:value),
              ["http","https"].contains(c.scheme?.lowercased() ?? ""),c.user==nil,c.password==nil,
              let host=c.host,!host.isEmpty,c.url != nil else {return false}
        return true
    }
    func imageData(_ data:Data) throws -> Data {
        switch location {
        case .whole:return data
        case .embedded(let span):return Data(data[span])
        case .base64(let label,let prefix):
            guard let bytes=Data(base64Encoded:String(label.text.dropFirst(prefix.count))) else {throw EditError.invalid}
            return bytes
        case .link:throw EditError.invalid
        }
    }
}

struct ResourceCatalog {
    let source:URL
    let archive:Archive?
    let framework:URL?
    var items=[ResourceItem]()
    var skipped=0
    var limited=false
    static func enclosingFramework(_ url:URL)->URL? {
        var current=url.deletingLastPathComponent()
        while current.pathComponents.count>1 {
            if current.pathExtension.lowercased()=="framework" {return current}
            current=current.deletingLastPathComponent()
        }
        return nil
    }
    init(_ source:URL,archive:Archive?) throws {
        self.source=source;self.archive=archive
        framework=Self.enclosingFramework(source)
        var budget=256*1024*1024
        func supported(_ path:String)->Bool {
            ["","dylib","png","jpeg","jpg","json","strings","plist","bundle"].contains((path as NSString).pathExtension.lowercased())
        }
        if let archive {
            for entry in archive.entries where supported(entry.name) {
                try Task.checkCancellation()
                if items.count>=1000 || budget<entry.size {limited=true;continue}
                budget-=entry.size
                let file=URL(fileURLWithPath:entry.name)
                do {try inspect(archive.content(entry),file,entry,entry.name)}
                catch {skipped+=1}
            }
        } else {
            let targets=try framework.map {try files($0)} ?? [source]
            for file in targets where file==source || supported(file.path) {
                try Task.checkCancellation()
                let path=framework.map {String(file.path.dropFirst($0.path.count+1))} ?? file.lastPathComponent
                do {
                    let size=try file.resourceValues(forKeys:[.fileSizeKey]).fileSize ?? 0
                    if items.count>=1000 || budget<size {limited=true;continue}
                    budget-=size
                    try inspect(Data(contentsOf:file,options:.mappedIfSafe),file,nil,path)
                } catch {skipped+=1}
            }
        }
    }
    private mutating func inspect(_ data:Data,_ file:URL,_ entry:Entry?,_ path:String) throws {
        let digest=hash(data)
        func item(_ loc:ResourceItem.Location,_ thumb:CGImage?) -> ResourceItem {
            ResourceItem(file:file,entry:entry,digest:digest,path:path,location:loc,thumbnail:thumb)
        }
        func thumbnail(_ bytes:Data)->CGImage? {
            guard let src=CGImageSourceCreateWithData(bytes as CFData,nil),CGImageSourceGetCount(src)==1,
                  let props=CGImageSourceCopyPropertiesAtIndex(src,0,nil) as? [String:Any],
                  let w=props[kCGImagePropertyPixelWidth as String] as? Int,let h=props[kCGImagePropertyPixelHeight as String] as? Int,
                  w>0,h>0,w<=8192,h<=8192,w*h<=16000000 else {return nil}
            return CGImageSourceCreateThumbnailAtIndex(src,0,[kCGImageSourceCreateThumbnailFromImageAlways:true,kCGImageSourceThumbnailMaxPixelSize:112] as CFDictionary)
        }
        if data.starts(with:Embedded.png) || data.starts(with:Embedded.jpg) {
            if let thumb=thumbnail(data) {items.append(item(.whole,thumb))}
            return
        }
        var labels=[LabelValue]()
        if ["json","plist","strings"].contains(file.pathExtension.lowercased()) {
            labels=try LabelDocument(file,data:data).labels
        } else {
            var spans=[Range<Int>]()
            let loops=DeepIndex(data,ordinary:[])
            let window=StringWindow(limit:20000)
            window.resourcesOnly=true
            labels=try LiteralIndex.read(data,window:window,loops:loops) { section in
                if spans.count<1000 {spans+=Embedded.find(data,in:section)}
            }
            if window.more {limited=true}
            labels=loops.rows.filter {ResourceItem.valid($0.text)} + labels
            for span in spans {
                if items.count>=1000 {limited=true;return}
                if let thumb=thumbnail(Data(data[span])) {items.append(item(.embedded(span),thumb))}
            }
        }
        for label in labels {
            if items.count>=1000 {limited=true;return}
            let text=label.text
            if text.prefix(8).lowercased().hasPrefix("http"),ResourceItem.valid(text) {
                items.append(item(.link(label),nil));continue
            }
            let prefixes=["data:image/png;base64,","data:image/jpeg;base64,"]
            let prefix=prefixes.first(where:{text.hasPrefix($0)}) ?? ""
            guard !prefix.isEmpty || text.hasPrefix("iVBORw0KGgo") || text.hasPrefix("/9j/"),
                  let raw=Data(base64Encoded:String(text.dropFirst(prefix.count))),
                  raw.starts(with:Embedded.png) || raw.starts(with:Embedded.jpg),
                  let thumb=thumbnail(raw) else {continue}
            items.append(item(.base64(label,prefix),thumb))
        }
    }
    func read(_ item:ResourceItem) throws -> Data {
        let data:Data
        if let entry=item.entry,let archive {data=try archive.content(entry)}
        else {data=try Data(contentsOf:item.file,options:.mappedIfSafe)}
        guard hash(data)==item.digest else {throw EditError.changed}
        return data
    }
    func prepare(_ item:ResourceItem,link:String,picture:Picture?) throws -> Data {
        let data=try read(item)
        if case .link(let label)=item.location {
            guard label.editable else {throw EditError.unsafe}
            guard ResourceItem.valid(link) else {throw EditError.invalid}
            if let slot=label.evidence?.loop {return try slot.replace(data,old:label.text,new:link)}
            return try LabelDocument(item.file,data:data,focus:label.literal?.start).preview(key:label.id,replacement:link)
        }
        guard let picture else {throw EditError.invalid}
        let original=try Picture(data:item.imageData(data))
        switch item.location {
        case .whole:return try Embedded.render(picture,for:original,capacity:nil)
        case .base64(let label,let prefix):
            let encoded=try Embedded.render(picture,for:original,capacity:nil)
            let text=prefix+encoded.base64EncodedString()
            return try LabelDocument(item.file,data:data,focus:label.literal?.start).preview(key:label.id,replacement:text)
        case .embedded(let span):
            let encoded=try Embedded.render(picture,for:original,capacity:span.count)
            var output=data
            output.replaceSubrange(span,with:encoded)
            var valid=false
            _=try LiteralIndex.read(output,window:StringWindow(limit:0)) {section in
                if section.contains(span.lowerBound),span.upperBound<=section.upperBound,
                   Embedded.end(output,start:span.lowerBound,limit:span.upperBound)==span.upperBound {valid=true}
            }
            guard valid,output.count==data.count else {throw EditError.unsafe}
            return output
        case .link:throw EditError.invalid
        }
    }
    func save(_ item:ResourceItem,preview:Data) throws -> URL {
        let old=try read(item)
        guard old != preview else {throw EditError.invalid}
        let dir=docs.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at:dir,withIntermediateDirectories:true)
        do {
            let output:Data,target:URL,active:URL
            if let archive,let entry=item.entry {
                guard try hash(Data(contentsOf:source,options:.mappedIfSafe))==hash(archive.bytes) else {throw EditError.changed}
                output=try archive.replacing(entry,with:preview)
                target=dir.appendingPathComponent(source.lastPathComponent)
                active=target
            } else if let framework {
                let bundle=dir.appendingPathComponent(framework.lastPathComponent)
                try fm.copyItem(at:framework,to:bundle)
                target=bundle.appendingPathComponent(item.path)
                guard target.resolvingSymlinksInPath().path.hasPrefix(bundle.resolvingSymlinksInPath().path+"/"),
                      try hash(Data(contentsOf:target))==item.digest else {throw EditError.changed}
                active=bundle.appendingPathComponent(String(source.path.dropFirst(framework.path.count+1)))
                output=preview
            } else {
                target=dir.appendingPathComponent(source.lastPathComponent)
                active=target;output=preview
            }
            try output.write(to:target,options:.atomic)
            if archive==nil,let mode=try fm.attributesOfItem(atPath:item.file.path)[.posixPermissions] as? NSNumber {
                try fm.setAttributes([.posixPermissions:mode.intValue & 0o777],ofItemAtPath:target.path)
            }
            guard try hash(Data(contentsOf:target,options:.mappedIfSafe))==hash(output) else {throw EditError.unsafe}
            return active
        } catch {try? fm.removeItem(at:dir);throw error}
    }
}
