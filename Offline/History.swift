import Foundation

// Relative paths survive iOS container relocation. Resolve again and verify bytes on restore.
struct VersionHistory:Codable {
    struct Item:Codable {
        let path:String
        let digest:String
        let date:Date
    }
    let items:[Item]
    let selected:Int
    static var record:URL {fm.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("latest.json")}
    static func store(_ versions:[URL],_ index:Int) throws {
        guard versions.indices.contains(index) else {throw EditError.invalid}
        let base=docs.resolvingSymlinksInPath().path+"/"
        let old=try? JSONDecoder().decode(Self.self,from:Data(contentsOf:record))
        let kept=Dictionary((old?.items ?? []).map {($0.path,$0)},uniquingKeysWith:{a,_ in a})
        let list=try versions.map { url -> Item in
            let path=url.resolvingSymlinksInPath().path
            guard path.hasPrefix(base) else {throw EditError.unsafe}
            let relative=String(path.dropFirst(base.count))
            if let item=kept[relative] {return item}
            return Item(path:relative,digest:try hash(Data(contentsOf:url,options:.mappedIfSafe)),date:Date())
        }
        try fm.createDirectory(at:record.deletingLastPathComponent(),withIntermediateDirectories:true)
        try JSONEncoder().encode(Self(items:list,selected:index)).write(to:record,options:[.atomic,.completeFileProtection])
    }
    static func load() throws -> ([URL],Int) {
        let history=try JSONDecoder().decode(Self.self,from:Data(contentsOf:record))
        guard history.items.indices.contains(history.selected) else {throw EditError.invalid}
        let base=docs.resolvingSymlinksInPath().path+"/"
        let urls=try history.items.map { item -> URL in
            let url=docs.appendingPathComponent(item.path)
            guard url.resolvingSymlinksInPath().path.hasPrefix(base),
                  try hash(Data(contentsOf:url,options:.mappedIfSafe))==item.digest else {throw EditError.changed}
            return url
        }
        return (urls,history.selected)
    }
}
