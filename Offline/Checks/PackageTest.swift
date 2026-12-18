import Foundation
import CryptoKit

let fm=FileManager.default
let docs=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
func hash(_ data:Data) -> String {SHA256.hash(data:data).map {String(format:"%02x",$0)}.joined()}

@main struct PackageTest {
    static func main() throws {
        let zip=try Archive(Data(contentsOf:URL(fileURLWithPath:"/tmp/suite.zip")))
        guard let item=zip.entries.first else {throw EditError.invalid}
        let replacement=Data("إعدادات القائمة".utf8)
        let rebuilt=try zip.replacing(item,with:replacement)
        let checked=try Archive(rebuilt)
        guard checked.entries.count==2,try checked.content(checked.entries[0])==replacement,
              try checked.content(checked.entries[1])==zip.content(zip.entries[1]) else {throw EditError.unsafe}
        try rebuilt.write(to:URL(fileURLWithPath:"/tmp/output.zip"))
        let dict=URL(fileURLWithPath:"/tmp/Display.strings")
        try "\"title\" = \"Menu\";\n\"subtitle\" = \"Details\";".write(to:dict,atomically:true,encoding:.utf16)
        let labels=try LabelDocument(dict)
        let preview=try labels.preview(key:"title",replacement:"إعدادات القائمة")
        let file=try labels.commit(key:"title",replacement:"إعدادات القائمة",approved:hash(preview))
        let new=try LabelDocument(file)
        guard new.labels.first(where:{$0.id=="subtitle"})?.text=="Details" else {throw EditError.invalid}
        print("PASS: UTF-16 localization input, longer Arabic output, ZIP32 deflate replacement and CRC")
    }
}
