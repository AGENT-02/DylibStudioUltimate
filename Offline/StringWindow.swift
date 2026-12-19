import Foundation

// A scan visits every literal, but retains only a bounded page. A page cursor is
// a match ordinal, never an unchecked byte offset supplied by the user.
final class StringWindow {
    let query:String
    let skip:Int
    let focus:Int?
    let exact:Set<String>
    let limit:Int
    var matches=0, total=0, kept=0
    var resourcesOnly=false
    var retained=0
    var closed=false
    var more:Bool { matches>skip+kept }
    init(query:String="",skip:Int=0,focus:Int?=nil,exact:Set<String>=[],limit:Int=2048) {
        self.query=query;self.skip=skip;self.focus=focus;self.exact=exact;self.limit=limit
    }
    func accepts(_ literal:Literal,_ text:String)->Bool {
        total+=1
        if resourcesOnly && !text.prefix(8).lowercased().hasPrefix("http") &&
            !text.hasPrefix("data:image/") && !text.hasPrefix("iVBORw0KGgo") && !text.hasPrefix("/9j/") {return false}
        if let focus {return literal.start==focus}
        if !exact.isEmpty && !exact.contains(text) {return false}
        if !query.isEmpty && !text.localizedCaseInsensitiveContains(query) &&
            !literal.id.localizedCaseInsensitiveContains(query) {return false}
        matches+=1
        guard matches>skip,!closed else {return false}
        if kept>=limit || (kept>0 && retained+literal.count>4*1024*1024) {
            closed=true
            return false
        }
        kept+=1;retained+=literal.count
        return true
    }
}

extension LabelDocument {
    func windowed(_ window:StringWindow) throws ->LabelDocument {
        guard paging != nil else {return self}
        var copy=self
        copy.labels=try LiteralIndex.read(bytes,window:window)
        copy.paging=window
        copy.scanNote=nil
        return copy
    }
    func searching(_ query:String="",skip:Int=0,exact:Set<String>=[]) async throws ->LabelDocument {
        guard paging != nil else {return self}
        let task=Task.detached(priority:.userInitiated) {
            try windowed(StringWindow(query:query,skip:skip,exact:exact))
        }
        return try await withTaskCancellationHandler(operation:{try await task.value},onCancel:{task.cancel()})
    }
}

// Large previews are backed by a temporary file instead of an in-memory
// copy of the whole binary. Unlink only after mapping the finished image.
func patchedImage(_ input:Data,_ patches:[(Range<Int>,Data)]) throws ->Data {
    let sorted=patches.sorted {$0.0.lowerBound<$1.0.lowerBound}
    var last=0
    for (range,bytes) in sorted {
        guard range.lowerBound>=last,range.upperBound<=input.count,range.count==bytes.count else {throw EditError.unsafe}
        last=range.upperBound
    }
    if input.count<=32*1024*1024 {
        var result=input
        for (range,bytes) in sorted {result.replaceSubrange(range,with:bytes)}
        return result
    }
    let url=fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    guard fm.createFile(atPath:url.path,contents:nil) else {throw CocoaError(.fileWriteUnknown)}
    defer {try? fm.removeItem(at:url)}
    let file=try FileHandle(forWritingTo:url)
    var position=0
    func copy(to end:Int) throws {
        while position<end {
            try Task.checkCancellation()
            let stop=min(position+1024*1024,end)
            try file.write(contentsOf:input[position..<stop])
            position=stop
        }
    }
    do {
        for (range,bytes) in sorted {
            try copy(to:range.lowerBound)
            try file.write(contentsOf:bytes)
            position=range.upperBound
        }
        try copy(to:input.count)
        try file.close()
    } catch {try? file.close();throw error}
    let output=try Data(contentsOf:url,options:.alwaysMapped)
    guard output.count==input.count else {throw EditError.unsafe}
    return output
}
