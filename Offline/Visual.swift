import SwiftUI
import ImageIO

struct Thumbnail:View {
    let url:URL
    @State var image:CGImage?
    var body:some View {
        Group {
            if let image {Image(decorative:image,scale:1).resizable().scaledToFit()}
            else {Image(systemName:"photo")}
        }.frame(width:54,height:54)
        .task(id:url) {
            image=await Task.detached {
                guard let src=CGImageSourceCreateWithURL(url as CFURL,nil) else {return nil as CGImage?}
                return CGImageSourceCreateThumbnailAtIndex(src,0,[kCGImageSourceCreateThumbnailFromImageAlways:true,kCGImageSourceThumbnailMaxPixelSize:140] as CFDictionary)
            }.value
        }
    }
}

struct VisualSearch:View {
    let pic:Picture
    let items:[URL]
    let ar:Bool
    let choose:(URL)->Void
    @State private var selection=CGRect.zero
    @State private var scores=[URL:Float]()
    @State private var task:Task<Void,Never>?
    @State private var busy=false
    @State private var message=""
    @Environment(\.dismiss) var dismiss
    func l(_ en:String,_ arabic:String)->String {ar ? arabic : en}
    var body:some View {
        ScrollView {
            VStack(alignment:.leading,spacing:14) {
                Text(l("Drag over the logo or icon. Choose the matching imported image before replacing it.","حدد الشعار أو الأيقونة بالسحب ثم اختر الصورة المستوردة المطابقة قبل استبدالها."))
                GeometryReader { geo in
                    let w=geo.size.width,h=geo.size.height
                    ZStack(alignment:.topLeading) {
                        Image(decorative:pic.image,scale:1).resizable()
                        Rectangle().stroke(.purple,lineWidth:3)
                            .frame(width:selection.width*w,height:selection.height*h)
                            .offset(x:selection.minX*w,y:selection.minY*h)
                    }.contentShape(Rectangle())
                    .gesture(DragGesture(minimumDistance:4).onChanged { drag in
                        guard !busy,w>0,h>0 else {return}
                        let p=drag.startLocation,q=drag.location
                        let box=CGRect(x:min(p.x,q.x)/w,y:min(p.y,q.y)/h,width:abs(p.x-q.x)/w,height:abs(p.y-q.y)/h)
                        selection=box.intersection(CGRect(x:0,y:0,width:1,height:1))
                        scores.removeAll()
                    })
                }
                .aspectRatio(CGFloat(pic.image.width)/CGFloat(pic.image.height),contentMode:.fit)
                .frame(maxHeight:420)
                .environment(\.layoutDirection,.leftToRight)
                HStack {
                    Button(l("Match selection","البحث عن تطابق")) {search()}.buttonStyle(.borderedProminent).disabled(busy || selection.isEmpty)
                    if busy {
                        ProgressView()
                        Button(l("Cancel","إلغاء")) {task?.cancel()}
                    }
                }
                Text(message).font(.footnote)
                ForEach(scores.keys.sorted {scores[$0,default:0]<scores[$1,default:0]},id:\.self) { url in
                    Button {
                        choose(url);dismiss()
                    } label:{
                        HStack {
                            Thumbnail(url:url)
                            Text(url.lastPathComponent)
                            Spacer()
                            Text(String(format:"%.3f",scores[url,default:0])).monospacedDigit()
                        }
                    }
                }
            }.padding()
        }
        .navigationTitle(l("Visual search","بحث بصري"))
        .onDisappear {task?.cancel()}
    }
    func search() {
        let rect=selection.applying(CGAffineTransform(scaleX:CGFloat(pic.image.width),y:CGFloat(pic.image.height))).integral
        guard let crop=pic.image.cropping(to:rect) else {return}
        busy=true;message=""
        let worker=Task.detached(priority:.userInitiated) {
            try visualMatches(Picture(crop:crop),candidates:items)
        }
        task=Task {
            defer {busy=false}
            do {
                scores=try await withTaskCancellationHandler(operation:{try await worker.value},onCancel:{worker.cancel()})
                message=scores.isEmpty ? l("No matching files available","لا توجد ملفات") : l("Lower distance is closer. Up to 50 files checked.","المسافة الأصغر تعني تشابهاً أكبر. حتى ٥٠ ملفاً.")
            } catch {message=error.localizedDescription}
        }
    }
}
