@testable import GateKeeper
import Testing
import UIKit

@MainActor
@Suite struct SvgTests {
    private func pixel(_ image: UIImage, _ x: CGFloat, _ y: CGFloat) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 4)
        let context = CGContext(data: &bytes, width: 1, height: 1, bitsPerComponent: 8, bytesPerRow: 4, space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        let cg = image.cgImage!
        let w = CGFloat(cg.width), h = CGFloat(cg.height)
        context.draw(cg, in: CGRect(x: -x * w, y: -(1 - y) * h + 1, width: w, height: h))
        return bytes
    }

    @Test func drawsAndKeepsTransparency() async throws {
        let svg = #"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect x="0" y="0" width="5" height="10" fill="red"/></svg>"#
        let image = try #require(await SvgPainter.shared.paint(Data(svg.utf8)))
        let left = pixel(image, 0.25, 0.5), right = pixel(image, 0.75, 0.5)
        #expect(left[0] > 220 && left[1] < 60 && left[3] > 250, "\(left)")
        #expect(right[3] == 0, "\(right)")
    }

    @Test func hugeBitmapsAreRefused() {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let png = { (w: Int) in UIGraphicsImageRenderer(size: CGSize(width: w, height: 4), format: format).pngData { _ in } }
        #expect(thumbnail(png(4097)) == nil)
        #expect(thumbnail(png(300)) != nil)
    }

    @Test func scriptsDoNotRunAndQueueWorks() async {
        let script = #"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect id="r" width="10" height="10" fill="lime"/><script>document.getElementById('r').setAttribute('fill','red')</script></svg>"#
        async let a = SvgPainter.shared.paint(Data(script.utf8))
        async let b = SvgPainter.shared.paint(Data(script.utf8))
        for image in await [a, b] {
            let p = image.map { pixel($0, 0.5, 0.5) } ?? []
            #expect(p.count == 4 && p[1] > 200 && p[0] < 130, "\(p)")
        }
    }
}
