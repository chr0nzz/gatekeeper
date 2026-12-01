import ImageIO
import UIKit
import WebKit

@MainActor
final class Images {
    static let shared = Images()
    private let cache = NSCache<NSURL, UIImage>()
    private var running: [URL: Task<UIImage?, Never>] = [:]

    func load(_ url: URL) async -> UIImage? {
        if let hit = cache.object(forKey: url as NSURL) { return hit }
        if let task = running[url] { return await task.value }
        let task = Task { await fetch(url) }
        running[url] = task
        let image = await task.value
        running[url] = nil
        if let image { cache.setObject(image, forKey: url as NSURL) }
        return image
    }

    private func fetch(_ url: URL) async -> UIImage? {
        guard let (data, response) = try? await URLSession.shared.data(from: url),
              (response as? HTTPURLResponse)?.statusCode == 200, data.count < 2_000_000 else { return nil }
        if String(decoding: data.prefix(1000), as: UTF8.self).contains("<svg") { return await SvgPainter.shared.paint(data) }
        return thumbnail(data)
    }
}

/// Decodes at most 216 pixels a side, whatever size the file claims to be.
func thumbnail(_ data: Data) -> UIImage? {
    let options = [kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 216] as CFDictionary
    guard let source = CGImageSourceCreateWithData(data as CFData, nil),
          let size = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
          let w = size[kCGImagePropertyPixelWidth] as? Int, let h = size[kCGImagePropertyPixelHeight] as? Int, w <= 4096, h <= 4096,
          let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options) else { return nil }
    return UIImage(cgImage: image)
}

/// Draws an SVG as a bitmap. It is loaded as an image, so nothing in it can run or reach the network.
@MainActor
final class SvgPainter {
    static let shared = SvgPainter()
    private var queue: Task<UIImage?, Never>?

    func paint(_ svg: Data) async -> UIImage? {
        let before = queue
        let task = Task { () -> UIImage? in
            _ = await before?.value
            return await SvgJob().run(svg)
        }
        queue = task
        return await task.value
    }
}

/// One drawing in its own web view, given up after 5 seconds.
@MainActor
private final class SvgJob: NSObject, WKNavigationDelegate {
    private var view: WKWebView?
    private var done: CheckedContinuation<UIImage?, Never>?

    func run(_ svg: Data) async -> UIImage? {
        let config = WKWebViewConfiguration()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        config.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: CGRect(x: 0, y: 0, width: 144, height: 144), configuration: config)
        view.isOpaque = false
        view.backgroundColor = .clear
        view.scrollView.backgroundColor = .clear
        view.scrollView.contentInsetAdjustmentBehavior = .never
        view.navigationDelegate = self
        self.view = view
        let page = """
        <!doctype html><meta name="viewport" content="width=144"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
        <style>html,body{margin:0;background:transparent}img{display:block;width:144px;height:144px;object-fit:contain}</style>
        <img src="data:image/svg+xml;base64,\(svg.base64EncodedString())">
        """
        let timeout = Task {
            try? await Task.sleep(for: .seconds(5))
            if !Task.isCancelled { finish(nil) }
        }
        let image = await withCheckedContinuation { continuation in
            done = continuation
            view.loadHTMLString(page, baseURL: nil)
        }
        timeout.cancel()
        return image
    }

    private func finish(_ image: UIImage?) {
        done?.resume(returning: image)
        done = nil
        view?.stopLoading()
        view?.navigationDelegate = nil
        view = nil
    }

    func webView(_ view: WKWebView, didFinish _: WKNavigation!) {
        let config = WKSnapshotConfiguration()
        config.rect = CGRect(x: 0, y: 0, width: 144, height: 144)
        config.snapshotWidth = 144
        Task { finish(try? await view.takeSnapshot(configuration: config)) }
    }

    func webView(_: WKWebView, didFail _: WKNavigation!, withError _: any Error) { finish(nil) }
    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError _: any Error) { finish(nil) }
    func webViewWebContentProcessDidTerminate(_: WKWebView) { finish(nil) }

    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        action.request.url?.absoluteString == "about:blank" ? .allow : .cancel
    }
}
