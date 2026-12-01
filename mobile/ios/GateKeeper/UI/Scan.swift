@preconcurrency import AVFoundation
import SwiftUI

struct ScanPage: View {
    let model: AppModel
    @Environment(\.openURL) private var openURL
    @State private var status = AVCaptureDevice.authorizationStatus(for: .video)

    private let camera = AVCaptureDevice.default(for: .video) != nil

    private var text: String {
        if !model.scanError.isEmpty { return model.scanError }
        if !camera { return model.demo ? "In the demo you can use a sample code." : "This device has no camera." }
        if status != .authorized { return "Allow the camera to scan a code." }
        if model.demo { return "In the demo you can use a sample code." }
        return model.signedIn ? "It is on the other screen, under Phone QR." : "On the web, open Devices and choose Add a phone."
    }

    private var words: some View {
        VStack(spacing: 8) {
            Txt(model.signedIn ? "Scan the code" : "Scan to sign in", size: 32, weight: 800, ink: .custom(.white), align: .center, spacing: -0.035)
            Txt(text, size: 16.5, ink: .custom(model.scanError.isEmpty ? .hex(0xC4DCD7) : Palette.night.warn), align: .center)
        }
    }

    private var buttons: some View {
        VStack(spacing: 12) {
            if camera, status == .denied {
                GateButton("Allow the camera") { if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) } }
            }
            if model.demo { GateButton("Use a sample code", action: model.sampleCode) }
            GateButton("Cancel", .ghost, action: model.stopScan)
        }
        .frame(maxWidth: 410)
    }

    var body: some View {
        GeometryReader { geo in
            let strip = SideStrip(geo)
            let full = geo.size.width + (strip?.width ?? 0)
            let fold = strip != nil && full >= 800
            let short = geo.size.height < 500 || fold
            let side = min(geo.size.width * 0.66, geo.size.height * (short ? 0.75 : 0.42), 320)
            let finder = Ring(half: 230, corner: 130)
                .stroke(Palette.night.accent, style: StrokeStyle(lineWidth: side * 0.04, dash: [side * 0.073 * 1.2, side * 0.073 * 0.8]))
                .frame(width: side, height: side).accessibilityHidden(true)
            Group {
                if short {
                    HStack(spacing: 40) {
                        finder.frame(maxWidth: fold ? .infinity : nil)
                        VStack(spacing: 16) {
                            words
                            buttons
                        }
                        .frame(maxWidth: 360).frame(maxWidth: fold ? .infinity : nil)
                    }
                } else {
                    VStack {
                        words.frame(maxWidth: strip == nil ? nil : full - 2 * (strip?.width ?? 0)).padding(.top, 30)
                        Spacer()
                        finder
                        Spacer()
                        buttons
                    }
                }
            }
            .padding(24).frame(width: full, height: geo.size.height)
            .offset(x: strip?.trailing == false ? -(strip?.width ?? 0) : 0)
        }
        .background {
            ZStack {
                RadialGradient(colors: [.hex(0x37474B), .hex(0x11181A)], center: .center, startRadius: 0, endRadius: 600)
                if camera, status == .authorized { CameraView(found: model.scanned) }
                Color.black.opacity(0.4)
            }
            .ignoresSafeArea()
        }
        .environment(\.palette, .night).environment(\.colorScheme, .dark)
        .task {
            if camera, status == .notDetermined {
                _ = await AVCaptureDevice.requestAccess(for: .video)
                status = AVCaptureDevice.authorizationStatus(for: .video)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            status = AVCaptureDevice.authorizationStatus(for: .video)
        }
    }
}

private struct CameraView: UIViewRepresentable {
    let found: @MainActor (String) -> Void

    func makeUIView(context _: Context) -> CameraPreview { CameraPreview(found: found) }
    func updateUIView(_: CameraPreview, context _: Context) {}
    static func dismantleUIView(_ view: CameraPreview, coordinator _: ()) { view.stop() }
}

private final class CameraPreview: UIView, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "dev.xyzlab.gatekeeper.camera")
    private let found: @MainActor (String) -> Void
    private var rotation: AVCaptureDevice.RotationCoordinator?
    private var watch: NSKeyValueObservation?

    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    private var preview: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }

    init(found: @escaping @MainActor (String) -> Void) {
        self.found = found
        super.init(frame: .zero)
        preview.videoGravity = .resizeAspectFill
        preview.session = session
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back) ?? AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        if output.availableMetadataObjectTypes.contains(.qr) { output.metadataObjectTypes = [.qr] }
        let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: preview)
        rotation = coordinator
        watch = coordinator.observe(\.videoRotationAngleForHorizonLevelPreview, options: [.initial, .new]) { [weak self] _, change in
            guard let angle = change.newValue else { return }
            Task { @MainActor in
                guard let connection = self?.preview.connection, connection.isVideoRotationAngleSupported(angle) else { return }
                connection.videoRotationAngle = angle
            }
        }
        let session = session
        queue.async { session.startRunning() }
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) { nil }

    func stop() {
        watch = nil
        let session = session
        queue.async { session.stopRunning() }
    }

    nonisolated func metadataOutput(_: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from _: AVCaptureConnection) {
        guard let text = objects.lazy.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first else { return }
        MainActor.assumeIsolated { found(text) }
    }
}
