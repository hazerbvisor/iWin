import MetalKit
import SwiftUI

/// One software frame per completed run. The Metal layer scales the fixed-size
/// drawable with the app window. There is no display link or guest GPU access.
struct DisplaySurface: View {
    let pixels: [UInt8]
    @State private var failed = false

    init(pixels: [UInt8]) { self.pixels = pixels }

    var body: some View {
        if failed {
            ContentUnavailableView("Unable to display frame", systemImage: "display.trianglebadge.exclamationmark",
                                   description: Text("Metal could not present the interpreter output."))
                .accessibilityIdentifier("run.frame.error")
        } else {
            MetalFrame(pixels: pixels) { failed = true }
        }
    }
}

private struct MetalFrame: UIViewRepresentable {
    let pixels: [UInt8]
    let onFailure: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> MTKView {
        let view = MTKView(frame: .zero, device: MTLCreateSystemDefaultDevice())
        view.isPaused = true
        view.enableSetNeedsDisplay = true
        view.autoResizeDrawable = false
        view.drawableSize = CGSize(width: Interpreter.width, height: Interpreter.height)
        view.colorPixelFormat = .bgra8Unorm
        view.framebufferOnly = false
        view.layer.magnificationFilter = .nearest
        view.delegate = context.coordinator
        context.coordinator.queue = view.device?.makeCommandQueue()
        return view
    }

    func updateUIView(_ view: MTKView, context: Context) {
        let renderer = context.coordinator
        renderer.onFailure = onFailure
        guard let device = view.device, renderer.queue != nil else {
            DispatchQueue.main.async { onFailure() }
            return
        }
        renderer.buffer = pixels.withUnsafeBytes { bytes -> MTLBuffer? in
            guard let data = bytes.baseAddress else { return nil }
            return device.makeBuffer(bytes: data, length: bytes.count, options: .storageModeShared)
        }
        view.setNeedsDisplay()
    }

    final class Coordinator: NSObject, MTKViewDelegate {
        var queue: MTLCommandQueue?
        var buffer: MTLBuffer?
        var onFailure: (() -> Void)?

        func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

        func draw(in view: MTKView) {
            guard view.window != nil, let drawable = view.currentDrawable else { return }
            let width = Interpreter.width
            let height = Interpreter.height
            guard drawable.texture.width == width, drawable.texture.height == height,
                  let buffer, buffer.length == width * height * 4,
                  let command = queue?.makeCommandBuffer(),
                  let blit = command.makeBlitCommandEncoder() else {
                DispatchQueue.main.async { self.onFailure?() }
                return
            }
            blit.copy(from: buffer, sourceOffset: 0, sourceBytesPerRow: width * 4,
                      sourceBytesPerImage: width * height * 4,
                      sourceSize: MTLSize(width: width, height: height, depth: 1),
                      to: drawable.texture, destinationSlice: 0, destinationLevel: 0,
                      destinationOrigin: MTLOrigin(x: 0, y: 0, z: 0))
            blit.endEncoding()
            command.present(drawable)
            command.addCompletedHandler { [weak self, weak view] finished in
                let success = finished.status == .completed
                DispatchQueue.main.async {
                    guard success else { self?.onFailure?(); return }
                    view?.isAccessibilityElement = true
                    view?.accessibilityTraits = .image
                    view?.accessibilityLabel = "Completed guest frame, 320 by 200 pixels"
                    view?.accessibilityIdentifier = "run.frame"
                }
            }
            command.commit()
        }
    }
}
