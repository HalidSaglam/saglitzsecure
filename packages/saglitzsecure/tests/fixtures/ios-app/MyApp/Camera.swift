import AVFoundation

func startCapture() {
    let device = AVCaptureDevice.default(for: .video)
    print(device as Any)
}
