import CoreGraphics
import Foundation
import Vision

enum GNOMEField: String, Sendable {
    case accounts, username, password, unknown, ambiguous
}

struct GNOMEObservation: Sendable {
    let field: GNOMEField
    let x: Int
    let y: Int

    static func analyze(_ image: CGImage) -> GNOMEObservation {
        let unknown = GNOMEObservation(field: .unknown, x: 0, y: 0)
        guard (200...4096).contains(image.width), (200...4096).contains(image.height) else { return unknown }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        do {
            try VNImageRequestHandler(cgImage: image).perform([request])
        } catch { return unknown }
        let labels = (request.results ?? []).compactMap { observation -> (String, CGRect)? in
            guard let text = observation.topCandidates(1).first, text.confidence >= 0.8 else { return nil }
            let words = text.string.lowercased().split { !$0.isLetter }.joined()
            return (words, observation.boundingBox)
        }
        let recognizable = labels.filter { label in
            label.1.midX > 0.22 && label.1.midX < 0.78 && label.1.midY > 0.18 && label.1.midY < 0.78
        }
        let accounts = recognizable.filter { $0.0 == "notlisted" }
        let fields = recognizable.filter { $0.0 == "username" || $0.0 == "password" }
        if accounts.count + fields.count > 1 {
            return GNOMEObservation(field: .ambiguous, x: 0, y: 0)
        }
        let match: ((String, CGRect), GNOMEField)?
        if let field = fields.first {
            match = (field, field.0 == "username" ? .username : .password)
        } else {
            match = accounts.first.map { ($0, GNOMEField.accounts) }
        }
        guard let (row, field) = match else { return unknown }
        let x = Int(row.1.midX * CGFloat(image.width))
        let y = Int((1 - row.1.midY) * CGFloat(image.height))
        guard x >= 0, y >= 0, x < image.width, y < image.height else { return unknown }
        return GNOMEObservation(field: field, x: x, y: y)
    }
}

struct GNOMESignIn {
    enum Stage { case waiting, accounts, username, password, submitted }

    let id = UUID()
    let deadline = Date.now.addingTimeInterval(22)
    let initialHandover: Int
    var stage = Stage.waiting
    var generation: Int?
    var confirming: GNOMEField?
    var reading = false
}
