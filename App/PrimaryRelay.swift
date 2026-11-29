import Foundation
import Observation

@MainActor @Observable
final class PrimaryRelay {
    let origin = UUID()

    enum State: Equatable { case idle, connecting, approvalNeeded, approving, ready, failed }
    private(set) var state = State.idle
    private(set) var message: String?

    struct Access: Equatable {
        var send = false
        var receive = false
        var revision: UInt64 = 0
    }

    private struct Frame: Decodable {
        let type: String
        var `protocol`: Int?, publisher: String?, maxOfferBytes: Int?
        var prepareCommit: Bool?, confirmBeforeInput: Bool?, observesSelection: Bool?
        var epoch: Int?, id: Int?, ok: Bool?, registered: Bool?, text: String?, initial: Bool?

        enum CodingKeys: String, CodingKey {
            case type, `protocol`, publisher, epoch, id, ok, registered, text, initial
            case maxOfferBytes = "max_offer_bytes", prepareCommit = "prepare_commit"
            case confirmBeforeInput = "confirm_before_input", observesSelection = "observes_selection"
        }
    }

    private enum Stage: String { case prepare, commit, confirm, offer }
    private struct Paste {
        let epoch: Int, id: Int, deadline: ContinuousClock.Instant
        var stage: Stage
        let current: () -> Bool
        let finish: (Bool) -> Void
    }

    @ObservationIgnored private var peer: PrimaryRelayTransport?
    @ObservationIgnored private var generation = UUID()
    @ObservationIgnored private var native: Bool?
    @ObservationIgnored private var observes = false
    @ObservationIgnored private var access = Access()
    @ObservationIgnored private var sentAccess: Access?
    @ObservationIgnored private var lastMode: ContinuousClock.Instant?
    @ObservationIgnored private var deadline: ContinuousClock.Instant?
    @ObservationIgnored private var epoch = 0
    @ObservationIgnored private var sequence = 0
    @ObservationIgnored private var approval: Int?
    @ObservationIgnored private var pending: Paste?
    @ObservationIgnored private var delivery: ((String, Bool) -> Void)?

    func start(_ launch: TerminalLaunch, delivery: @escaping (String, Bool) -> Void) {
        guard state == .idle else { return }
        self.delivery = delivery
        state = .connecting
        deadline = .now + .seconds(15)
        let token = generation
        do {
            peer = try PrimaryRelayTransport(launch, receive: { [weak self] data in
                guard self?.generation == token else { return }
                self?.receive(data)
            }, ended: { [weak self] in
                guard self?.generation == token else { return }
                self?.fail("The Linux selection connection closed. Check the SSH route and desktop, then retry.")
            })
        } catch {
            fail("Could not start the Linux selection connection.")
        }
    }

    func tick(_ newAccess: Access) {
        let now = ContinuousClock.now
        if let deadline, now >= deadline {
            fail("The Linux selection connection timed out. Retry its setup.")
            return
        }
        access = newAccess
        if let pending, now >= pending.deadline || !pending.current() { abortPaste() }
        guard let native else { return }
        let changed = sentAccess != access
        if changed {
            let changingApproval = approval != nil
            abortPaste()
            guard state != .failed else { return }
            if changingApproval {
                fail("Selection approval was cancelled when the active desktop or source changed.")
                return
            }
            epoch += 1
            sentAccess = access
        } else if let lastMode, lastMode.duration(to: now) < .seconds(1) { return }
        lastMode = now
        if native {
            transmit(["type": "mode", "epoch": epoch, "active": access.send, "observe": access.receive && observes])
        } else {
            transmit(["type": "mode", "epoch": epoch, "send": access.receive, "receive": false, "paste": access.send])
        }
    }

    func authorize() {
        guard state == .approvalNeeded, access.send, sentAccess == access else { return }
        sequence += 1
        approval = sequence
        state = .approving
        message = "Approve this connection on the Linux desktop."
        deadline = .now + .seconds(40)
        transmit(["type": "enroll", "epoch": epoch, "id": sequence])
    }

    func paste(_ text: String, current: @escaping () -> Bool, finish: @escaping (Bool) -> Void) {
        guard let native, state == .ready, access.send, pending == nil, current(),
              !text.isEmpty, text.utf8.count <= WorkspaceSelection.maximumBytes, !text.utf8.contains(0) else {
            message = "Selection paste needs an active, approved Linux connection and at most 128 KiB of text."
            finish(false)
            return
        }
        sequence += 1
        let stage: Stage = native ? .prepare : .offer
        pending = Paste(epoch: epoch, id: sequence, deadline: .now + .seconds(4), stage: stage, current: current, finish: finish)
        message = nil
        transmit(["type": stage.rawValue, "epoch": epoch, "id": sequence, "text": text])
    }

    func stop() {
        reset()
        state = .idle
        message = nil
    }

    func configurationFailed() { fail("The Linux selection route could not be prepared. Check the saved machine settings.") }

    private func receive(_ data: Data) {
        guard let frame = try? JSONDecoder().decode(Frame.self, from: data) else { fail("Invalid Linux selection response."); return }
        switch frame.type {
        case "hello":
            guard native == nil, state == .connecting else { fail("Unexpected Linux selection handshake."); return }
            if frame.protocol == 3, frame.publisher == "native-primary",
               frame.maxOfferBytes == WorkspaceSelection.maximumBytes, frame.prepareCommit == true,
               frame.confirmBeforeInput == true, let observesSelection = frame.observesSelection {
                native = true
                observes = observesSelection
                state = .approvalNeeded
            } else if (try? JSONSerialization.jsonObject(with: data) as? [String: String]) == ["type": "hello"] {
                native = false
                observes = true
                state = .ready
            } else { fail("Unsupported Linux selection handshake."); return }
            deadline = nil
            tick(access)
        case "mode-result":
            guard native == true, frame.ok == true, let registered = frame.registered else { fail("Linux selection permission changed."); return }
            if frame.epoch == epoch, approval == nil, state == .ready, !registered {
                abortPaste()
                if state != .failed { state = .approvalNeeded }
            }
        case "enroll-result":
            guard frame.epoch == epoch, let approval, frame.id == approval, let ok = frame.ok else { return }
            self.approval = nil
            deadline = nil
            state = ok ? .ready : .approvalNeeded
            message = ok ? nil : "The Linux desktop did not approve the connection."
        case "text":
            guard frame.epoch == epoch, access.receive, observes, let text = frame.text, !text.isEmpty,
                  text.utf8.count <= 1024 * 1024, !text.utf8.contains(0) else { return }
            delivery?(text, frame.initial == true)
        case "prepare-result", "commit-result", "confirm-result", "offer-result":
            guard let transaction = pending, frame.epoch == transaction.epoch, frame.id == transaction.id,
                  frame.type == transaction.stage.rawValue + "-result" else { return }
            guard frame.ok == true, access.send, transaction.current(), ContinuousClock.now < transaction.deadline else {
                abortPaste(); return
            }
            switch transaction.stage {
            case .confirm, .offer:
                pending = nil
                transaction.finish(true)
            case .prepare, .commit:
                let next: Stage = transaction.stage == .prepare ? .commit : .confirm
                pending?.stage = next
                transmit(["type": next.rawValue, "epoch": transaction.epoch, "id": transaction.id])
            }
        case "cancel-result": break
        default: fail("Unsupported Linux selection response.")
        }
    }

    private func abortPaste() {
        guard let transaction = pending else { return }
        pending = nil
        if native == true { transmit(["type": "cancel", "epoch": transaction.epoch, "id": transaction.id]) }
        if state != .failed { message = "Selection paste cancelled. Select the text again before retrying." }
        transaction.finish(false)
    }

    private func transmit(_ message: [String: Any]) {
        if peer?.send(message) != true { fail("The Linux selection connection is unavailable.") }
    }

    private func fail(_ message: String) {
        reset()
        state = .failed
        self.message = message
    }

    private func reset() {
        generation = UUID()
        let expired = pending
        pending = nil
        approval = nil
        deadline = nil
        native = nil
        observes = false
        access = Access()
        sentAccess = nil
        lastMode = nil
        epoch = 0
        sequence = 0
        delivery = nil
        peer?.close()
        peer = nil
        expired?.finish(false)
    }
}
