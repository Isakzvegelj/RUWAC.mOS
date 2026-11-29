import Foundation

@MainActor
final class WorkspaceEvents {
    enum Kind: String, CaseIterable { case tab, focus, layout, rdp }
    struct Layout: Equatable { let shape: WorkspaceLayout; let owner: UUID }
    struct RDP: Equatable { let phase: String; let frameAvailable: Bool }
    struct Snapshot {
        let tabs: [String: Layout]
        let focus: String?
        let selected: String?
        let active: Bool
        let desktops: [String: RDP]
    }
    private struct Subscription {
        let types: Set<Kind>
        var lastPoll: ContinuousClock.Instant
    }
    private struct Event {
        let cursor: Int
        let kind: Kind
        let data: [String: Any]
    }
    private let instance: String
    private let capture: @MainActor () -> Snapshot?
    private var ring: [Event] = []
    private var sequence = 0
    private var subscriptions: [String: Subscription] = [:]
    private var prior: Snapshot?
    private var observer: Task<Void, Never>?
    private let capacity = 256
    private let timeout = Duration.seconds(60)

    init(instance: String, capture: @escaping @MainActor () -> Snapshot?) {
        self.instance = instance
        self.capture = capture
    }

    deinit { observer?.cancel() }

    func exchange(_ method: String, _ params: [String: Any]) throws -> [String: Any] {
        typealias Failure = WorkspaceAPI.Failure
        let invalid = Failure("INVALID_REQUEST", "Invalid workspace event parameters")
        let now = ContinuousClock.now
        expire(at: now)
        observe()
        if method == "workspace.events.subscribe" {
            guard params.count == 1, let raw = params["types"] as? [String], (1...4).contains(raw.count) else { throw invalid }
            let types = Set(raw.compactMap(Kind.init(rawValue:)))
            guard types.count == raw.count else { throw invalid }
            guard subscriptions.count < 64 else { throw Failure("LIMIT", "Workspace event subscription limit reached") }
            let id = WorkspaceAPI.id("subscription", UUID())
            subscriptions[id] = Subscription(types: types, lastPoll: now)
            watch()
            return ["subscription": id, "instance": instance, "cursor": sequence, "expires_after_idle_seconds": 60,
                    "capacity": capacity, "delivery": "poll", "coalesced_observation_ms": 100]
        }
        guard let id = params["subscription"] as? String, WorkspaceAPI.parse(id, kind: "subscription") != nil else { throw invalid }
        guard var subscription = subscriptions[id] else {
            throw Failure("STALE_SUBSCRIPTION", "Workspace event subscription is missing or expired")
        }
        if method == "workspace.events.unsubscribe" {
            guard params.count == 1 else { throw invalid }
            subscriptions.removeValue(forKey: id)
            return ["unsubscribed": true]
        }
        guard method == "workspace.events.poll", params.count == 3,
              let after = WorkspaceAPI.integer(params["after"]), (0...sequence).contains(after),
              let limit = WorkspaceAPI.integer(params["limit"]), (1...50).contains(limit) else { throw invalid }
        if let oldest = ring.first?.cursor, after < oldest - 1 {
            throw Failure("EVENT_GAP", "Workspace event history expired. Refresh the workspace and resubscribe.")
        }
        subscription.lastPoll = now
        subscriptions[id] = subscription
        var cursor = after
        var matching: [[String: Any]] = []
        for event in ring where event.cursor > after {
            if subscription.types.contains(event.kind) {
                guard matching.count < limit else { break }
                matching.append(["cursor": event.cursor, "instance": instance, "kind": event.kind.rawValue, "data": event.data])
            }
            cursor = event.cursor
        }
        return ["subscription": id, "instance": instance, "events": matching,
                "cursor": cursor, "head": sequence, "more": cursor < sequence]
    }

    private func watch() {
        guard observer == nil else { return }
        observer = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .milliseconds(100)) }
                catch { return }
                guard let self else { return }
                self.expire(at: .now)
                guard !self.subscriptions.isEmpty else { self.observer = nil; return }
                self.observe()
            }
        }
    }

    private func expire(at now: ContinuousClock.Instant) {
        subscriptions = subscriptions.filter { $0.value.lastPoll.duration(to: now) < timeout }
    }

    private func observe() {
        guard let snapshot = capture() else { return }
        let last = prior
        prior = snapshot
        guard let last else { return }
        for id in last.tabs.keys.sorted() where snapshot.tabs[id] == nil {
            emit(.tab, ["id": id, "change": "closed"])
        }
        for id in snapshot.tabs.keys.sorted() {
            if let layout = last.tabs[id] {
                if layout != snapshot.tabs[id] { emit(.layout, ["id": id, "change": "changed"]) }
            } else {
                emit(.tab, ["id": id, "change": "opened"])
            }
        }
        if last.focus != snapshot.focus || last.selected != snapshot.selected || last.active != snapshot.active {
            emit(.focus, ["view": snapshot.focus as Any? ?? NSNull(), "tab": snapshot.selected as Any? ?? NSNull(),
                          "window_active": snapshot.active])
        }
        for (id, view) in snapshot.desktops where last.desktops[id] != view {
            emit(.rdp, ["id": id, "phase": view.phase, "frame_available": view.frameAvailable])
        }
        for id in last.desktops.keys where snapshot.desktops[id] == nil {
            emit(.rdp, ["id": id, "phase": "removed", "frame_available": false])
        }
    }

    private func emit(_ kind: Kind, _ data: [String: Any]) {
        sequence += 1
        ring.append(Event(cursor: sequence, kind: kind, data: data))
        if ring.count > capacity { ring.removeFirst() }
    }
}
