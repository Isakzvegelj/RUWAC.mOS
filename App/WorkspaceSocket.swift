import Darwin
import Dispatch
import Foundation

/// The desktop protocol shares the engine's private directory and frame format.
final class WorkspaceSocket: @unchecked Sendable {
    static let frameLimit = 1_048_576
    static let peerLimit = 8

    typealias Handler = @MainActor @Sendable (Data, ContinuousClock.Instant) -> Data?
    private let listener: DispatchSourceRead
    private let queue = DispatchQueue(label: "ruwac.workspace.listener")
    private let slots = DispatchSemaphore(value: peerLimit)
    private let path: String
    private let lock: Int32

    init(directory: URL, engineSocketName: String = "control.sock", handler: @escaping Handler) throws {
        guard !engineSocketName.isEmpty, !engineSocketName.contains("/"),
              engineSocketName != ".", engineSocketName != ".." else { throw POSIXError(.EINVAL) }
        path = directory.appending(path: engineSocketName).deletingPathExtension().appendingPathExtension("gui.sock").path
        var directoryInfo = stat()
        guard lstat(directory.path, &directoryInfo) == 0, directoryInfo.st_mode & S_IFMT == S_IFDIR,
              directoryInfo.st_uid == geteuid(), directoryInfo.st_mode & 0o777 == 0o700 else {
            throw POSIXError(.EACCES)
        }
        lock = open(path + ".lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
        guard lock >= 0 else { throw POSIXError(.EACCES) }
        var lockInfo = stat()
        guard fstat(lock, &lockInfo) == 0, lockInfo.st_mode & S_IFMT == S_IFREG,
              lockInfo.st_uid == geteuid(), lockInfo.st_mode & 0o777 == 0o600, lockInfo.st_nlink == 1,
              flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(lock)
            throw POSIXError(.EADDRINUSE)
        }
        do {
            let fd = try Self.bindListener(path)
            listener = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            listener.setCancelHandler { Darwin.close(fd) }
            listener.setEventHandler { [weak self] in self?.accept(fd, handler: handler) }
            listener.resume()
        } catch {
            Darwin.close(lock)
            throw error
        }
    }

    deinit {
        listener.cancel()
        unlink(path)
        Darwin.close(lock)
    }

    private static func bindListener(_ path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        var bound = false
        do {
            var address = sockaddr_un()
            let cPath = Array(path.utf8CString)
            let offset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)!
            guard cPath.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
            address.sun_family = sa_family_t(AF_UNIX)
            address.sun_len = UInt8(offset + cPath.count)
            withUnsafeMutableBytes(of: &address.sun_path) { destination in
                cPath.withUnsafeBytes { destination.copyBytes(from: $0) }
            }
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
                throw POSIXError(.EIO)
            }
            func withAddress<T>(_ work: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
                let length = socklen_t(address.sun_len)
                return withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { work($0, length) }
                }
            }
            var existing = stat()
            if lstat(path, &existing) == 0 {
                guard existing.st_mode & S_IFMT == S_IFSOCK, existing.st_uid == geteuid(),
                      existing.st_mode & 0o777 == 0o600 else { throw POSIXError(.EACCES) }
                let result = withAddress { connect(fd, $0, $1) }
                guard result < 0, errno == ECONNREFUSED, unlink(path) == 0 else { throw POSIXError(.EADDRINUSE) }
            } else if errno != ENOENT {
                throw POSIXError(.EACCES)
            }
            guard withAddress({ Darwin.bind(fd, $0, $1) }) == 0 else { throw POSIXError(.EADDRINUSE) }
            bound = true
            guard chmod(path, 0o600) == 0, listen(fd, Int32(peerLimit)) == 0 else { throw POSIXError(.EIO) }
            return fd
        } catch {
            if bound { unlink(path) }
            Darwin.close(fd)
            throw error
        }
    }

    private func accept(_ fd: Int32, handler: @escaping Handler) {
        for _ in 0..<Self.peerLimit {
            let client = Darwin.accept(fd, nil, nil)
            guard client >= 0 else { return }
            guard slots.wait(timeout: .now()) == .success else {
                Darwin.close(client)
                continue
            }
            let slots = slots
            DispatchQueue.global(qos: .utility).async {
                defer { Darwin.close(client); slots.signal() }
                var uid: uid_t = 0
                var gid: gid_t = 0
                var timeout = timeval(tv_sec: 0, tv_usec: 250_000)
                var silent: Int32 = 1
                let timeoutSize = socklen_t(MemoryLayout.size(ofValue: timeout))
                guard getpeereid(client, &uid, &gid) == 0, uid == geteuid(),
                      fcntl(client, F_SETFD, FD_CLOEXEC) == 0, fcntl(client, F_SETFL, 0) == 0,
                      setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, timeoutSize) == 0,
                      setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, timeoutSize) == 0,
                      setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &silent, socklen_t(MemoryLayout<Int32>.size)) == 0 else { return }
                let deadline = ContinuousClock.now + .seconds(2)
                guard let header = Self.read(client, count: 4, until: deadline) else { return }
                let count = header.reduce(0) { ($0 << 8) | Int($1) }
                guard (1...Self.frameLimit).contains(count), let request = Self.read(client, count: count, until: deadline) else { return }
                // The descriptor remains owned by the worker while the actor processes the request.
                let reply = Reply()
                Task { @MainActor in
                    defer { reply.ready.signal() }
                    guard ContinuousClock.now < deadline else { return }
                    reply.bytes = handler(request, deadline)
                }
                guard reply.ready.wait(timeout: .now() + max(0, Self.remaining(deadline))) == .success,
                      let response = reply.bytes, (1...Self.frameLimit).contains(response.count) else { return }
                var size = UInt32(response.count).bigEndian
                let prefix = withUnsafeBytes(of: &size) { Data($0) }
                if Self.write(client, data: prefix, until: deadline) {
                    _ = Self.write(client, data: response, until: deadline)
                }
            }
        }
    }

    private final class Reply: @unchecked Sendable {
        let ready = DispatchSemaphore(value: 0)
        // The only read follows a successful semaphore wait and its only writer signals once.
        var bytes: Data?
    }

    private static func remaining(_ deadline: ContinuousClock.Instant) -> Double {
        let interval = ContinuousClock.now.duration(to: deadline).components
        return Double(interval.seconds) + Double(interval.attoseconds) / 1e18
    }

    private static func read(_ fd: Int32, count: Int, until deadline: ContinuousClock.Instant) -> Data? {
        var data = Data(count: count)
        let complete: Bool = data.withUnsafeMutableBytes { storage in
            guard let base = storage.baseAddress else { return false }
            var offset = 0
            while offset < count && ContinuousClock.now < deadline {
                let received = Darwin.read(fd, base + offset, count - offset)
                if received > 0 { offset += received; continue }
                if received < 0 && [EINTR, EAGAIN, EWOULDBLOCK].contains(errno) { continue }
                return false
            }
            return offset == count
        }
        return complete ? data : nil
    }

    private static func write(_ fd: Int32, data: Data, until deadline: ContinuousClock.Instant) -> Bool {
        data.withUnsafeBytes { storage in
            guard let base = storage.baseAddress else { return false }
            var offset = 0
            while offset < storage.count && ContinuousClock.now < deadline {
                let sent = Darwin.write(fd, base + offset, storage.count - offset)
                if sent > 0 { offset += sent; continue }
                if sent < 0 && [EINTR, EAGAIN, EWOULDBLOCK].contains(errno) { continue }
                return false
            }
            return offset == storage.count
        }
    }
}
