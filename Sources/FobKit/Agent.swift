import CryptoKit
import Foundation
import LocalAuthentication

/// ssh-agent protocol (draft-miller-ssh-agent) — the two messages that matter.
private enum AgentMessage: UInt8 {
    case failure = 5            // SSH_AGENT_FAILURE
    case success = 6            // SSH_AGENT_SUCCESS
    case requestIdentities = 11 // SSH_AGENTC_REQUEST_IDENTITIES
    case identitiesAnswer = 12  // SSH_AGENT_IDENTITIES_ANSWER
    case signRequest = 13       // SSH_AGENTC_SIGN_REQUEST
    case signResponse = 14      // SSH_AGENT_SIGN_RESPONSE
    case extensionRequest = 27  // SSH_AGENTC_EXTENSION
}

/// A single decision or lifecycle moment from the agent, surfaced to any UI that
/// sets `Agent.onEvent`. Every sign/deny/refuse/bind and the initial "listening"
/// flows through here so the menu-bar app can show a live feed.
public struct AgentEvent {
    public enum Kind: String {
        case listening, signed, signedReused, denied, refusedPin, refusedPolicy, refusedNamespace, refusedMalformed, unknownKey, bind, bindRejected
    }
    public let kind: Kind
    public let message: String
    public let key: String?
    public let destination: String?
    public let peer: String?
    public let date: Date

    public init(kind: Kind, message: String, key: String? = nil,
                destination: String? = nil, peer: String? = nil, date: Date = Date()) {
        self.kind = kind
        self.message = message
        self.key = key
        self.destination = destination
        self.peer = peer
        self.date = date
    }
}

/// `@unchecked Sendable`: the accept loop hands each connection to its own worker
/// thread, and `onEvent`/`notify` are invoked from those threads. Shared mutable
/// state (the reuse-authorization cache) is guarded by `authorizationsLock`.
public final class Agent: @unchecked Sendable {
    private let store: KeyStore
    private let audit: AuditLog
    private let lock: AgentLock
    private static let maxMessageSize: UInt32 = 1 << 20
    /// Cap on concurrent client connections. Each ssh session holds one open for its
    /// lifetime, so this is generous for real use while capping a local process that
    /// tries to exhaust threads/FDs. Excess connections are refused, not queued, so
    /// existing sessions are never wedged.
    private static let maxConnections = 256
    private var activeConnections = 0
    private let connectionsLock = NSLock()

    /// Called for every decision/lifecycle event, on an arbitrary thread. A UI that
    /// sets this must hop to the main thread itself. nil by default (headless).
    public var onEvent: ((AgentEvent) -> Void)?

    /// Where user-facing notifications go. Defaults to the osascript notifier so a
    /// bare process still notifies; the app replaces this with native notifications.
    public var notify: (String) -> Void = { Notifier.post($0) }

    /// Touch-reuse window: after a successful touch, the authorized LAContext is
    /// kept (per key) and reused until its deadline. This is the only way to skip
    /// re-prompting — touchIDAuthenticationAllowableReuseDuration measures from
    /// device unlock, not from the previous approval, so it does not help here.
    private var authorizations: [String: (context: LAContext, deadline: Date, destination: Data?)] = [:]
    private let authorizationsLock = NSLock()

    public init(store: KeyStore) {
        self.store = store
        self.audit = AuditLog(directory: store.directory)
        self.lock = AgentLock(directory: store.directory)
    }

    /// Fan a decision out to both the notification sink and the live-feed observer.
    /// `notifyUser: false` records it for the feed only (e.g. binds, "listening").
    private func announce(_ kind: AgentEvent.Kind, _ message: String, key: String? = nil,
                          destination: String? = nil, peer: String? = nil, notifyUser: Bool = true) {
        if notifyUser { notify(message) }
        onEvent?(AgentEvent(kind: kind, message: message, key: key, destination: destination, peer: peer))
    }

    /// Reuse a cached authorization only for the exact destination it was approved
    /// for. Otherwise a touch approved while bound to host A could be silently spent
    /// on host B by another local process during the window. SSH logins only use the
    /// cache when bound to a verified host (`authDecision`); SSHSIG grants are scoped
    /// to their namespace instead.
    private func cachedAuthorization(for keyName: String, destination: Data?) -> LAContext? {
        authorizationsLock.lock()
        defer { authorizationsLock.unlock() }
        guard let entry = authorizations[keyName] else { return nil }
        guard entry.deadline > Date() else {
            entry.context.invalidate()
            authorizations[keyName] = nil
            return nil
        }
        guard entry.destination == destination else { return nil }
        return entry.context
    }

    private func storeAuthorization(_ context: LAContext, for keyName: String,
                                    seconds: Double, destination: Data?) {
        authorizationsLock.lock()
        defer { authorizationsLock.unlock() }
        authorizations[keyName] = (context, Date().addingTimeInterval(seconds), destination)
    }

    private func dropAuthorization(for keyName: String) {
        authorizationsLock.lock()
        defer { authorizationsLock.unlock() }
        authorizations[keyName]?.context.invalidate()
        authorizations[keyName] = nil
    }

    public func run() throws -> Never {
        signal(SIGPIPE, SIG_IGN)
        try lock.acquire() // refuses to start a second agent (throws .alreadyRunning)
        let socketPath = store.socketPath
        unlink(socketPath)

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError.socket(errno) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxPath = MemoryLayout.size(ofValue: addr.sun_path) - 1
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count <= maxPath else { throw AgentError.socketPathTooLong(socketPath) }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            dst.copyBytes(from: pathBytes)
        }

        // Tighten umask so the socket is created 0600 from the start: without this the
        // socket briefly exists at 0666 & ~umask between bind() and chmod(). (~/.fob is
        // 0700 so no other user could reach it anyway — this closes the window too.)
        let previousMask = umask(0o177)
        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        umask(previousMask)
        guard bindResult == 0 else { throw AgentError.bind(errno) }
        chmod(socketPath, 0o600) // belt-and-suspenders
        guard listen(fd, 16) == 0 else { throw AgentError.listen(errno) }

        log("listening on \(socketPath)")
        announce(.listening, "listening on \(socketPath)", notifyUser: false)
        while true {
            let client = accept(fd, nil, nil)
            guard client >= 0 else { continue }
            connectionsLock.lock()
            let atCapacity = activeConnections >= Self.maxConnections
            if !atCapacity { activeConnections += 1 }
            connectionsLock.unlock()
            guard !atCapacity else {
                log("refusing connection: \(Self.maxConnections) already active")
                close(client) // shed load rather than exhaust threads/FDs
                continue
            }
            Thread.detachNewThread { [weak self] in
                self?.serve(client: client)
                close(client)
                guard let self else { return }
                self.connectionsLock.lock()
                self.activeConnections -= 1
                self.connectionsLock.unlock()
            }
        }
    }

    private func serve(client: Int32) {
        let peer = Peer.describe(fd: client)
        var bindings: [SessionBinding] = [] // session-bind state, per connection
        while true {
            guard let header = readExactly(fd: client, count: 4) else { return }
            let length = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard length > 0, length <= Self.maxMessageSize,
                  let payload = readExactly(fd: client, count: Int(length)) else { return }

            let response = handle(payload: Data(payload), peer: peer, bindings: &bindings)
            var framed = SSHWriter()
            framed.writeString(response)
            guard writeAll(fd: client, data: framed.data) else { return }
        }
    }

    private func handle(payload: Data, peer: String, bindings: inout [SessionBinding]) -> Data {
        var reader = SSHReader(payload)
        do {
            let type = try reader.readByte()
            switch AgentMessage(rawValue: type) {
            case .requestIdentities:
                return try listIdentities()
            case .signRequest:
                return try sign(reader: &reader, peer: peer, bindings: bindings)
            case .extensionRequest:
                return try handleExtension(reader: &reader, peer: peer, bindings: &bindings)
            default:
                log("unsupported message type \(type)")
                return Data([AgentMessage.failure.rawValue])
            }
        } catch {
            log("request failed: \(error.localizedDescription)")
            return Data([AgentMessage.failure.rawValue])
        }
    }

    private func handleExtension(reader: inout SSHReader, peer: String, bindings: inout [SessionBinding]) throws -> Data {
        let name = String(decoding: try reader.readString(), as: UTF8.self)
        guard name == "session-bind@openssh.com" else {
            log("unsupported extension '\(name)' from \(peer)")
            return Data([AgentMessage.failure.rawValue])
        }
        guard let binding = SessionBinding.parse(&reader),
              SessionBinding.add(binding, to: &bindings) else {
            log("rejected session-bind from \(peer) (bad signature or already bound)")
            audit.record("bind-rejected", peer: peer)
            announce(.bindRejected, "rejected session-bind from \(peer)", peer: peer, notifyUser: false)
            return Data([AgentMessage.failure.rawValue])
        }
        log("connection from \(peer) bound to \(binding.destination)")
        audit.record("bind", destination: binding.destination, peer: peer)
        announce(.bind, "bound to \(binding.destination)", destination: binding.destination, peer: peer, notifyUser: false)
        return Data([AgentMessage.success.rawValue])
    }

    private func listIdentities() throws -> Data {
        let keys = try store.all()
        var writer = SSHWriter()
        writer.writeByte(AgentMessage.identitiesAnswer.rawValue)
        writer.writeUInt32(UInt32(keys.count))
        for key in keys {
            writer.writeString(SSHFormat.publicKeyBlob(try key.publicKey()))
            writer.writeString("fob:\(key.name)")
        }
        return writer.data
    }

    private func sign(reader: inout SSHReader, peer: String, bindings: [SessionBinding]) throws -> Data {
        let requestedBlob = try reader.readString()
        let dataToSign = try reader.readString()
        _ = try? reader.readUInt32() // flags — only meaningful for RSA

        guard let key = try store.all().first(where: { candidate in
            guard let publicKey = try? candidate.publicKey() else { return false }
            return SSHFormat.publicKeyBlob(publicKey) == requestedBlob
        }) else {
            let destination = SessionBinding.describe(bindings)
            log("sign request from \(peer) for \(destination) with unknown key")
            audit.record("unknown-key", destination: destination, peer: peer)
            announce(.unknownKey, "⚠️ \(peer) requested a signature for \(destination) with a key this agent does not have",
                     destination: destination, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        }
        // Prefer the alias matching the key name so multiple Host blocks sharing one
        // HostName (github-work / github-personal → github.com) attribute correctly.
        var destination = SessionBinding.describe(bindings, preferredAlias: key.name)

        // Fail closed: a policy file that exists but can't be read/decoded must never
        // silently degrade to the open default and drop a pin. Refuse until it's fixed.
        let policy: KeyPolicy
        switch store.policyStatus(name: key.name) {
        case .present(let loaded): policy = loaded
        case .absent: policy = KeyPolicy()
        case .unreadable:
            log("REFUSED key '\(key.name)' for \(destination) (\(peer)) — policy file is unreadable")
            audit.record("refused-policy", key: key.name, destination: destination, peer: peer)
            announce(.refusedPolicy, "⛔️ Blocked: key '\(key.name)' has an unreadable policy file — refusing until fixed",
                     key: key.name, destination: destination, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        }

        // A commit/file signature (`ssh-keygen -Y sign`, e.g. git commit signing) rather
        // than an SSH login: the payload is an SSHSIG envelope. It has no host binding,
        // so it's gated by the key's allowed namespaces, not by host pinning. Parse it
        // strictly: an envelope that carries the "SSHSIG" magic but doesn't conform is
        // refused (never signed under a misleading label, never fell through to auth).
        switch SSHSIG.classify(dataToSign) {
        case .valid(let parsed):
            return signSSHSIG(key: key, data: dataToSign, namespace: parsed.namespace, policy: policy, peer: peer)
        case .malformed:
            log("REFUSED key '\(key.name)' (\(peer)) — malformed SSHSIG signing request")
            audit.record("refused-malformed", key: key.name, destination: "sshsig", peer: peer)
            announce(.refusedMalformed, "⛔️ Blocked: \(peer) sent a malformed signature request with key '\(key.name)'",
                     key: key.name, destination: "sshsig", peer: peer)
            return Data([AgentMessage.failure.rawValue])
        case .notSSHSIG:
            break // an ordinary SSH authentication payload — continue below
        }

        let reuseWindow: Double
        let reuseDestination: Data?
        switch Self.authDecision(policy: policy, bindings: bindings, data: dataToSign, keyBlob: requestedBlob) {
        case .refusePin:
            log("REFUSED key '\(key.name)' for \(destination) (\(peer)) — key is pinned to its host")
            audit.record("refused-pin", key: key.name, destination: destination, peer: peer)
            announce(.refusedPin, "⛔️ Blocked: \(peer) tried to use pinned key '\(key.name)' for \(destination)",
                     key: key.name, destination: destination, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        case .prompt(let unknownDestination, let window, let scope):
            if unknownDestination {
                destination = "an UNKNOWN destination"
                log("sign request from \(peer) with key '\(key.name)' is not tied to its session-bind — treating the destination as unknown")
            }
            reuseWindow = window
            reuseDestination = scope
        }

        // Within the reuse window: sign with the previously authorized context, no prompt.
        if reuseWindow > 0, let cached = cachedAuthorization(for: key.name, destination: reuseDestination) {
            if let signature = try? key.privateKey(context: cached).signature(for: dataToSign) {
                log("signed with key '\(key.name)' for \(destination) (\(peer)) — reuse window")
                audit.record("signed-reused", key: key.name, destination: destination, peer: peer)
                announce(.signedReused, "🔑 \(peer) signed in to \(destination) with key '\(key.name)' (reuse window)",
                         key: key.name, destination: destination, peer: peer)
                return signResponse(signature)
            }
            dropAuthorization(for: key.name) // grant no longer valid — fall through to a fresh prompt
        }

        let context = LAContext()
        // macOS prepends "fob is trying to " and appends the Touch-ID/password line.
        // Since macOS 26 the whole reason is the dialog's *bold* headline (the separate
        // app-name row is gone), so it has to stay short — see `authReason`.
        context.localizedReason = Self.authReason(destination: destination, peer: peer, keyName: key.name)
        log("sign request from \(peer) for \(destination) with key '\(key.name)' — waiting for user approval")
        do {
            let signature = try key.privateKey(context: context).signature(for: dataToSign)
            log("signed with key '\(key.name)' for \(destination) (\(peer))")
            audit.record("signed", key: key.name, destination: destination, peer: peer)
            announce(.signed, "🔑 \(peer) signed in to \(destination) with key '\(key.name)'",
                     key: key.name, destination: destination, peer: peer)
            if reuseWindow > 0 {
                storeAuthorization(context, for: key.name, seconds: reuseWindow, destination: reuseDestination)
            }
            return signResponse(signature)
        } catch {
            log("signature for \(destination) with key '\(key.name)' (\(peer)) failed: \(error.localizedDescription)")
            audit.record("denied", key: key.name, destination: destination, peer: peer)
            announce(.denied, "🚫 Signature request from \(peer) for \(destination) with key '\(key.name)' was denied",
                     key: key.name, destination: destination, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        }
    }

    /// Sign an SSHSIG payload (git commit / `ssh-keygen -Y sign`). Gated by the key's
    /// allowed namespaces rather than host pinning, with a signing-specific prompt and
    /// a reuse window scoped to the namespace (so a signing grant can't be spent on SSH
    /// auth, nor across namespaces).
    private func signSSHSIG(key: StoredKey, data: Data, namespace: String,
                            policy: KeyPolicy, peer: String) -> Data {
        // The raw namespace drives the policy check; a sanitized copy (control chars
        // stripped, length-capped) is what goes into prompts, notifications, and audit —
        // so a crafted namespace can't inject newlines/escapes into that text.
        let safeNS = Self.sanitizeNamespace(namespace)
        let purpose = namespace == "git" ? "a git commit" : "a \(safeNS) signature"
        guard policy.allowsSignature(namespace: namespace) else {
            log("REFUSED signing \(purpose) with key '\(key.name)' (\(peer)) — namespace '\(safeNS)' not allowed")
            audit.record("refused-namespace", key: key.name, destination: safeNS, peer: peer)
            announce(.refusedNamespace, "⛔️ Blocked: \(peer) tried to sign \(purpose) with key '\(key.name)' — namespace ‘\(safeNS)’ isn't allowed",
                     key: key.name, destination: safeNS, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        }

        let reuseWindow = min(policy.reuseSeconds ?? 0, 300)
        let reuseScope = Data("sshsig:\(namespace)".utf8) // reuse is per-namespace, separate from SSH auth

        if reuseWindow > 0, let cached = cachedAuthorization(for: key.name, destination: reuseScope) {
            if let signature = try? key.privateKey(context: cached).signature(for: data) {
                log("signed \(purpose) with key '\(key.name)' (\(peer)) — reuse window")
                audit.record("signed-\(safeNS)", key: key.name, destination: purpose, peer: peer)
                announce(.signedReused, "🔑 \(peer) signed \(purpose) with key '\(key.name)' (reuse window)",
                         key: key.name, destination: purpose, peer: peer)
                return signResponse(signature)
            }
            dropAuthorization(for: key.name)
        }

        let context = LAContext()
        context.localizedReason = Self.signingReason(purpose: purpose, peer: peer, keyName: key.name)
        log("sign request from \(peer) to sign \(purpose) with key '\(key.name)' — waiting for user approval")
        do {
            let signature = try key.privateKey(context: context).signature(for: data)
            log("signed \(purpose) with key '\(key.name)' (\(peer))")
            audit.record("signed-\(namespace)", key: key.name, destination: purpose, peer: peer)
            announce(.signed, "🔑 \(peer) signed \(purpose) with key '\(key.name)'",
                     key: key.name, destination: purpose, peer: peer)
            if reuseWindow > 0 {
                storeAuthorization(context, for: key.name, seconds: reuseWindow, destination: reuseScope)
            }
            return signResponse(signature)
        } catch {
            log("signing \(purpose) with key '\(key.name)' (\(peer)) failed: \(error.localizedDescription)")
            audit.record("denied", key: key.name, destination: purpose, peer: peer)
            announce(.denied, "🚫 Request from \(peer) to sign \(purpose) with key '\(key.name)' was denied",
                     key: key.name, destination: purpose, peer: peer)
            return Data([AgentMessage.failure.rawValue])
        }
    }

    /// What `sign` does with an SSH login request, decided before any Touch ID prompt.
    enum AuthDecision: Equatable {
        /// The key is pinned and this request isn't a login to a pinned host's own session.
        case refusePin
        /// Ask for a touch. `unknownDestination`: the payload isn't tied to the connection's
        /// session-bind, so the prompt must not name the bound host. `reuseWindow` (0 = none)
        /// and `reuseDestination` scope the touch-reuse grant.
        case prompt(unknownDestination: Bool, reuseWindow: Double, reuseDestination: Data?)
    }

    /// The gating rules for an SSH login signature, kept free of keys and prompts so they can
    /// be tested without a Secure Enclave.
    ///
    /// session-bind only proves the bound host took part in *some* session. What makes `data`
    /// a login to that host is its leading session ID: it must be the bound session's. Without
    /// that check a process could bind to host A (anyone can complete a key exchange with A)
    /// and then have a login for host B signed under A's name.
    static func authDecision(policy: KeyPolicy, bindings: [SessionBinding],
                             data: Data, keyBlob: Data) -> AuthDecision {
        let last = bindings.last
        let payloadIsBound = payload(data, belongsTo: last, keyBlob: keyBlob)

        // Pinning: a pinned key signs only for its verified, bound host. The binding must be
        // the final hop (not an agent-forwarding hop) and the payload a login to that session.
        if !policy.pinnedHostKeys.isEmpty {
            guard let last, last.verified, !last.isForwarding,
                  policy.pinnedHostKeys.contains(last.hostKeyBlob), payloadIsBound else { return .refusePin }
        }

        // A reused touch is spent with no prompt, so it is only honored for a login the agent
        // can tie to a verified host: a payload for the bound session. A connection that sends
        // no session-bind at all (older OpenSSH, most non-OpenSSH clients) could be any local
        // process asking for any host, so it gets a fresh prompt every time.
        let reusable = payloadIsBound && last?.verified == true
        return .prompt(unknownDestination: !bindings.isEmpty && !payloadIsBound,
                       reuseWindow: reusable ? min(policy.reuseSeconds ?? 0, 300) : 0,
                       reuseDestination: last?.hostKeyBlob)
    }

    /// Whether `data` is a public-key login request for the session `binding` vouches for,
    /// made with the key the client asked to sign with. False when there is no binding.
    static func payload(_ data: Data, belongsTo binding: SessionBinding?, keyBlob: Data) -> Bool {
        guard let binding, let request = UserAuthRequest.parse(data) else { return false }
        return request.belongs(to: binding, keyBlob: keyBlob)
    }

    /// The Touch ID prompt's reason for an SSH authentication.
    ///
    /// macOS wraps it as "fob is trying to \(reason)." and renders the whole thing as the
    /// dialog's bold headline, so it stays short. The key name is dropped when it is already
    /// the destination's alias — the common case, since `SessionBinding.describe` prefers the
    /// signing key's name as the alias — and kept when it isn't, notably for
    /// "an UNKNOWN destination", where naming the key matters most.
    static func authReason(destination: String, peer: String, keyName: String) -> String {
        let keyPart = destination.hasPrefix("\(keyName) (") ? "" : " with key “\(keyName)”"
        return "connect to \(destination)\nfor \(peer)\(keyPart)"
    }

    /// The Touch ID prompt's reason for an SSHSIG (git commit) signature. There is no
    /// destination here, so the key name always shows; same shape as `authReason`.
    static func signingReason(purpose: String, peer: String, keyName: String) -> String {
        "sign \(purpose)\nfor \(peer) with key “\(keyName)”"
    }

    /// Strip control characters (and cap length) from an SSHSIG namespace before it's shown
    /// in a Touch ID prompt / notification / audit event — a validated namespace is still
    /// attacker-chosen text, so it must never carry newlines or escapes into that display.
    static func sanitizeNamespace(_ s: String) -> String {
        let cleaned = String(s.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        return String(cleaned.prefix(64))
    }

    private func signResponse(_ signature: P256.Signing.ECDSASignature) -> Data {
        var writer = SSHWriter()
        writer.writeByte(AgentMessage.signResponse.rawValue)
        writer.writeString(SSHFormat.signatureBlob(signature))
        return writer.data
    }

    private func readExactly(fd: Int32, count: Int) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buffer.withUnsafeMutableBytes { ptr in
                read(fd, ptr.baseAddress!.advanced(by: offset), count - offset)
            }
            guard n > 0 else { return nil }
            offset += n
        }
        return buffer
    }

    private func writeAll(fd: Int32, data: Data) -> Bool {
        let remaining = [UInt8](data)
        var offset = 0
        while offset < remaining.count {
            let n = remaining.withUnsafeBytes { ptr in
                write(fd, ptr.baseAddress!.advanced(by: offset), remaining.count - offset)
            }
            guard n > 0 else { return false }
            offset += n
        }
        return true
    }

    private func log(_ message: String) {
        FileHandle.standardError.write(Data("[fob] \(message)\n".utf8))
    }
}

public enum AgentError: LocalizedError {
    case socket(Int32)
    case bind(Int32)
    case listen(Int32)
    case socketPathTooLong(String)
    case alreadyRunning
    case lock(Int32)

    public var errorDescription: String? {
        switch self {
        case .socket(let code): return "socket() failed: \(String(cString: strerror(code)))"
        case .bind(let code): return "bind() failed: \(String(cString: strerror(code)))"
        case .listen(let code): return "listen() failed: \(String(cString: strerror(code)))"
        case .socketPathTooLong(let path): return "socket path too long: \(path)"
        case .alreadyRunning: return "another fob agent is already running (it holds the lock on agent.lock)"
        case .lock(let code): return "could not lock agent.lock: \(String(cString: strerror(code)))"
        }
    }
}
