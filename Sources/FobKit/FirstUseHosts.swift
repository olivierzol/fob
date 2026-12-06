import Foundation

/// Remembers which hosts fob itself first contacted with `StrictHostKeyChecking=accept-new`,
/// until the owner has seen the fingerprint caution and pinned.
///
/// `~/.ssh/known_hosts` can't answer "was this host key ever verified?": once fob's own first
/// connection has written the entry, the host looks exactly like one the owner trusted long
/// ago. Recomputing first-use from known_hosts therefore loses the caution as soon as a page
/// reloads — and a key accepted blind would then be pinned as if it had been checked. The
/// marker is written *before* fob connects, and cleared when the owner pins from the page that
/// shows the caution, or when the key is deleted.
public struct FirstUseHosts {
    static let defaultsKey = "fob.firstUseHosts"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    private var entries: [String: String] {
        get { defaults.dictionary(forKey: Self.defaultsKey) as? [String: String] ?? [:] }
        nonmutating set { defaults.set(newValue, forKey: Self.defaultsKey) }
    }

    private static func target(host: String, port: Int) -> String { "\(host):\(port)" }

    /// Record that fob is about to trust `host`'s key on first use for `alias`.
    public func mark(alias: String, host: String, port: Int) {
        entries[alias] = Self.target(host: host, port: port)
    }

    /// Whether `alias` still points at a host whose key fob accepted unverified.
    public func isMarked(alias: String, host: String, port: Int) -> Bool {
        entries[alias] == Self.target(host: host, port: port)
    }

    /// The owner has pinned with the caution on screen, or the key was deleted: forget it.
    public func clear(alias: String) {
        entries[alias] = nil
    }
}
