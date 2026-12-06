import Foundation
import XCTest

@testable import FobKit

/// Regression tests for the December 2026 audit findings: the signed payload must be tied to the
/// session binding, an imported profile must not smuggle text into allowed_signers or the
/// terminal, and a first-use host key must stay flagged until the owner pins.
final class AuditFixTests: XCTestCase {
    // MARK: - Signed payload ↔ session binding

    private let keyBlob = Data("client-key".utf8)
    private let hostA = Data("host-key-A".utf8)
    private let hostB = Data("host-key-B".utf8)

    private func userauth(sessionID: Data, key: Data, method: String = "publickey",
                          hostKey: Data? = nil, service: String = "ssh-connection",
                          type: UInt8 = 50, trailing: Data = Data()) -> Data {
        var w = SSHWriter()
        w.writeString(sessionID)
        w.writeByte(type)
        w.writeString("deploy")
        w.writeString(service)
        w.writeString(method)
        w.writeByte(1)
        w.writeString("ecdsa-sha2-nistp256")
        w.writeString(key)
        if let hostKey { w.writeString(hostKey) }
        return w.data + trailing
    }

    private func binding(_ hostKey: Data, session: String, forwarding: Bool = false) -> SessionBinding {
        SessionBinding(hostKeyBlob: hostKey, sessionID: Data(session.utf8),
                       isForwarding: forwarding, verified: true)
    }

    func testPayloadForTheBoundSessionIsAccepted() {
        let bound = binding(hostA, session: "session-A")
        XCTAssertTrue(Agent.payload(userauth(sessionID: Data("session-A".utf8), key: keyBlob),
                                    belongsTo: bound, keyBlob: keyBlob))
        XCTAssertTrue(Agent.payload(
            userauth(sessionID: Data("session-A".utf8), key: keyBlob,
                     method: UserAuthRequest.hostBoundMethod, hostKey: hostA),
            belongsTo: bound, keyBlob: keyBlob), "host-bound login to the bound host")
    }

    /// The finding itself: bound to host A, asked to sign a login for another session.
    func testPayloadForAnotherSessionIsNotBound() {
        let bound = binding(hostA, session: "session-A")
        XCTAssertFalse(Agent.payload(userauth(sessionID: Data("session-B".utf8), key: keyBlob),
                                     belongsTo: bound, keyBlob: keyBlob))
        XCTAssertFalse(Agent.payload(
            userauth(sessionID: Data("session-A".utf8), key: keyBlob,
                     method: UserAuthRequest.hostBoundMethod, hostKey: hostB),
            belongsTo: bound, keyBlob: keyBlob), "host-bound payload names a different server")
        XCTAssertFalse(Agent.payload(userauth(sessionID: Data("session-A".utf8), key: Data("other".utf8)),
                                     belongsTo: bound, keyBlob: keyBlob), "payload is for another key")
    }

    func testNonLoginPayloadsAreNeverBound() {
        let bound = binding(hostA, session: "session-A")
        let sid = Data("session-A".utf8)
        XCTAssertFalse(Agent.payload(Data("arbitrary bytes".utf8), belongsTo: bound, keyBlob: keyBlob))
        XCTAssertFalse(Agent.payload(userauth(sessionID: sid, key: keyBlob, type: 51),
                                     belongsTo: bound, keyBlob: keyBlob))
        XCTAssertFalse(Agent.payload(userauth(sessionID: sid, key: keyBlob, service: "ssh-userauth"),
                                     belongsTo: bound, keyBlob: keyBlob))
        XCTAssertFalse(Agent.payload(userauth(sessionID: sid, key: keyBlob, method: "hostbased"),
                                     belongsTo: bound, keyBlob: keyBlob))
        XCTAssertFalse(Agent.payload(userauth(sessionID: sid, key: keyBlob, trailing: Data([0])),
                                     belongsTo: bound, keyBlob: keyBlob), "trailing bytes")
        XCTAssertFalse(Agent.payload(userauth(sessionID: sid, key: keyBlob),
                                     belongsTo: nil, keyBlob: keyBlob), "no binding at all")
    }

    func testUserAuthRequestParsesFields() {
        let parsed = UserAuthRequest.parse(userauth(sessionID: Data("s".utf8), key: keyBlob,
                                                    method: UserAuthRequest.hostBoundMethod,
                                                    hostKey: hostA))
        XCTAssertEqual(parsed, UserAuthRequest(sessionID: Data("s".utf8), publicKeyBlob: keyBlob,
                                               hostKeyBlob: hostA))
        XCTAssertNil(UserAuthRequest.parse(Data()))
        XCTAssertNil(UserAuthRequest.parse(SSHSIG.magic + Data(repeating: 0, count: 40)))
    }

    // MARK: - Profile import

    private func profile(exportedAt: String = "2026-01-01T00:00:00Z", email: String? = nil,
                         fingerprint: String? = nil, dropped: [String] = [],
                         namespaces: [String]? = nil) -> Profile {
        Profile(exportedAt: exportedAt,
                keys: [Profile.Key(name: "k", policy: KeyPolicy(allowedNamespaces: namespaces),
                                   oldFingerprint: fingerprint, signsCommits: email != nil,
                                   signingEmail: email)],
                hosts: [Profile.Host(alias: "web", hostName: "example.com", user: "deploy",
                                     keyName: "k", isGitHost: false, droppedDirectives: dropped)])
    }

    func testOrdinaryProfileStillValidates() {
        XCTAssertEqual(profile(email: "me@example.com", fingerprint: "SHA256:abc+/DEF=",
                               dropped: ["ProxyJump", "ForwardAgent"], namespaces: ["git"]).validate(), [])
        // What ISO8601DateFormatter writes on export.
        XCTAssertEqual(profile(exportedAt: ISO8601DateFormatter().string(from: Date())).validate(), [])
    }

    /// A newline in the principal would add a second, attacker-written allowed_signers line.
    func testSigningEmailCannotInjectAllowedSignersLines() {
        for bad in ["me@example.com ssh-ed25519 AAAA\nme@example.com", "a b", "\"quoted", "#comment", "",
                    "tab\there", "esc\u{1B}[2J"] {
            XCTAssertEqual(profile(email: bad).validate(), [.invalidSigningEmail(keyName: "k")], bad.debugDescription)
            XCTAssertFalse(SSHCheckup.AllowedSigners.isValidPrincipal(bad))
        }
        XCTAssertTrue(SSHCheckup.AllowedSigners.isValidPrincipal("me+work@example.com"))
    }

    /// allowed_signers principals are patterns: these would trust the key for other identities.
    func testSigningEmailCannotBeAPattern() {
        for bad in ["*", "*@example.com", "me@example.co?", "!me@example.com", "me@example.com,boss@example.com"] {
            XCTAssertEqual(profile(email: bad).validate(), [.invalidSigningEmail(keyName: "k")], bad)
        }
    }

    // MARK: - sign() gating (authDecision)

    private let sessionA = Data("session-A".utf8)

    private func decide(pins: [Data] = [], reuse: Double? = nil, bindings: [SessionBinding],
                        payload: Data) -> Agent.AuthDecision {
        Agent.authDecision(policy: KeyPolicy(pinnedHostKeys: pins, reuseSeconds: reuse),
                           bindings: bindings, data: payload, keyBlob: keyBlob)
    }

    private var loginToA: Data { userauth(sessionID: sessionA, key: keyBlob) }
    private var loginElsewhere: Data { userauth(sessionID: Data("session-B".utf8), key: keyBlob) }

    func testPinnedKeySignsOnlyALoginToItsBoundHost() {
        let bound = [binding(hostA, session: "session-A")]
        XCTAssertEqual(decide(pins: [hostA], reuse: 30, bindings: bound, payload: loginToA),
                       .prompt(unknownDestination: false, reuseWindow: 30, reuseDestination: hostA))
        XCTAssertEqual(decide(pins: [hostA], bindings: bound, payload: loginElsewhere), .refusePin,
                       "bound to A, payload for another session")
        XCTAssertEqual(decide(pins: [hostB], bindings: bound, payload: loginToA), .refusePin, "pinned elsewhere")
        XCTAssertEqual(decide(pins: [hostA], bindings: [], payload: loginToA), .refusePin, "no session-bind")
    }

    func testPinnedKeyRefusesAForwardingHopOrUnverifiedBinding() {
        let viaA = [binding(hostA, session: "session-A", forwarding: true)]
        XCTAssertEqual(decide(pins: [hostA], bindings: viaA, payload: loginToA), .refusePin)
        let unverified = [SessionBinding(hostKeyBlob: hostA, sessionID: sessionA, isForwarding: false, verified: false)]
        XCTAssertEqual(decide(pins: [hostA], bindings: unverified, payload: loginToA), .refusePin)
    }

    func testUnpinnedKeyPromptsForUnknownDestinationWithoutReuse() {
        let bound = [binding(hostA, session: "session-A")]
        XCTAssertEqual(decide(reuse: 60, bindings: bound, payload: loginElsewhere),
                       .prompt(unknownDestination: true, reuseWindow: 0, reuseDestination: hostA))
        XCTAssertEqual(decide(reuse: 60, bindings: bound, payload: loginToA),
                       .prompt(unknownDestination: false, reuseWindow: 60, reuseDestination: hostA))
        XCTAssertEqual(decide(reuse: 900, bindings: bound, payload: loginToA),
                       .prompt(unknownDestination: false, reuseWindow: 300, reuseDestination: hostA), "capped")
    }

    /// The review finding: a process that skips session-bind must not spend a cached touch.
    func testNoReuseWithoutAVerifiedBinding() {
        XCTAssertEqual(decide(reuse: 60, bindings: [], payload: loginToA),
                       .prompt(unknownDestination: false, reuseWindow: 0, reuseDestination: nil))
        let unverified = [SessionBinding(hostKeyBlob: hostA, sessionID: sessionA, isForwarding: false, verified: false)]
        XCTAssertEqual(decide(reuse: 60, bindings: unverified, payload: loginToA),
                       .prompt(unknownDestination: false, reuseWindow: 0, reuseDestination: hostA))
    }

    /// Strings printed before the confirmation prompt can't carry terminal escapes.
    func testDisplayedProfileStringsRejectControlCharacters() {
        XCTAssertEqual(profile(exportedAt: "2026\u{1B}[1A\u{1B}[2K").validate(),
                       [.invalidText(field: "exportedAt")])
        XCTAssertEqual(profile(dropped: ["ProxyJump\r\u{1B}[2K"]).validate(),
                       [.invalidText(field: "droppedDirectives of host 'web'")])
        XCTAssertEqual(profile(fingerprint: "SHA256:abc\nrm -rf").validate(),
                       [.invalidText(field: "oldFingerprint of key 'k'")])
        XCTAssertEqual(profile(namespaces: ["git\u{07}"]).validate(),
                       [.invalidText(field: "a signing namespace of key 'k'")])
    }

    func testIssueDescriptionsNeverEchoControlCharacters() {
        let issue = Profile.Issue.invalidHostField(alias: "a\u{1B}[2J", field: "HostName", value: "x\ny")
        XCTAssertFalse(issue.description.unicodeScalars.contains {
            CharacterSet.controlCharacters.contains($0)
        })
        XCTAssertEqual(Profile.displaySafe(String(repeating: "a", count: 200)).count, 81)
    }

    // MARK: - First-use host keys

    func testFirstUseMarkerSurvivesUntilCleared() throws {
        let suite = "fob.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let hosts = FirstUseHosts(defaults: defaults)
        XCTAssertFalse(hosts.isMarked(alias: "web", host: "example.com", port: 22))
        hosts.mark(alias: "web", host: "example.com", port: 22)
        // A second instance stands in for the page being re-opened / the app restarting.
        XCTAssertTrue(FirstUseHosts(defaults: defaults).isMarked(alias: "web", host: "example.com", port: 22))
        XCTAssertFalse(hosts.isMarked(alias: "web", host: "example.com", port: 2222), "another port is another host key")
        XCTAssertFalse(hosts.isMarked(alias: "web", host: "other.example", port: 22), "alias re-pointed elsewhere")
        hosts.clear(alias: "web")
        XCTAssertFalse(hosts.isMarked(alias: "web", host: "example.com", port: 22))
    }

    /// The caution, the fingerprint and the pin all use the exact-port lookup: an entry for
    /// another port must not make a port-22 host look known.
    func testExactPortLookupIgnoresOtherPorts() {
        let blob = Data("k".utf8).base64EncodedString()
        let knownHosts = "[example.com]:2222 ssh-ed25519 \(blob)\n"
        XCTAssertTrue(HostResolver.hostKeys(inKnownHosts: knownHosts, host: "example.com", port: 22).isEmpty)
        XCTAssertEqual(HostResolver.hostKeys(inKnownHosts: knownHosts, host: "example.com", port: 2222).count, 1)
    }
}
