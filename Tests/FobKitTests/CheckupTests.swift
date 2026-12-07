import XCTest

@testable import FobKit

final class CheckupTests: XCTestCase {
    // MARK: - parsePrivateKey

    func testUnencryptedOpenSSHKey() {
        // A real unencrypted ed25519 OpenSSH key (cipher "none").
        let key = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
        QyNTUxOQAAACBHUJVXfxRBGgZA5pBGADoQ0LZkfunGi73KqPuYYni2vAAAAKDv0aXt79Gl
        7QAAAAtzc2gtZWQyNTUxOQAAACBHUJVXfxRBGgZA5pBGADoQ0LZkfunGi73KqPuYYni2v
        AAAAEBnZ2h0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        -----END OPENSSH PRIVATE KEY-----
        """
        // The body above is illustrative; construct a valid one programmatically instead.
        let real = Self.makeOpenSSHKey(cipher: "none")
        XCTAssertEqual(SSHCheckup.parsePrivateKey(real)?.isEncrypted, false)
        _ = key
    }

    func testEncryptedOpenSSHKey() {
        let enc = Self.makeOpenSSHKey(cipher: "aes256-ctr")
        XCTAssertEqual(SSHCheckup.parsePrivateKey(enc)?.isEncrypted, true)
    }

    func testLegacyPEMEncrypted() {
        let pem = """
        -----BEGIN RSA PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,0123456789ABCDEF

        AAAA
        -----END RSA PRIVATE KEY-----
        """
        XCTAssertEqual(SSHCheckup.parsePrivateKey(pem)?.isEncrypted, true)
    }

    func testLegacyPEMPlain() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
        XCTAssertEqual(SSHCheckup.parsePrivateKey(pem)?.isEncrypted, false)
    }

    func testNotAPrivateKey() {
        XCTAssertNil(SSHCheckup.parsePrivateKey("ssh-ed25519 AAAA... comment"))
        XCTAssertNil(SSHCheckup.parsePrivateKey("just some text"))
    }

    /// Build a minimal valid OpenSSH-format private key blob with the given cipher name,
    /// so encryption detection is tested against the real binary layout.
    private static func makeOpenSSHKey(cipher: String) -> String {
        var blob = [UInt8]("openssh-key-v1\u{0}".utf8)
        let name = [UInt8](cipher.utf8)
        blob += [UInt8((name.count >> 24) & 0xff), UInt8((name.count >> 16) & 0xff),
                 UInt8((name.count >> 8) & 0xff), UInt8(name.count & 0xff)]
        blob += name
        blob += [0, 0, 0, 4, 110, 111, 110, 101] // a trailing field, ignored by the parser
        let b64 = Data(blob).base64EncodedString()
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n\(b64)\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    // MARK: - permissions

    func testPermissive() {
        XCTAssertFalse(SSHCheckup.isPrivateKeyPermissive(mode: 0o600))
        XCTAssertFalse(SSHCheckup.isPrivateKeyPermissive(mode: 0o400))
        XCTAssertTrue(SSHCheckup.isPrivateKeyPermissive(mode: 0o644))
        XCTAssertTrue(SSHCheckup.isPrivateKeyPermissive(mode: 0o640))
        XCTAssertTrue(SSHCheckup.isPrivateKeyPermissive(mode: 0o660))
    }

    // MARK: - isKeyReferenced / unencryptedKeyFinding

    func testIsKeyReferenced() {
        let config = """
        Host a
          IdentityFile ~/.ssh/id_ed25519_perso_ousson
        Host b
          # IdentityFile ~/.ssh/id_ed25519
          IdentityFile ~/.ssh/fob_b.pub
        """
        // id_ed25519 is only in a COMMENTED line → not referenced (and not confused with
        // the substring match against id_ed25519_perso_ousson).
        XCTAssertFalse(SSHCheckup.isKeyReferenced(keyPath: "/Users/me/.ssh/id_ed25519", configText: config, gitSigningKey: nil))
        // the perso key IS active
        XCTAssertTrue(SSHCheckup.isKeyReferenced(keyPath: "/Users/me/.ssh/id_ed25519_perso_ousson", configText: config, gitSigningKey: nil))
        // referenced via git signing key
        XCTAssertTrue(SSHCheckup.isKeyReferenced(keyPath: "/Users/me/.ssh/id_ed25519", configText: "", gitSigningKey: "/Users/me/.ssh/id_ed25519.pub"))
    }

    func testUnencryptedKeyFindingWording() {
        XCTAssertTrue(SSHCheckup.unencryptedKeyFinding(name: "k", path: "/p", referenced: true).fix == .command("ssh-keygen -p -f /p"))
        let unused = SSHCheckup.unencryptedKeyFinding(name: "k", path: "/p", referenced: false)
        XCTAssertTrue(unused.title.contains("unused"))
        XCTAssertEqual(unused.fix, .command("rm /p /p.pub"))
    }

    // MARK: - identityFinding

    func testIdentityFinding() {
        // global email set → flag (useConfigOnly alone insufficient), even if useConfigOnly on
        let f = SSHCheckup.identityFinding(includeCount: 2, useConfigOnly: false, defaultEmail: "me@work.com")
        XCTAssertNotNil(f)
        XCTAssertTrue(f?.title.contains("me@work.com") == true)
        XCTAssertTrue(f?.detail.contains("two steps") == true || f?.detail.contains("relocate") == true || f?.detail.contains("includeIf") == true)
        // no global email + guard off → bare useConfigOnly is the fix
        let g = SSHCheckup.identityFinding(includeCount: 2, useConfigOnly: false, defaultEmail: "")
        XCTAssertEqual(g?.fix, .command("git config --global user.useConfigOnly true"))
        // no global email + guard on → nil
        XCTAssertNil(SSHCheckup.identityFinding(includeCount: 2, useConfigOnly: true, defaultEmail: ""))
        // no includes → nil
        XCTAssertNil(SSHCheckup.identityFinding(includeCount: 0, useConfigOnly: false, defaultEmail: "me@work.com"))
    }

    func testAllowedSigners() {
        let pub = "ecdsa-sha2-nistp256 AAAABBBCCC fob:x"
        XCTAssertEqual(SSHCheckup.AllowedSigners.keyFields(pub), "ecdsa-sha2-nistp256 AAAABBBCCC")
        XCTAssertEqual(SSHCheckup.AllowedSigners.entry(email: "me@x.com", pubLine: pub),
                       "me@x.com namespaces=\"git\" ecdsa-sha2-nistp256 AAAABBBCCC fob:x")
        XCTAssertFalse(SSHCheckup.AllowedSigners.contains("", pubLine: pub))
        let added = SSHCheckup.AllowedSigners.appending("", email: "me@x.com", pubLine: pub)
        XCTAssertNotNil(added)
        XCTAssertTrue(SSHCheckup.AllowedSigners.contains(added!, pubLine: pub))
        XCTAssertNil(SSHCheckup.AllowedSigners.appending(added!, email: "me@x.com", pubLine: pub)) // idempotent
    }

    func testAllowedSignersRemovingAndOrphans() {
        let file = """
        me@x.com namespaces="git" ssh-ed25519 AAAA me@x.com
        me@x.com namespaces="git" ecdsa-sha2-nistp256 BBBB fob:old
        me@x.com namespaces="git" ecdsa-sha2-nistp256 CCCC fob:keep
        """
        // removing() drops only the matching fob line; the hand-added ed25519 + other fob line stay.
        let pruned = SSHCheckup.AllowedSigners.removing(file, fobKeyName: "old")
        XCTAssertNotNil(pruned)
        XCTAssertFalse(pruned!.contains("fob:old"))
        XCTAssertTrue(pruned!.contains("ssh-ed25519 AAAA me@x.com")) // hand-added untouched
        XCTAssertTrue(pruned!.contains("fob:keep"))
        // no such fob key → nil (nothing changed); never touches the email-commented line
        XCTAssertNil(SSHCheckup.AllowedSigners.removing(file, fobKeyName: "me@x.com"))
        XCTAssertNil(SSHCheckup.AllowedSigners.removing(file, fobKeyName: "absent"))
        // orphans = fob names not in the live set (email lines are never counted).
        XCTAssertEqual(SSHCheckup.AllowedSigners.orphanedFobNames(file, liveNames: ["keep"]), ["old"])
        XCTAssertEqual(SSHCheckup.AllowedSigners.orphanedFobNames(file, liveNames: ["old", "keep"]), [])
        // principal() returns the first column of the matching fob line (for rotation to carry).
        XCTAssertEqual(SSHCheckup.AllowedSigners.principal(file, fobKeyName: "keep"), "me@x.com")
        XCTAssertNil(SSHCheckup.AllowedSigners.principal(file, fobKeyName: "absent"))
    }

    func testAllowedSignersOrphanFinding() {
        XCTAssertNil(SSHCheckup.allowedSignersOrphanFinding(orphans: []))
        let f = SSHCheckup.allowedSignersOrphanFinding(orphans: ["old", "gone"])
        XCTAssertEqual(f?.severity, .low)
        XCTAssertTrue(f?.detail.contains("“old”") == true && f?.detail.contains("“gone”") == true)
    }

    func testSigningVerificationFinding() {
        XCTAssertNil(SSHCheckup.signingVerificationFinding(usesFobSigning: false, allowedSignersConfigured: false, keyListed: false))
        XCTAssertTrue(SSHCheckup.signingVerificationFinding(usesFobSigning: true, allowedSignersConfigured: false, keyListed: false)?.title.contains("verifiable") == true)
        XCTAssertTrue(SSHCheckup.signingVerificationFinding(usesFobSigning: true, allowedSignersConfigured: true, keyListed: false)?.title.contains("allowed_signers") == true)
        XCTAssertNil(SSHCheckup.signingVerificationFinding(usesFobSigning: true, allowedSignersConfigured: true, keyListed: true))
        // a key label names the key in both the title and the detail
        let named = SSHCheckup.signingVerificationFinding(usesFobSigning: true, allowedSignersConfigured: true, keyListed: false, keyLabel: "github-feedly-signing")
        XCTAssertTrue(named?.title.contains("github-feedly-signing") == true)
        XCTAssertTrue(named?.detail.contains("github-feedly-signing") == true)
    }

    func testAgentKeyBlobs() {
        let out = """
        ssh-ed25519 AAAABLOB1 me@laptop
        ecdsa-sha2-nistp256 AAAABLOB2 fob:space
        The agent has no identities.
        """
        XCTAssertEqual(SSHCheckup.agentKeyBlobs(fromSSHAddL: out), ["AAAABLOB1", "AAAABLOB2"])
        XCTAssertEqual(SSHCheckup.agentKeyBlobs(fromSSHAddL: ""), [])
    }

    func testAgentLoadedKeysFinding() {
        let fob: Set<String> = ["FOBBLOB"]
        // only fob keys loaded → nil
        XCTAssertNil(SSHCheckup.agentLoadedKeysFinding(agentKeyBlobs: ["FOBBLOB"], fobKeyBlobs: fob))
        // empty agent → nil
        XCTAssertNil(SSHCheckup.agentLoadedKeysFinding(agentKeyBlobs: [], fobKeyBlobs: fob))
        // a non-fob key loaded → medium finding, counted, Agent category
        let f = SSHCheckup.agentLoadedKeysFinding(agentKeyBlobs: ["FOBBLOB", "OTHER1", "OTHER2"], fobKeyBlobs: fob)
        XCTAssertEqual(f?.severity, .medium)
        XCTAssertEqual(f?.category, "Agent")
        XCTAssertTrue(f?.title.contains("2 keys") == true)
        // singular wording
        let one = SSHCheckup.agentLoadedKeysFinding(agentKeyBlobs: ["OTHER1"], fobKeyBlobs: fob)
        XCTAssertTrue(one?.title.contains("1 key ") == true)
    }

    func testFobKeyName() {
        XCTAssertEqual(SSHCheckup.AllowedSigners.fobKeyName(fromPubLine: "ecdsa-sha2-nistp256 AAAABBB fob:github-feedly-signing"), "github-feedly-signing")
        XCTAssertNil(SSHCheckup.AllowedSigners.fobKeyName(fromPubLine: "ssh-ed25519 AAAABBB me@host"))
        XCTAssertNil(SSHCheckup.AllowedSigners.fobKeyName(fromPubLine: "ecdsa-sha2-nistp256 AAAABBB"))
    }

    // MARK: - KeyUsageResolver (per-key role resolution)

    func testKeyUsageResolver() {
        let config = """
        Host github-work
          HostName github.com
          User git
          IdentityFile ~/.ssh/fob_work.pub
        Host space
          HostName 10.0.0.1
          User oliv
          IdentityFile ~/.ssh/fob_space.pub
        """
        let blocks = HostSetup.listHostBlocks(in: config)

        // Signing-only key (in signingBases, referenced by no host block).
        let signing = KeyUsageResolver.resolve(name: "sign", signingBases: ["fob_sign.pub"], blocks: blocks)
        XCTAssertTrue(signing.isSigningOnly)
        XCTAssertFalse(signing.canOfferSigning)      // already signs

        // Git-service auth key → offer signing.
        let work = KeyUsageResolver.resolve(name: "work", signingBases: [], blocks: blocks)
        XCTAssertEqual(work.authHosts, ["github-work"])
        XCTAssertEqual(work.authGitHosts, ["github-work"])
        XCTAssertTrue(work.canOfferSigning)
        XCTAssertFalse(work.isSigningOnly)

        // Plain server auth key → NOT a git host → don't offer signing.
        let space = KeyUsageResolver.resolve(name: "space", signingBases: [], blocks: blocks)
        XCTAssertEqual(space.authHosts, ["space"])
        XCTAssertEqual(space.authGitHosts, [])
        XCTAssertFalse(space.canOfferSigning)

        // Both signing AND a git-host auth entry → not signing-only.
        let both = KeyUsageResolver.resolve(name: "work", signingBases: ["fob_work.pub"], blocks: blocks)
        XCTAssertTrue(both.signsCommits)
        XCTAssertEqual(both.authHosts, ["github-work"])
        XCTAssertFalse(both.isSigningOnly)

        // Bare/unused key → can offer signing.
        let bare = KeyUsageResolver.resolve(name: "nope", signingBases: [], blocks: blocks)
        XCTAssertTrue(bare.isUnused)
        XCTAssertTrue(bare.canOfferSigning)
    }

    // MARK: - scanConfig

    func testScanFlagsRiskyDirectives() {
        let config = """
        Host prod
          HostName prod.example
          StrictHostKeyChecking no
          ForwardAgent yes

        Host *
          ForwardAgent yes
          IdentitiesOnly no
        """
        let f = SSHCheckup.scanConfig(config)
        // StrictHostKeyChecking no under Host prod → high
        XCTAssertTrue(f.contains { $0.title.contains("StrictHostKeyChecking no") && $0.severity == .high })
        // ForwardAgent under a specific host = medium; under Host * = high
        XCTAssertTrue(f.contains { $0.title.contains("ForwardAgent yes · Host prod") && $0.severity == .medium })
        XCTAssertTrue(f.contains { $0.title.contains("ForwardAgent yes · Host *") && $0.severity == .high })
        XCTAssertTrue(f.contains { $0.title.contains("IdentitiesOnly no") && $0.severity == .low })
    }

    func testCleanConfigNoFindings() {
        let config = """
        Host web
          HostName web.example
          User me
          IdentityAgent ~/.fob/agent.sock
          IdentitiesOnly yes
          StrictHostKeyChecking accept-new
        """
        XCTAssertTrue(SSHCheckup.scanConfig(config).isEmpty)
    }

    func testUserKnownHostsDevNull() {
        let f = SSHCheckup.scanConfig("Host x\n  UserKnownHostsFile /dev/null\n")
        XCTAssertTrue(f.contains { $0.title.contains("/dev/null") && $0.severity == .high })
    }

    // MARK: - Post-quantum key exchange

    private let macDefaultKex = ["ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]
    private let pqFirstKex = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "ecdh-sha2-nistp256"]

    func testKexAlgorithmsParsedFromSSHG() {
        let out = "user oliv\nhostname x\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nport 22\n"
        XCTAssertEqual(SSHCheckup.kexAlgorithms(fromSSHG: out), ["mlkem768x25519-sha256", "curve25519-sha256"])
        XCTAssertEqual(SSHCheckup.kexAlgorithms(fromSSHG: "Pseudo-terminal will not be allocated\n"), [])
    }

    func testClassicalKexFirstIsFlaggedWithThePrependFix() {
        let f = SSHCheckup.keyExchangeFinding(defaultKex: macDefaultKex, hostKex: [])
        XCTAssertEqual(f?.severity, .low)
        XCTAssertTrue(f?.title.contains("ecdh-sha2-nistp256") == true)
        XCTAssertEqual(f?.fix, .command("KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512"))
    }

    func testNoPostQuantumKexAtAllIsFlagged() {
        let f = SSHCheckup.keyExchangeFinding(defaultKex: ["curve25519-sha256"], hostKex: [])
        XCTAssertTrue(f?.title.contains("can't negotiate") == true)
    }

    func testPostQuantumFirstIsClean() {
        XCTAssertNil(SSHCheckup.keyExchangeFinding(defaultKex: pqFirstKex,
                                                    hostKex: [(alias: "gh", kex: pqFirstKex)]))
        // sntrup761 counts too.
        XCTAssertNil(SSHCheckup.keyExchangeFinding(defaultKex: ["sntrup761x25519-sha512@openssh.com"], hostKex: []))
    }

    func testHostOverridingThePostQuantumDefaultIsNamed() {
        let f = SSHCheckup.keyExchangeFinding(defaultKex: pqFirstKex, hostKex: [
            (alias: "gh", kex: pqFirstKex), (alias: "old-box", kex: ["diffie-hellman-group14-sha256"])])
        XCTAssertTrue(f?.title.hasPrefix("1 host") == true)
        XCTAssertTrue(f?.detail.contains("old-box") == true)
        XCTAssertFalse(f?.detail.contains("“gh”") == true)
    }

    func testUnknownKexReportsNothing() {
        // ssh -G failed: no list, so nothing to say.
        XCTAssertNil(SSHCheckup.keyExchangeFinding(defaultKex: [], hostKex: [(alias: "x", kex: [])]))
    }
}
