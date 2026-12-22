import Foundation

struct Failure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct RuntimeReport: Decodable {
    struct Install: Decodable {
        let source: String
        let root: String
        let version: String?
        let checked: Bool
        let homebrew_update: String?
    }
    let data: [Install]
    let warnings: [String]
}

struct Offer: Equatable {
    let prefix: String
    let current: String
    let target: String
    var key: String { "\(prefix)/node/\(current)/\(target)" }

    static func version(_ text: String) -> [UInt32]? {
        let parts = text.split(separator: ".").compactMap { UInt32($0) }
        return parts.count == 3 && parts.map(String.init).joined(separator: ".") == text ? parts : nil
    }

    static func select(_ report: RuntimeReport, prefix: String) throws -> Offer? {
        let candidates = report.data.filter {
            $0.source == "Homebrew node" && $0.root.hasPrefix(prefix + "/Cellar/node/")
        }
        guard candidates.count == 1, let row = candidates.first,
              row.checked, let current = row.version, let from = version(current) else {
            throw Failure("Cannot verify the Homebrew node formula at \(prefix). Check the runtime report.")
        }
        guard let target = row.homebrew_update else { return nil }
        guard let to = version(target), to[0] == from[0], from.lexicographicallyPrecedes(to) else {
            throw Failure("The release is outside the installed Node.js major version.")
        }
        return Offer(prefix: prefix, current: current, target: target)
    }

    func verifyFormula(_ data: Data) throws {
        struct Result: Decodable {
            struct Formula: Decodable {
                struct Versions: Decodable { let stable: String }
                let name: String
                let tap: String
                let pinned: Bool
                let linked_keg: String?
                let versions: Versions
            }
            let formulae: [Formula]
        }
        let list = try JSONDecoder().decode(Result.self, from: data).formulae
        guard list.count == 1, let f = list.first, f.name == "node", f.tap == "homebrew/core",
              !f.pinned, f.linked_keg?.split(separator: "_").first.map(String.init) == current,
              f.versions.stable == target else {
            throw Failure("Homebrew's target, linked version, or pin changed. Check for updates again.")
        }
    }
}

enum Local {
    static let home = FileManager.default.homeDirectoryForCurrentUser.path
    static let state = home + "/Library/Application Support/pkgwatch"
    static let pkgw = state + "/bin/pkgw"
    static let prefix = FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/brew") ? "/opt/homebrew" : "/usr/local"
    static let brew = prefix + "/bin/brew"

    // No shell, project working directory, user-supplied program, or command from a feed.
    static func run(_ executable: String, _ arguments: [String], ok: [Int32] = [0]) throws -> Data {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: executable)
        task.arguments = arguments
        task.currentDirectoryURL = URL(fileURLWithPath: "/")
        task.environment = ["HOME":home, "PATH":"\(prefix)/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "USER":NSUserName(), "LANG":"en_US.UTF-8", "PKGW_STATE_DIR":state,
            "HOMEBREW_NO_AUTO_UPDATE":"1", "HOMEBREW_NO_ANALYTICS":"1",
            "HOMEBREW_NO_INSTALL_CLEANUP":"1", "HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK":"1"]
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardInput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        try task.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationReason == .exit && ok.contains(task.terminationStatus) else {
            throw Failure("\(task.executableURL!.lastPathComponent) \(arguments.first ?? "") failed (\(task.terminationStatus)). Check the current installation before retrying.")
        }
        return data
    }

    static func report(online: Bool) throws -> RuntimeReport {
        let args = ["runtimes","--json"] + (online ? [] : ["--offline"])
        let data = try run(pkgw, args, ok: [0,1,4])
        return try JSONDecoder().decode(RuntimeReport.self, from: data)
    }

    static func check(online: Bool) throws -> Offer? {
        try Offer.select(report(online: online), prefix: prefix)
    }

    // Called only from the explicit Update now response in the foreground UI.
    static func install(_ offer: Offer) throws {
        guard offer.prefix == prefix, try check(online: true) == offer else {
            throw Failure("The Node.js offer changed or expired. Run Check for Node.js updates again.")
        }
        try offer.verifyFormula(run(brew, ["info","--json=v2","--formula","node"]))
        _ = try run(brew, ["upgrade","--formula","node"])
        let after = try report(online: false)
        guard after.data.contains(where: { $0.source == "Homebrew node" &&
            $0.root.hasPrefix(prefix + "/Cellar/node/") && $0.version == offer.target }) else {
            throw Failure("Homebrew finished, but pkgwatch could not verify Node.js \(offer.target). Check the runtime report.")
        }
    }
}
