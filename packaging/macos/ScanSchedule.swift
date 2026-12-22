import Foundation

struct ScanSchedule {
    let label: String
    let plist: String
    private var domain: String { "gui/\(getuid())" }
    private var service: String { domain + "/" + label }

    static let scanner = ScanSchedule(label: "pkgwatch.node-alerts",
        plist: Local.home + "/Library/LaunchAgents/pkgwatch.node-alerts.plist")

    enum Frequency: Int, CaseIterable {
        case sixHours = 6, daily = 24, weekly = 168
        var title: String {
            switch self {
            case .sixHours: return "Every 6 hours"
            case .daily: return "Daily"
            case .weekly: return "Weekly"
            }
        }
        var marker: String { "<!-- pkgwatch-managed: schedule v1 every=\(rawValue)h offset=0m -->" }
        var interval: String { "<key>StartInterval</key><integer>\(rawValue * 3600)</integer>" }
    }

    // Preserve the CLI ownership marker and keep schedule status in sync with launchd.
    func frequency() throws -> Frequency {
        let text = try String(contentsOfFile: plist, encoding: .utf8)
        guard let value = Frequency.allCases.first(where: { text.contains($0.marker) && text.contains($0.interval) })
        else { throw Failure("The scanner schedule has a custom format. No changes were made.") }
        return value
    }

    func change(to next: Frequency, from previous: State) throws {
        let url = URL(fileURLWithPath:plist)
        guard previous != .disabledWhileLoaded, try read() == previous,
              try url.resourceValues(forKeys:[.isSymbolicLinkKey]).isSymbolicLink == false else {
            throw Failure("Check the scanner login item and reopen the menu.")
        }
        let old = try frequency()
        guard old != next else { return }
        let original = try String(contentsOf:url, encoding:.utf8)
        let updated = original.replacingOccurrences(of:old.marker, with:next.marker)
            .replacingOccurrences(of:old.interval, with:next.interval)
        func dictionary(_ xml: String) throws -> NSDictionary {
            guard let dict = try PropertyListSerialization.propertyList(from:Data(xml.utf8), format:nil) as? NSDictionary
                else { throw Failure("Invalid scanner login item.") }
            return dict
        }
        let expected = try dictionary(original).mutableCopy() as! NSMutableDictionary
        expected["StartInterval"] = next.rawValue * 3600
        guard try dictionary(updated) == expected else { throw Failure("Invalid scanner interval.") }
        try updated.write(to:url, atomically:true, encoding:.utf8)
        var unloaded = false
        do {
            if previous == .active {
                try control("bootout", service)
                unloaded = true
                try control("bootstrap", domain, plist)
                unloaded = false
            }
            guard try frequency() == next, try read() == previous else {
                throw Failure("Could not verify the scan schedule.")
            }
        } catch {
            try original.write(to:url, atomically:true, encoding:.utf8)
            if unloaded { try control("bootstrap", domain, plist) }
            throw error
        }
    }

    enum State: Equatable {
        case active, paused, unloaded, disabledWhileLoaded

        var action: String {
            switch self {
            case .active: return "Pause automatic scans"
            case .paused: return "Resume automatic scans"
            case .unloaded: return "Start automatic scans"
            case .disabledWhileLoaded: return "Finish pausing automatic scans"
            }
        }
        var loaded: Bool { self == .active || self == .disabledWhileLoaded }
        var disabled: Bool { self == .paused || self == .disabledWhileLoaded }
    }

    @discardableResult
    private func control(_ args: String...) throws -> String {
        String(decoding: try Local.run("/bin/launchctl", args), as: UTF8.self)
    }

    func read() throws -> State {
        let data = try Data(contentsOf: URL(fileURLWithPath: plist))
        let agent = try PropertyListSerialization.propertyList(from: data, format:nil) as? [String:Any]
        guard agent?["Label"] as? String == label else { throw Failure("Invalid scanner login item.") }
        let overrides = try control("print-disabled", domain)
        guard overrides.contains("disabled services") else { throw Failure("Cannot read login item status.") }
        let disabled = overrides.split(separator:"\n").contains {
            $0.filter { !$0.isWhitespace } == "\"\(label)\"=>disabled"
        }
        let loaded = try control("list").split(separator:"\n").contains {
            $0.split(whereSeparator: { $0.isWhitespace }).last.map(String.init) == label
        }
        if loaded { return disabled ? .disabledWhileLoaded : .active }
        return disabled ? .paused : .unloaded
    }

    func toggle(from previous: State) throws -> State {
        guard try read() == previous else { throw Failure("The schedule changed. Reopen the menu and try again.") }
        if previous.loaded {
            if !previous.disabled { try control("disable", service) }
            do { try control("bootout", service) }
            catch {
                if !previous.disabled { _ = try? control("enable", service) }
                throw error
            }
        } else {
            if previous.disabled { try control("enable", service) }
            do { try control("bootstrap", domain, plist) }
            catch {
                if previous.disabled { _ = try? control("disable", service) }
                throw error
            }
        }
        let actual = try read()
        guard actual == (previous.loaded ? .paused : .active) else {
            throw Failure("Could not verify the new schedule. Reopen the menu to check its status.")
        }
        return actual
    }
}
