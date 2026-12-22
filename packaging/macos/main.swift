import AppKit

private let defaults = UserDefaults.standard
private let snooze = "deferredUntil"
private let lastOffer = "lastOffer"
private let muted = "muteReleasePrompts"

final class MenuController: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let icon = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private let worker = DispatchQueue(label: "pkgwatch.jobs", qos: .utility)
    private var busy = false
    private var prompting = false
    private var available: Offer?
    private var reportWindow: NSWindow?
    private var status = NSMenuItem()
    private var release = NSMenuItem()
    private var pause = NSMenuItem()
    private var scheduleItem = NSMenuItem()
    private var frequencyItem = NSMenuItem()
    private var frequency: ScanSchedule.Frequency?
    private var scheduleState: ScanSchedule.State?
    private var timer: Timer?

    @discardableResult
    private func item(_ title: String, _ action: Selector? = nil, _ symbol: String? = nil) -> NSMenuItem {
        let entry = NSMenuItem(title: title, action: action, keyEquivalent: "")
        entry.target = self
        if let symbol { entry.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
        entry.isEnabled = action != nil
        menu.addItem(entry)
        return entry
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.autoenablesItems = false
        menu.delegate = self
        item("pkgwatch").attributedTitle = NSAttributedString(string:"pkgwatch", attributes:[.font:NSFont.boldSystemFont(ofSize:14)])
        status = item("Reading last scan…")
        menu.addItem(.separator())
        item("Scan now", #selector(scan), "arrow.clockwise")
        scheduleItem = item("Checking automatic scans…", #selector(toggleSchedule))
        frequencyItem = item("Scan frequency", nil, "calendar")
        let choices = NSMenu(title:"Scan frequency")
        for option in ScanSchedule.Frequency.allCases {
            let choice = choices.addItem(withTitle:option.title, action:#selector(changeFrequency(_:)), keyEquivalent:"")
            choice.target = self
            choice.tag = option.rawValue
        }
        frequencyItem.submenu = choices
        refreshSchedule()
        item("View vulnerabilities", #selector(findings), "list.bullet.rectangle")
        item("Check runtime exposure", #selector(exposure), "network")
        item("Fix now…", #selector(fix), "wrench.and.screwdriver")
        menu.addItem(.separator())
        release = item("Check for Node.js updates…", #selector(checkNow), "arrow.down.circle")
        item("Node.js runtime report", #selector(runtimes), "terminal")
        menu.addItem(.separator())
        item("Last scan status", #selector(lastScan), "clock")
        item("Test notification", #selector(test), "bell")
        let settings = NSMenu(title:"Settings")
        pause = NSMenuItem(title:"Automatic Node.js reminders", action:#selector(toggle), keyEquivalent:"")
        pause.target = self
        settings.addItem(pause)
        settings.addItem(withTitle:"About monitoring…", action:#selector(about), keyEquivalent:"").target = self
        let settingsItem = item("Settings", nil, "gearshape")
        settingsItem.submenu = settings
        settingsItem.isEnabled = true
        menu.addItem(.separator())
        item("Quit pkgwatch menu", #selector(quit), "power")
        icon.menu = menu
        updateIcon()
        refreshStatus()
        automaticCheck()
        timer = Timer.scheduledTimer(withTimeInterval: 900, repeats:true) { [weak self] _ in
            self?.refreshStatus()
            self?.automaticCheck()
        }
    }

    private func updateIcon() {
        let symbol = busy ? "arrow.triangle.2.circlepath" : available == nil ? "shield" : "exclamationmark.shield"
        icon.button?.image = NSImage(systemSymbolName:symbol, accessibilityDescription:"pkgwatch")
        icon.button?.toolTip = busy ? "pkgwatch is working" : "pkgwatch · Package security"
        release.title = available.map { "Update Node.js to \($0.target)…" } ?? "Check for Node.js updates…"
        pause.state = defaults.bool(forKey:muted) ? .off : .on
        for entry in menu.items where entry.action != nil { entry.isEnabled = !busy && !prompting }
        scheduleItem.isEnabled = scheduleState != nil && !busy && !prompting
        frequencyItem.isEnabled = scheduleItem.isEnabled && frequency != nil && scheduleState != .disabledWhileLoaded
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshSchedule()
        refreshStatus()
    }

    private func displaySchedule(_ state: ScanSchedule.State?) {
        scheduleState = state
        scheduleItem.title = state?.action ?? "Automatic scans unavailable"
        let symbol = state.map { $0.loaded ? "pause.circle" : "play.circle" }
        scheduleItem.image = NSImage(systemSymbolName: symbol ?? "exclamationmark.circle", accessibilityDescription:nil)
        scheduleItem.toolTip = state.map { $0.loaded ?
            "Stop scheduled scans and daily digests until resumed." :
            "Scan immediately, at login and at the selected interval."
        } ?? "Check the pkgwatch alerts login item."
        updateIcon()
    }

    private func refreshSchedule() {
        worker.async {
            let state = try? ScanSchedule.scanner.read()
            let frequency = try? ScanSchedule.scanner.frequency()
            DispatchQueue.main.async {
                self.frequency = frequency
                for item in self.frequencyItem.submenu?.items ?? [] {
                    item.state = item.tag == frequency?.rawValue ? .on : .off
                }
                self.displaySchedule(state)
            }
        }
    }

    @objc private func changeFrequency(_ sender: NSMenuItem) {
        guard let state = scheduleState, let next = ScanSchedule.Frequency(rawValue:sender.tag),
              next != frequency else { return }
        if state == .active && message("Change scan frequency?",
            "Applying this schedule restarts the scanner and runs a scan now.",
            ["Cancel","Apply"]) != .alertSecondButtonReturn { return }
        job({
            defer { self.refreshSchedule() }
            try ScanSchedule.scanner.change(to:next, from:state)
        }) { _ in }
    }

    @objc private func toggleSchedule() {
        guard let state = scheduleState else { return }
        job({
            do { return try ScanSchedule.scanner.toggle(from: state) }
            catch { self.refreshSchedule(); throw error }
        }) { self.displaySchedule($0) }
    }

    private func refreshStatus() {
        worker.async {
            var title = "Last scan unavailable"
            if let data = try? Local.run(Local.pkgw,["findings","--tier","0","--json"],ok:[0,1]),
               let result = try? JSONSerialization.jsonObject(with:data) as? [String:Any],
               let row = result["data"] as? [String:Any], let stamp = row["scanned_at"] as? String {
                let formatter = ISO8601DateFormatter()
                formatter.formatOptions = [.withInternetDateTime,.withFractionalSeconds]
                if let date = formatter.date(from:stamp) ?? ISO8601DateFormatter().date(from:stamp) {
                    title = "Last scan · " + date.formatted(date:.abbreviated,time:.shortened) + " · " + (row["outcome"] as? String ?? "unknown")
                }
            }
            let label = title
            DispatchQueue.main.async { self.status.title = label }
        }
    }

    private func job<T>(_ task: @escaping () throws -> T, quiet: Bool = false, done: @escaping (T)->Void) {
        guard !busy && !prompting else { return }
        busy = true
        updateIcon()
        worker.async {
            let result = Result { try task() }
            DispatchQueue.main.async {
                self.busy = false
                self.updateIcon()
                switch result {
                case .success(let value): done(value)
                case .failure(let error):
                    self.refreshStatus()
                    if !quiet { self.message("pkgwatch could not finish",error.localizedDescription) }
                }
            }
        }
    }

    @discardableResult
    private func message(_ title:String, _ body:String, _ buttons:[String] = ["OK"]) -> NSApplication.ModalResponse {
        prompting = true
        updateIcon()
        defer { prompting = false; updateIcon() }
        let dialog = NSAlert()
        dialog.messageText = title
        dialog.informativeText = body
        dialog.icon = NSImage(systemSymbolName:"shield.lefthalf.filled",accessibilityDescription:"pkgwatch")
        for label in buttons { dialog.addButton(withTitle:label) }
        NSApp.activate(ignoringOtherApps:true)
        return dialog.runModal()
    }

    private func showReport(_ title:String, _ body:String) {
        let window = reportWindow ?? NSWindow(contentRect:NSRect(x:0,y:0,width:820,height:560),
            styleMask:[.titled,.resizable,.closable,.miniaturizable],backing:.buffered,defer:false)
        if reportWindow == nil { window.center() }
        reportWindow = window
        window.isReleasedWhenClosed = false
        window.title = "pkgwatch — " + title
        let scroll = NSTextView.scrollableTextView()
        let text = scroll.documentView as! NSTextView
        text.isEditable = false
        text.isSelectable = true
        text.usesFindBar = true
        text.font = NSFont.monospacedSystemFont(ofSize:13,weight:.regular)
        text.textContainerInset = NSSize(width:16,height:14)
        text.string = body
        window.contentView = scroll
        NSApp.activate(ignoringOtherApps:true)
        window.makeKeyAndOrderFront(nil)
    }

    private func report(_ title:String,_ args:[String]) {
        job({ String(decoding:try Local.run(Local.pkgw,args,ok:[0,1,4]),as:UTF8.self) }) {
            self.showReport(title,$0)
        }
    }

    @objc private func findings(){ report("Vulnerabilities",["alerts"]) }
    @objc private func exposure(){ report("Live exposure",["alerts","--exposure"]) }
    @objc private func runtimes(){ report("Node.js installations",["runtimes","--offline"]) }
    @objc private func lastScan(){ report("Last scheduled check",["schedule","status","--alerts"]) }
    @objc private func scan(){
        job({
            let output = try Local.run(Local.pkgw,["scan"],ok:[0,1,3,4])
            return String(decoding:output,as:UTF8.self)
        }) {
            self.refreshStatus()
            self.showReport("Scan results",$0)
            self.checkNow()
        }
    }
    @objc private func fix(){
        let answer = message("Review available fixes","Check Homebrew Node.js for a same-major update or review package fixes. Use Fix now on a package notification for its scoped repair plan.",["Cancel","Node.js update","Package fixes"])
        if answer == .alertSecondButtonReturn { checkNow() }
        if answer == .alertThirdButtonReturn { packageFixes() }
    }

    private struct Saved: Decodable {
        struct Alert: Decodable { let id: Int64; let title: String }
        let data: [Alert]
    }

    private func packageFixes() {
        job({
            let data = try Local.run(Local.pkgw,["alerts","--recent","--json"])
            return try JSONDecoder().decode(Saved.self,from:data).data
        }) { rows in
            guard !rows.isEmpty else {
                self.message("No saved alerts","The scheduled monitor saves alerts for review. You can still inspect the latest scan under View vulnerabilities.")
                return
            }
            let select = NSPopUpButton(frame:NSRect(x:0,y:0,width:390,height:28))
            for row in rows { select.addItem(withTitle:"#\(row.id) · \(row.title)") }
            let dialog = NSAlert()
            dialog.messageText = "Review a saved alert"
            dialog.informativeText = "Only packages still matching the latest scan can be planned."
            dialog.accessoryView = select
            dialog.addButton(withTitle:"Review")
            dialog.addButton(withTitle:"Cancel")
            self.prompting = true
            NSApp.activate(ignoringOtherApps:true)
            let response = dialog.runModal()
            self.prompting = false
            guard response == .alertFirstButtonReturn, rows.indices.contains(select.indexOfSelectedItem) else {return}
            let id = String(rows[select.indexOfSelectedItem].id)
            self.job({
                String(decoding:try Local.run(Local.pkgw,["alerts","--id",id,"--fix-options"]),as:UTF8.self)
            }) { text in
                let parts = text.split(separator:"\n",maxSplits:1)
                guard parts.count == 2 else {return}
                if parts[0] == "plan" {
                    let answer = self.message("Review package fixes","Check public registry metadata and generate a repair plan? Files stay unchanged until you confirm the fingerprint in Terminal.",["Cancel","Review plan"])
                    if answer == .alertSecondButtonReturn { self.report("Repair plan",["plan","--alert",id]) }
                } else {
                    self.message("Fix options",String(parts[1]))
                }
            }
        }
    }
    @objc private func test(){
        message("pkgwatch · Test notification","The menu is running. This test makes no changes and does not dismiss real alerts.")
    }
    @objc private func about(){
        message("pkgwatch monitoring","Automatic scans run on resume, at login and at the selected interval. Changing frequency while paused keeps scans paused. Digests are checked during scans. Scan now and Node.js reminders work independently.")
    }
    @objc private func quit(){ if !busy { NSApp.terminate(nil) } }
    @objc private func toggle(){
        defaults.set(!defaults.bool(forKey:muted),forKey:muted)
        updateIcon()
        if !defaults.bool(forKey:muted) { automaticCheck() }
    }

    private func automaticCheck(){
        job({try Local.check(online:false)},quiet:true) { self.offer($0,manual:false) }
    }
    @objc private func checkNow(){
        job({try Local.check(online:true)}) { self.offer($0,manual:true) }
    }
    private func offer(_ update:Offer?,manual:Bool){
        available = update
        updateIcon()
        guard let update else {
            if manual { message("Homebrew Node.js","No newer same-major release was confirmed by both Node.js and Homebrew.") }
            return
        }
        if !manual && (defaults.bool(forKey:muted) ||
            (defaults.string(forKey:lastOffer)==update.key && defaults.double(forKey:snooze)>Date().timeIntervalSince1970)) {return}
        let answer = message("Node.js \(update.target) is available",
            "Homebrew node · \(update.current) → \(update.target)\n\nUpdate now runs brew upgrade --formula node. Homebrew may also update required dependencies. Your nvm installations and default version stay unchanged. Restart running Node.js services afterward.",
            ["Remind me later","Update now","Skip this version"])
        defaults.set(update.key,forKey:lastOffer)
        defaults.set(answer == .alertThirdButtonReturn ? Date.distantFuture.timeIntervalSince1970 : Date().addingTimeInterval(6*3600).timeIntervalSince1970,forKey:snooze)
        if answer == .alertSecondButtonReturn {
            status.title = "Updating Homebrew Node.js…"
            job({try Local.install(update)}) {
                self.available = nil
                self.updateIcon()
                self.refreshStatus()
                self.message("Node.js updated","pkgwatch verified Homebrew Node.js \(update.target). Your nvm installations are unchanged.")
            }
        }
    }
}

let application = NSApplication.shared
let controller = MenuController()
application.setActivationPolicy(.accessory)
application.delegate = controller
application.run()
