import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

struct ProcessInfoOut: Codable {
    let pid: Int32
    let bundleIdentifier: String?
    let localizedName: String?
    let executableURL: String?
    let bundleURL: String?
    let isActive: Bool
    let isHidden: Bool
    let launchDate: String?
    let focusedWindowTitle: String?
}

struct WindowBoundsOut: Codable {
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct WindowInfoOut: Codable {
    let windowNumber: Int
    let ownerPID: Int32
    let ownerName: String
    let title: String
    let layer: Int
    let zOrder: Int
    let isOnscreen: Bool
    let alpha: Double
    let bounds: WindowBoundsOut
}

struct AxNodeOut: Codable {
    let role: String?
    let title: String?
    let identifier: String?
    let description: String?
    let valueSummary: String?
    let depth: Int
}

struct ProbeOutput: Codable {
    let ok: Bool
    let axTrusted: Bool
    let frontmostPID: Int32?
    let frontmostBundleID: String?
    let processes: [ProcessInfoOut]
    let windows: [WindowInfoOut]
    let axTree: [AxNodeOut]?
    let error: String?
}

func axStringAttr(_ el: AXUIElement, _ attr: CFString) -> String? {
    var val: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, attr, &val)
    guard err == .success, let v = val else { return nil }
    if let s = v as? String {
        return s
    }
    if let n = v as? NSNumber {
        return n.stringValue
    }
    return nil
}

func focusedWindowTitleForPid(_ pid: Int32, axTrusted: Bool) -> String? {
    guard axTrusted else { return nil }
    let appEl = AXUIElementCreateApplication(pid)
    var winRef: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(appEl, kAXFocusedWindowAttribute as CFString, &winRef)
    guard err == .success, let w = winRef else { return nil }
    let winEl = w as! AXUIElement
    return axStringAttr(winEl, kAXTitleAttribute as CFString)
}

func dumpAxTree(pid: Int32, maxDepth: Int = 6, maxNodes: Int = 250) -> [AxNodeOut] {
    var nodes: [AxNodeOut] = []
    let root = AXUIElementCreateApplication(pid)

    func walk(_ el: AXUIElement, _ depth: Int) {
        if depth > maxDepth || nodes.count >= maxNodes {
            return
        }
        let role = axStringAttr(el, kAXRoleAttribute as CFString)
        let title = axStringAttr(el, kAXTitleAttribute as CFString)
        let ident = axStringAttr(el, kAXIdentifierAttribute as CFString)
        let desc = axStringAttr(el, kAXDescriptionAttribute as CFString)
        var valSummary: String? = nil
        if role == "AXSecureTextField" {
            valSummary = "[REDACTED_SECURE_FIELD]"
        } else if let rawVal = axStringAttr(el, kAXValueAttribute as CFString) {
            let trimmed = rawVal.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                valSummary = String(trimmed.prefix(120))
            }
        }
        if role != nil || title != nil || ident != nil || desc != nil || valSummary != nil {
            nodes.append(
                AxNodeOut(
                    role: role,
                    title: title,
                    identifier: ident,
                    description: desc,
                    valueSummary: valSummary,
                    depth: depth
                )
            )
        }
        var childrenRef: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &childrenRef)
        if err == .success, let children = childrenRef as? [AXUIElement] {
            for child in children {
                if nodes.count >= maxNodes { break }
                walk(child, depth + 1)
            }
        }
    }

    walk(root, 0)
    return nodes
}

func run() {
    let args = CommandLine.arguments
    var filterName: String? = nil
    var axPid: Int32? = nil
    var axDump = false

    var i = 1
    while i < args.count {
        let arg = args[i]
        if arg == "--filter-name", i + 1 < args.count {
            filterName = args[i + 1]
            i += 2
        } else if arg == "--pid", i + 1 < args.count {
            axPid = Int32(args[i + 1])
            i += 2
        } else if arg == "--ax-dump" {
            axDump = true
            i += 1
        } else {
            i += 1
        }
    }

    let axTrusted = AXIsProcessTrusted()
    let iso = ISO8601DateFormatter()
    let ws = NSWorkspace.shared
    let frontApp = ws.frontmostApplication

    var procList: [ProcessInfoOut] = []
    for app in ws.runningApplications {
        let name = app.localizedName ?? ""
        let bid = app.bundleIdentifier ?? ""
        let exe = app.executableURL?.path ?? ""
        if let f = filterName, !f.isEmpty {
            let needle = f.lowercased()
            if !name.lowercased().contains(needle)
                && !bid.lowercased().contains(needle)
                && !exe.lowercased().contains(needle)
            {
                continue
            }
        }
        if let targetPid = axPid, app.processIdentifier != targetPid {
            continue
        }
        let launchStr = app.launchDate.map { iso.string(from: $0) }
        let focusedTitle = focusedWindowTitleForPid(app.processIdentifier, axTrusted: axTrusted)
        procList.append(
            ProcessInfoOut(
                pid: app.processIdentifier,
                bundleIdentifier: app.bundleIdentifier,
                localizedName: app.localizedName,
                executableURL: app.executableURL?.path,
                bundleURL: app.bundleURL?.path,
                isActive: app.isActive,
                isHidden: app.isHidden,
                launchDate: launchStr,
                focusedWindowTitle: focusedTitle
            )
        )
    }

    var winList: [WindowInfoOut] = []
    if let rawWindows = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] {
        for (zIdx, w) in rawWindows.enumerated() {
            let ownerPid = (w[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? -1
            let ownerName = (w[kCGWindowOwnerName as String] as? String) ?? ""
            let title = (w[kCGWindowName as String] as? String) ?? ""
            if let f = filterName, !f.isEmpty {
                let needle = f.lowercased()
                if !ownerName.lowercased().contains(needle) && !title.lowercased().contains(needle) {
                    continue
                }
            }
            if let targetPid = axPid, ownerPid != targetPid {
                continue
            }
            let winNum = (w[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
            let layer = (w[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
            let onscreen = (w[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? false
            let alpha = (w[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
            let bdict = (w[kCGWindowBounds as String] as? [String: Any]) ?? [:]
            let bounds = WindowBoundsOut(
                x: (bdict["X"] as? NSNumber)?.doubleValue ?? 0.0,
                y: (bdict["Y"] as? NSNumber)?.doubleValue ?? 0.0,
                width: (bdict["Width"] as? NSNumber)?.doubleValue ?? 0.0,
                height: (bdict["Height"] as? NSNumber)?.doubleValue ?? 0.0
            )
            winList.append(
                WindowInfoOut(
                    windowNumber: winNum,
                    ownerPID: ownerPid,
                    ownerName: ownerName,
                    title: title,
                    layer: layer,
                    zOrder: zIdx,
                    isOnscreen: onscreen,
                    alpha: alpha,
                    bounds: bounds
                )
            )
        }
    }

    var axTreeOut: [AxNodeOut]? = nil
    if axDump, let targetPid = axPid, axTrusted {
        axTreeOut = dumpAxTree(pid: targetPid)
    }

    let out = ProbeOutput(
        ok: true,
        axTrusted: axTrusted,
        frontmostPID: frontApp?.processIdentifier,
        frontmostBundleID: frontApp?.bundleIdentifier,
        processes: procList,
        windows: winList,
        axTree: axTreeOut,
        error: nil
    )

    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? encoder.encode(out), let jsonStr = String(data: data, encoding: .utf8) {
        print(jsonStr)
    } else {
        print("{\"ok\":false,\"error\":\"Failed to encode probe JSON\"}")
        exit(1)
    }
}

run()
