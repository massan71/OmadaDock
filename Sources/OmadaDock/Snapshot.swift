import Foundation
import CryptoKit

/// Fotografia della rete, ridotta ai campi utili per l'analisi (meno token, meno dati personali).
struct NetworkSnapshot {
    var takenAt = Date()
    var sites: [SiteData] = []

    struct SiteData {
        let name: String
        let devices: [JSON]
        let clients: [JSON]
        var ssids: [JSON] = []
    }

    var deviceCount: Int { sites.reduce(0) { $0 + $1.devices.count } }
    var clientCount: Int { sites.reduce(0) { $0 + $1.clients.count } }

    /// Dispositivi non connessi (status 0 o statusCategory 0 nella Open API = disconnesso).
    var offlineDevices: [String] {
        sites.flatMap { s in
            s.devices.filter { d in
                let st = d["status"] as? Int ?? d["statusCategory"] as? Int ?? 1
                return st == 0
            }.map { d in "\(d["name"] as? String ?? d["mac"] as? String ?? "?") (\(s.name))" }
        }
    }

    static let deviceKeys = ["name", "type", "model", "status", "statusCategory", "ip", "mac", "cpuUtil", "memUtil",
                             "uptime", "firmwareVersion", "needUpgrade", "clientNum", "upgrade", "lastSeen"]
    static let clientKeys = ["name", "hostName", "mac", "ip", "ssid", "wireless", "signalLevel", "rssi", "snr",
                             "apName", "switchName", "port", "radioId", "wifiMode", "rxRate", "txRate",
                             "trafficDown", "trafficUp", "uptime", "activity", "guest", "vid", "networkName"]

    func compactJSON(anonymize: Bool) -> String {
        func slim(_ row: JSON, keys: [String]) -> JSON {
            var o: JSON = [:]
            for k in keys { if let v = row[k] { o[k] = v } }
            if anonymize {
                for k in ["mac", "name", "hostName", "ip"] {
                    if let s = o[k] as? String { o[k] = k == "ip" ? Self.maskIP(s) : Self.pseudonym(s) }
                }
            }
            return o
        }
        let payload: JSON = [
            "takenAt": ISO8601DateFormatter().string(from: takenAt),
            "sites": sites.map { s in [
                "site": s.name,
                "devices": s.devices.map { slim($0, keys: Self.deviceKeys) },
                "clients": s.clients.map { slim($0, keys: Self.clientKeys) },
            ] as JSON },
        ]
        let data = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    static func pseudonym(_ s: String) -> String {
        let h = SHA256.hash(data: Data(s.utf8)).prefix(3).map { String(format: "%02x", $0) }.joined()
        return "id-\(h)"
    }

    static func maskIP(_ ip: String) -> String {
        let p = ip.split(separator: ".")
        return p.count == 4 ? "x.x.\(p[2]).\(p[3])" : "masked"
    }
}
