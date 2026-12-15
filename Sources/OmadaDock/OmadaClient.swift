import Foundation

struct OmadaError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Accepts self-signed certificates ONLY for the controller's host, and only if the user enabled it.
final class TrustDelegate: NSObject, URLSessionDelegate {
    let trustedHost: String?
    init(trustedHost: String?) { self.trustedHost = trustedHost }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let host = trustedHost, challenge.protectionSpace.host == host,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

typealias JSON = [String: Any]

enum OmadaAuthMode: String, CaseIterable, Identifiable {
    case openAPI
    case localAccount
    var id: String { rawValue }
    var title: String { self == .openAPI ? "Open API (Client ID/Secret)" : "Local account (username/password)" }

    /// Also accepts the labels saved by earlier versions, which used the Italian title as the stored value.
    init?(stored: String) {
        switch stored {
        case "openAPI", "Open API (Client ID/Secret)": self = .openAPI
        case "localAccount", "Account locale (utente/password)": self = .localAccount
        default: return nil
        }
    }
}

/// Omada controller client. Two modes:
/// - Open API (client credentials): /openapi/v1/{omadacId}/...
/// - Local account: the same internal API the web interface uses, /{omadacId}/api/v2/...
actor OmadaClient {
    let baseURL: URL
    let omadacId: String
    let mode: OmadaAuthMode
    private let user: String      // Client ID or username
    private let secret: String    // Client Secret or password
    private let session: URLSession
    private var token: String?
    private var tokenExpiry = Date.distantPast

    init(baseURL: URL, omadacId: String, mode: OmadaAuthMode, user: String, secret: String, allowSelfSigned: Bool) {
        self.baseURL = baseURL
        self.omadacId = omadacId
        self.mode = mode
        self.user = user
        self.secret = secret
        let delegate = TrustDelegate(trustedHost: allowSelfSigned ? baseURL.host : nil)
        let cfg = URLSessionConfiguration.ephemeral   // session cookie kept in memory only
        cfg.timeoutIntervalForRequest = 20
        self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    /// Public controller info (no sign-in needed): includes omadacId and version.
    static func controllerInfo(baseURL: URL, allowSelfSigned: Bool) async throws -> JSON {
        let delegate = TrustDelegate(trustedHost: allowSelfSigned ? baseURL.host : nil)
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: baseURL.appendingPathComponent("api/info"))
        req.timeoutInterval = 15
        let (data, _) = try await session.data(for: req)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? JSON,
              let result = obj["result"] as? JSON else {
            throw OmadaError(message: "The controller did not answer on /api/info: check the URL and port")
        }
        return result
    }

    // MARK: Auth

    private func accessToken() async throws -> String {
        if let token, Date() < tokenExpiry { return token }
        let path = mode == .openAPI ? "openapi/authorize/token" : "\(omadacId)/api/v2/login"
        var comps = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if mode == .openAPI { comps.queryItems = [URLQueryItem(name: "grant_type", value: "client_credentials")] }
        var req = URLRequest(url: comps.url!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let bodyObj: JSON = mode == .openAPI
            ? ["omadacId": omadacId, "client_id": user, "client_secret": secret]
            : ["username": user, "password": secret]
        req.httpBody = try JSONSerialization.data(withJSONObject: bodyObj)
        let result = try await send(req)
        guard let r = result as? JSON, let t = (r["accessToken"] ?? r["token"]) as? String else {
            throw OmadaError(message: "Unexpected sign-in response")
        }
        token = t
        // Open API: expires after expiresIn; local account: renewed every 20 minutes to be safe.
        let expiresIn = (r["expiresIn"] as? Double) ?? (mode == .openAPI ? 7200 : 1320)
        tokenExpiry = Date().addingTimeInterval(expiresIn - 120)
        return t
    }

    /// Runs the request and returns the `result` field, checking `errorCode`.
    private func send(_ req: URLRequest) async throws -> Any? {
        let (data, resp) = try await session.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? JSON else {
            throw OmadaError(message: "HTTP \(status): non-JSON response from \(req.url?.path ?? "")")
        }
        let code = (obj["errorCode"] as? Int) ?? 0
        if code != 0 {
            let msg = obj["msg"] as? String ?? "unknown error"
            throw OmadaError(message: "Omada \(code): \(msg) [\(req.url?.path ?? "")]")
        }
        return obj["result"]
    }

    private func get(_ path: String, query: [String: String] = [:]) async throws -> Any? {
        let t = try await accessToken()
        var comps = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { comps.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
        var req = URLRequest(url: comps.url!)
        if mode == .openAPI {
            req.setValue("AccessToken=\(t)", forHTTPHeaderField: "Authorization")
        } else {
            req.setValue(t, forHTTPHeaderField: "Csrf-Token")   // plus the session cookie, handled by URLSession
        }
        return try await send(req)
    }

    /// Downloads every page of a paginated endpoint ({data, totalRows}).
    private func getAll(_ path: String, extra: [String: String] = [:], pageSize: Int = 200, maxPages: Int = 20) async throws -> [JSON] {
        var out: [JSON] = []
        for page in 1...maxPages {
            var q = extra
            if mode == .openAPI { q["page"] = "\(page)"; q["pageSize"] = "\(pageSize)" }
            else { q["currentPage"] = "\(page)"; q["currentPageSize"] = "\(pageSize)" }
            let r = try await get(path, query: q)
            if let list = r as? [JSON] { return list }   // some v2 endpoints are not paginated
            let rows = (r as? JSON)?["data"] as? [JSON] ?? []
            out += rows
            let total = (r as? JSON)?["totalRows"] as? Int ?? out.count
            if rows.isEmpty || out.count >= total { break }
        }
        return out
    }

    // MARK: Endpoint

    private var prefix: String { mode == .openAPI ? "openapi/v1/\(omadacId)" : "\(omadacId)/api/v2" }

    func sites() async throws -> [JSON] { try await getAll("\(prefix)/sites") }
    func devices(site: String) async throws -> [JSON] { try await getAll("\(prefix)/sites/\(site)/devices") }
    /// Wi-Fi networks: first the WLAN groups, then the SSIDs of each group.
    func ssids(site: String) async throws -> [JSON] {
        let base = mode == .openAPI ? "\(prefix)/sites/\(site)/wireless-network/wlans" : "\(prefix)/sites/\(site)/setting/wlans"
        var out: [JSON] = []
        for g in try await getAll(base) {
            guard let gid = (g["id"] ?? g["wlanId"]) as? String else { continue }
            for var ssid in try await getAll("\(base)/\(gid)/ssids") {
                ssid["wlanGroup"] = g["name"] ?? gid
                // The Wi-Fi password must not stay in memory nor reach the log or the AI: keep only its length.
                if var psk = ssid["pskSetting"] as? JSON {
                    if let key = psk.removeValue(forKey: "securityKey") as? String { ssid["pskKeyLength"] = key.count }
                    ssid["pskSetting"] = psk
                }
                for k in ["radiusSetting", "ppskSetting", "entSetting"] { ssid.removeValue(forKey: k) }
                out.append(ssid)
            }
        }
        return out
    }

    func clients(site: String) async throws -> [JSON] {
        try await getAll("\(prefix)/sites/\(site)/clients", extra: mode == .localAccount ? ["filters.active": "true"] : [:])
    }
}
