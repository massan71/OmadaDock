import Foundation

/// Analisi AI con Ollama (API nativa): Ollama Cloud https://ollama.com con API key,
/// oppure un Ollama locale http://localhost:11434 (la chiave si lascia vuota).
struct OllamaClient {
    let baseURL: URL
    let apiKey: String
    let model: String

    static let systemPrompt = """
    Sei un network security engineer esperto di TP-Link Omada. Ricevi in JSON:
    - "network": dispositivi gestiti e client connessi, dal controller Omada;
    - "securityFindings": risultati dei controlli automatici (firmware, produttori dei client contro le \
    vulnerabilità note, dispositivi nuovi o non identificati, configurazione Wi-Fi), già con una gravità;
    - "threats": vulnerabilità e advisory dal feed di threat intelligence Red Pill che citano \
    TP-Link/Omada o i modelli presenti in rete; "recentKEV" è il contesto generale delle vulnerabilità sfruttate.
    Rispondi in italiano, conciso, in Markdown semplice:
    1. **Stato generale** in una riga (OK / Attenzione / Critico).
    2. **Esposizione a minacce note**: per ogni voce in "threats", di' se riguarda davvero un modello \
    o firmware presente in rete, confrontando model e firmwareVersion; se non riesci a stabilirlo, dillo.
    3. **Controlli di sicurezza**: commenta i "securityFindings" più gravi, scarta i falsi positivi evidenti \
    (ad esempio una CVE di un prodotto che chiaramente non è in rete) e spiega perché.
    4. **Problemi di rete** in ordine di gravità: dispositivi offline, firmware da aggiornare, CPU/RAM alte, \
    client con segnale debole (RSSI < -70 dBm) o SNR basso, AP sovraccarichi, traffico anomalo.
    5. **Azioni consigliate**, concrete e numerate, in ordine di priorità.
    Non inventare CVE, versioni o dati che non sono nel JSON.
    """

    private func request(_ path: String) -> URLRequest {
        var req = URLRequest(url: baseURL.appendingPathComponent(path))
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !apiKey.isEmpty { req.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization") }
        return req
    }

    func analyze(payload: String, question: String?) async throws -> String {
        var user = "```json\n\(payload)\n```"
        if let q = question, !q.isEmpty { user += "\n\nDomanda specifica: \(q)" }
        var req = request("api/chat")
        req.httpMethod = "POST"
        req.timeoutInterval = 300
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "model": model,
            "stream": false,
            "messages": [["role": "system", "content": Self.systemPrompt], ["role": "user", "content": user]],
        ] as JSON)
        let obj = try await send(req)
        guard let text = (obj["message"] as? JSON)?["content"] as? String, !text.isEmpty else {
            throw OmadaError(message: "Risposta Ollama vuota o inattesa")
        }
        return text
    }

    /// Modelli disponibili (GET /api/tags).
    func models() async throws -> [String] {
        let obj = try await send(request("api/tags"))
        return ((obj["models"] as? [JSON]) ?? []).compactMap { ($0["name"] ?? $0["model"]) as? String }.sorted()
    }

    private func send(_ req: URLRequest) async throws -> JSON {
        let (data, resp) = try await URLSession.shared.data(for: req)
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? JSON ?? [:]
        guard (200..<300).contains(status) else {
            let msg = (obj["error"] as? String) ?? String(decoding: data.prefix(300), as: UTF8.self)
            throw OmadaError(message: "Ollama HTTP \(status): \(msg)")
        }
        return obj
    }
}
