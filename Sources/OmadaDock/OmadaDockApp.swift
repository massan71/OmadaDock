import SwiftUI

@main
struct OmadaDockApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        MenuBarExtra {
            MenuView().environmentObject(model)
        } label: {
            MenuBarLabel(symbol: model.statusSymbol)
        }
        .menuBarExtraStyle(.window)

        Window("Impostazioni OmadaDock", id: "settings") {
            SettingsView().environmentObject(model)
                .onAppear {
                    NSApp.activate(ignoringOtherApps: true)
                    NSApp.windows.first { $0.identifier?.rawValue == "settings" }?.makeKeyAndOrderFront(nil)
                }
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)
    }
}

/// Icona della barra dei menu. Con l'argomento --settings apre subito le Impostazioni (utile al primo avvio e per i test).
struct MenuBarLabel: View {
    let symbol: String
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(systemName: symbol)
            .task {
                if CommandLine.arguments.contains("--settings") {
                    openWindow(id: "settings")
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
    }
}
