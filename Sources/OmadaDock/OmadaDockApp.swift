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

        Window("OmadaDock Settings", id: "settings") {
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

/// Menu bar icon. With the --settings argument it opens the settings window right away (handy on first launch and for testing).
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
