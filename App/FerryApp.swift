import SwiftUI

@main
struct FerryApp: App {
    /// Created in init, not lazily by a view, so a background relaunch builds it too.
    private let model: AppModel

    init() {
        model = AppModel()
    }

    var body: some Scene {
        WindowGroup {
            LiveHeartRateView()
                .environment(model)
        }
    }
}
