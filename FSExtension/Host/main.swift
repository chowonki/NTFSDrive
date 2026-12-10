import AppKit

// Stand-in host while the extension is developed: it only carries the FSKit extension.
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { app.terminate(nil) }
app.run()
