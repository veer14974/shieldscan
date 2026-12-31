package app.shieldscan

import android.app.Application
import android.os.Handler
import android.os.Looper

class ShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        app.shieldscan.links.Links.init(this)
        app.shieldscan.watch.Watches.init(this)
        ScanRepository.init(this)
        WatchWorker.schedule(this)
        // Re-arm real-time protection if the user left it on, once any screen that is opening has been drawn.
        Handler(Looper.getMainLooper()).postDelayed({ GuardService.start(this) }, 3000)
    }
}
