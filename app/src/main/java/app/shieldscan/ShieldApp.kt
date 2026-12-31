package app.shieldscan

import android.app.Application

class ShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        app.shieldscan.watch.Watches.init(this)
        ScanRepository.init(this)
        WatchWorker.schedule(this)
        GuardService.start(this) // re-arm real-time protection if the user left it on
    }
}
