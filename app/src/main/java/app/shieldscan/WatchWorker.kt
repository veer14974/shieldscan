package app.shieldscan

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/** Checks new apps every 15 minutes (the shortest interval Android allows) and rescans everything daily. */
class WatchWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        if (inputData.getBoolean(FULL, false)) {
            if (ScanRepository.state.value.scannedAt == 0L && ScanRepository.state.value.loaded) return Result.success() // wait for the user's first scan
            ScanRepository.scanAll(true)
        } else { ScanRepository.scanChanged(); ScanRepository.freshLists() }
        app.shieldscan.watch.Watches.sync()
        return Result.success()
    }

    companion object {
        private const val FULL = "full"
        fun schedule(c: Context) {
            val wm = WorkManager.getInstance(c)
            wm.enqueueUniquePeriodicWork("new-apps", ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<WatchWorker>(15, TimeUnit.MINUTES).build())
            wm.enqueueUniquePeriodicWork("daily", ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<WatchWorker>(1, TimeUnit.DAYS).setInitialDelay(12, TimeUnit.HOURS)
                    .setInputData(androidx.work.workDataOf(FULL to true))
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).setRequiresBatteryNotLow(true).build()).build())
        }
    }
}
