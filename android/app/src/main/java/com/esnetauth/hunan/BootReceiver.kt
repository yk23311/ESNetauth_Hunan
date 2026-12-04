package com.esnetauth.hunan

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!ConfigStore.isAuthEnabled(context)) {
            Log.i(TAG, "Boot completed: auth disabled in config, skipping service start")
            return
        }
        val serviceIntent = Intent(context, ESNetauthService::class.java).apply {
            action = ESNetauthService.ACTION_START
        }
        try {
            context.startForegroundService(serviceIntent)
            Log.i(TAG, "Boot completed: started ESNetauthService")
        } catch (e: Exception) {
            Log.e(TAG, "Boot completed: failed to start ESNetauthService", e)
        }
    }

    companion object {
        private const val TAG = "ESNetauthBootReceiver"
    }
}
