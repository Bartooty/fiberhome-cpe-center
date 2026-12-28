package com.fiberhome.cpecenter.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.fiberhome.cpecenter.R
import com.fiberhome.cpecenter.collector.TrafficCollectorEngine
import com.fiberhome.cpecenter.cpe.FiberHomeApiClient
import com.fiberhome.cpecenter.db.TrafficDatabase
import com.fiberhome.cpecenter.server.LocalWebServer
import com.fiberhome.cpecenter.ui.MainActivity
import java.util.concurrent.ConcurrentHashMap

class CpeMonitorService : Service() {
    companion object {
        const val CHANNEL_MONITOR = "cpe_monitor"
        const val CHANNEL_ALERTS = "cpe_alerts"
        const val NOTIF_ID = 1001
        @Volatile var currentLanUrl: String = "http://127.0.0.1:8686"
    }

    private lateinit var db: TrafficDatabase
    private lateinit var engine: TrafficCollectorEngine
    private lateinit var server: LocalWebServer
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var lastNotifUpdateMs = 0L
    private val connectedWifiNetworks = ConcurrentHashMap.newKeySet<Network>()
    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var powerReceiverRegistered = false

    private val powerReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_POWER_CONNECTED) {
                engine.wakeFromStandby("检测到电源恢复充电，准备自动重连 CPE", boostSec = 240L)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createChannels()
        db = TrafficDatabase(applicationContext)
        val api = FiberHomeApiClient()
        engine = TrafficCollectorEngine(
            db = db,
            api = api,
            onAlert = { title, msg -> postAlert(title, msg) },
            onStatusUpdate = { st, todayBytes, txBps, rxBps ->
                val now = System.currentTimeMillis()
                if (now - lastNotifUpdateMs > 5000L) {
                    lastNotifUpdateMs = now
                    currentLanUrl = server.getLanUrl()
                    val text = "$st · 今日 ${fmtBytes(todayBytes)} · ↑${fmtBps(txBps)} ↓${fmtBps(rxBps)}"
                    updateMonitorNotification(text)
                }
            },
            onStandbyChanged = { inStandby ->
                if (inStandby) {
                    releaseLocks()
                    updateMonitorNotification("深度省电待机 · 已释放唤醒锁，等待来电或 Wi-Fi 自动唤醒")
                } else {
                    acquireLocks()
                    currentLanUrl = server.getLanUrl()
                    updateMonitorNotification("已恢复在线 · ${currentLanUrl}")
                }
            },
            isWifiConnected = { isWifiConnected() }
        )
        server = LocalWebServer(applicationContext, db, engine, 8686)
        try {
            server.start()
            currentLanUrl = server.getLanUrl()
        } catch (_: Exception) {
        }

        registerWakeListeners()
        acquireLocks()
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else 0
        ServiceCompat.startForeground(this, NOTIF_ID, buildMonitorNotification("正在启动采集 · ${currentLanUrl}"), fgType)
        engine.start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterWakeListeners()
        engine.stop()
        try { server.stop() } catch (_: Exception) {}
        try { db.close() } catch (_: Exception) {}
        releaseLocks()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun isWifiConnected(): Boolean {
        if (connectedWifiNetworks.isNotEmpty()) return true
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        } catch (_: Exception) {
            true
        }
    }

    private fun registerWakeListeners() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    connectedWifiNetworks.add(network)
                    engine.wakeFromStandby("检测到 Wi-Fi 恢复连接，立即尝试重连 CPE", boostSec = 120L)
                }

                override fun onLost(network: Network) {
                    connectedWifiNetworks.remove(network)
                }
            }
            cm.registerNetworkCallback(req, cb)
            wifiCallback = cb
        } catch (_: Exception) {
        }

        if (!powerReceiverRegistered) {
            try {
                ContextCompat.registerReceiver(
                    this,
                    powerReceiver,
                    IntentFilter(Intent.ACTION_POWER_CONNECTED),
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
                powerReceiverRegistered = true
            } catch (_: Exception) {
            }
        }
    }

    private fun unregisterWakeListeners() {
        wifiCallback?.let { cb ->
            try {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
            }
            wifiCallback = null
        }
        connectedWifiNetworks.clear()
        if (powerReceiverRegistered) {
            try {
                unregisterReceiver(powerReceiver)
            } catch (_: Exception) {
            }
            powerReceiverRegistered = false
        }
    }

    @Synchronized
    private fun acquireLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "FiberHomeCPE:MonitorLock").apply {
                    setReferenceCounted(false)
                }
            }
            wakeLock?.let { if (!it.isHeld) it.acquire() }
        } catch (_: Exception) {
        }

        try {
            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                @Suppress("DEPRECATION")
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm.createWifiLock(mode, "FiberHomeCPE:WifiLock").apply {
                    setReferenceCounted(false)
                }
            }
            wifiLock?.let { if (!it.isHeld) it.acquire() }
        } catch (_: Exception) {
        }
    }

    @Synchronized
    private fun releaseLocks() {
        try { wakeLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
        try { wifiLock?.let { if (it.isHeld) it.release() } } catch (_: Exception) {}
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_MONITOR, getString(R.string.channel_monitor), NotificationManager.IMPORTANCE_LOW)
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERTS, getString(R.string.channel_alerts), NotificationManager.IMPORTANCE_HIGH)
        )
    }

    private fun buildMonitorNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_MONITOR)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("烽火 CPE 流量中心运行中")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()
    }

    private fun updateMonitorNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildMonitorNotification(text))
    }

    private fun postAlert(title: String, msg: String) {
        val n = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(msg)
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify((System.currentTimeMillis() and 0x7FFF).toInt(), n)
    }

    private fun fmtBytes(b: Long): String = when {
        b >= 1_099_511_627_776L -> "%.2f TB".format(b / 1_099_511_627_776.0)
        b >= 1_073_741_824L -> "%.2f GB".format(b / 1_073_741_824.0)
        b >= 1_048_576L -> "%.1f MB".format(b / 1_048_576.0)
        else -> "%.0f KB".format(b / 1024.0)
    }

    private fun fmtBps(bps: Long): String = when {
        bps >= 1_048_576L -> "%.1f Mbps".format(bps / 1_048_576.0)
        bps >= 1024L -> "%.0f Kbps".format(bps / 1024.0)
        else -> "$bps bps"
    }
}
