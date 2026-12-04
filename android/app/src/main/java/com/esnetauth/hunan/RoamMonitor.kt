package com.esnetauth.hunan

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.SupplicantState
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

object RoamMonitor {
    private const val TAG = "RoamMonitor"
    private const val LOG_FILE_NAME = "wifi-events.log"
    private const val LOG_BACKUP_NAME = "wifi-events.log.1"
    private const val MAX_LOG_BYTES = 1024L * 1024L // 1 MiB
    private const val POLL_INTERVAL_MS = 5_000L
    private const val RSSI_DELTA_THRESHOLD_DBM = 10
    private const val WRITE_QUEUE_CAPACITY = 512
    private const val RECENT_RING_CAPACITY = 16
    private const val INVALID_RSSI = -127
    private const val REDACTED_BSSID = "02:00:00:00:00:00"
    private const val ZERO_BSSID = "00:00:00:00:00:00"
    private const val UNKNOWN_SSID = "<unknown ssid>"

    private val TIME_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)

    private val lifecycleLock = Any()
    private val stateLock = Any()
    private val recentLock = Any()
    private val writerInitLock = Any()

    private val writeQueue = ArrayBlockingQueue<WriteItem>(WRITE_QUEUE_CAPACITY)
    private val recentLines = ArrayDeque<String>(RECENT_RING_CAPACITY)
    private val permissionDeniedLogged = AtomicBoolean(false)

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var running: Boolean = false

    @Volatile
    private var writerStarted: Boolean = false

    private var monitorThread: HandlerThread? = null
    private var monitorHandler: Handler? = null
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var wifiNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var defaultCallbackRegistered: Boolean = false
    private var wifiCallbackRegistered: Boolean = false
    private val registeredReceivers = mutableListOf<BroadcastReceiver>()

    // Tracked state for change-only emission (protected by stateLock)
    private var lastWifiStateLabel: String? = null
    private var lastWifiEnabled: Boolean? = null
    private var lastWifiNetworkDetailState: String? = null
    private var lastSupplicantKey: String? = null
    private var lastDefaultNetHandle: String? = null
    private var lastDefaultNetIfname: String = "<none>"
    private var lastWifiNetHandle: String? = null
    private var lastWifiNetIfname: String = "<none>"
    private var lastDefaultLinkProps: String? = null
    private var lastWifiLinkProps: String? = null
    private var lastDefaultCaps: String? = null
    private var lastWifiCaps: String? = null
    private var lastBssid: String? = null
    private var lastSsid: String? = null
    private var lastIpKey: String? = null
    private var lastLoggedRssi: Int? = null
    private var pendingRssiAfterBssidChange: Boolean = false
    private var lastObservedFreq: Int = 0
    private var lastObservedLinkSpeed: Int = 0
    private var lastPollAnomaly: String? = null
    private var latestWifiTransportInfo: WifiInfo? = null
    private var latestWifiNetwork: Network? = null

    private data class WriteItem(
        val file: File,
        val line: String,
    )

    private data class WifiSnapshot(
        val ssid: String,
        val bssid: String,
        val rssi: Int,
        val freqMhz: Int,
        val linkSpeedMbps: Int,
    )

    private data class LinkSnapshot(
        val ifname: String,
        val ifindex: Int,
        val ipv4Prefix: String,
        val gateway: String,
        val dnsCount: Int,
    ) {
        fun linkPropsSummary(): String =
            "if=${ifname.ifEmpty { "<none>" }}($ifindex) ip=${ipv4Prefix.ifEmpty { "<none>" }} " +
                "gw=${gateway.ifEmpty { "<none>" }} dns=$dnsCount"

        fun ipSummary(): String =
            "ip=${ipv4Prefix.ifEmpty { "<none>" }} gw=${gateway.ifEmpty { "<none>" }} " +
                "if=${ifname.ifEmpty { "<none>" }}($ifindex)"
    }

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!running) return
            try {
                runPollOnce()
            } catch (t: Throwable) {
                Log.w(TAG, "Poll failed", t)
            }
            val handler = monitorHandler
            if (running && handler != null) {
                try {
                    handler.postDelayed(this, POLL_INTERVAL_MS)
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun ensureContext(context: Context) {
        try {
            appContext = context.applicationContext
            ensureWriterThreadStarted()
        } catch (_: Throwable) {
        }
    }

    fun logFile(context: Context): File = File(ConfigStore.logsDir(context), LOG_FILE_NAME)

    fun start(context: Context) {
        try {
            val ctx = context.applicationContext
            appContext = ctx
            ensureWriterThreadStarted()

            synchronized(lifecycleLock) {
                if (running) return
                running = true
                resetTrackedState()

                val thread = HandlerThread("roam-monitor")
                thread.start()
                val handler = Handler(thread.looper)
                monitorThread = thread
                monitorHandler = handler

                registerConnectivityCallbacks(ctx, handler)
                registerWifiBroadcastReceivers(ctx, handler)

                handler.post {
                    if (running) {
                        try {
                            runPollOnce()
                        } catch (_: Throwable) {
                        }
                        try {
                            handler.postDelayed(pollRunnable, POLL_INTERVAL_MS)
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "start() failed", t)
        }
    }

    fun stop() {
        try {
            synchronized(lifecycleLock) {
                if (!running) return
                running = false

                val ctx = appContext
                val handler = monitorHandler
                val thread = monitorThread
                monitorHandler = null
                monitorThread = null

                try {
                    handler?.removeCallbacksAndMessages(null)
                } catch (_: Throwable) {
                }

                if (ctx != null) {
                    unregisterConnectivityCallbacks(ctx)
                    unregisterWifiBroadcastReceivers(ctx)
                } else {
                    defaultCallbackRegistered = false
                    wifiCallbackRegistered = false
                    defaultNetworkCallback = null
                    wifiNetworkCallback = null
                    registeredReceivers.clear()
                }

                try {
                    thread?.quitSafely()
                } catch (_: Throwable) {
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "stop() failed", t)
        }
    }

    fun note(tag: String, message: String) {
        try {
            val cleanTag = sanitizeField(tag).ifEmpty { "NOTE" }
            val cleanMsg = sanitizeField(message)
            emit(cleanTag, cleanMsg)
        } catch (_: Throwable) {
        }
    }

    fun logPermissionDeniedOnce(context: Context, deniedPermissions: Collection<String>) {
        try {
            if (deniedPermissions.isEmpty()) return
            ensureContext(context)
            if (permissionDeniedLogged.compareAndSet(false, true)) {
                val sorted = deniedPermissions.distinct().sorted().joinToString(",")
                note("PERM", "denied=$sorted (BSSID/SSID may be redacted)")
            }
        } catch (_: Throwable) {
        }
    }

    fun recentEvents(context: Context? = null, limit: Int = 3): List<String> {
        if (limit <= 0) return emptyList()
        return try {
            val memory = synchronized(recentLock) {
                if (recentLines.isEmpty()) {
                    emptyList()
                } else {
                    val list = recentLines.toList()
                    val from = (list.size - limit).coerceAtLeast(0)
                    list.subList(from, list.size)
                }
            }
            if (memory.isNotEmpty()) return memory

            val ctx = context?.applicationContext ?: appContext ?: return emptyList()
            val file = logFile(ctx)
            if (!file.exists() || !file.isFile) return emptyList()
            val tail = readLastNonBlankLines(file, limit)
            if (tail.isNotEmpty()) {
                synchronized(recentLock) {
                    if (recentLines.isEmpty()) {
                        for (line in tail) {
                            appendRecentLocked(line)
                        }
                    }
                }
            }
            tail
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun resetTrackedState() {
        synchronized(stateLock) {
            lastWifiStateLabel = null
            lastWifiEnabled = null
            lastWifiNetworkDetailState = null
            lastSupplicantKey = null
            lastDefaultNetHandle = null
            lastDefaultNetIfname = "<none>"
            lastWifiNetHandle = null
            lastWifiNetIfname = "<none>"
            lastDefaultLinkProps = null
            lastWifiLinkProps = null
            lastDefaultCaps = null
            lastWifiCaps = null
            lastBssid = null
            lastSsid = null
            lastIpKey = null
            lastLoggedRssi = null
            pendingRssiAfterBssidChange = false
            lastObservedFreq = 0
            lastObservedLinkSpeed = 0
            lastPollAnomaly = null
            latestWifiTransportInfo = null
            latestWifiNetwork = null
        }
    }

    private fun emit(event: String, detail: String) {
        val timestamp = try {
            LocalDateTime.now().format(TIME_FORMATTER)
        } catch (_: Throwable) {
            "0000-00-00 00:00:00.000"
        }
        val line = "$timestamp | ${sanitizeField(event)} | ${sanitizeField(detail)}"
        synchronized(recentLock) {
            appendRecentLocked(line)
        }
        val ctx = appContext ?: return
        ensureWriterThreadStarted()
        writeQueue.offer(WriteItem(logFile(ctx), line))
    }

    private fun appendRecentLocked(line: String) {
        while (recentLines.size >= RECENT_RING_CAPACITY) {
            recentLines.removeFirst()
        }
        recentLines.addLast(line)
    }

    private fun ensureWriterThreadStarted() {
        if (writerStarted) return
        synchronized(writerInitLock) {
            if (writerStarted) return
            writerStarted = true
            val thread = Thread({ writerLoop() }, "roam-monitor-writer")
            thread.isDaemon = true
            thread.start()
        }
    }

    private fun writerLoop() {
        while (true) {
            try {
                val item = writeQueue.take()
                appendLineWithRotation(item.file, item.line)
            } catch (_: InterruptedException) {
                // Keep daemon writer alive unless JVM exits
            } catch (_: Throwable) {
            }
        }
    }

    private fun appendLineWithRotation(file: File, line: String) {
        try {
            val parent = file.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            if (file.exists() && file.length() >= MAX_LOG_BYTES) {
                rotateLogFile(file)
            }
            FileOutputStream(file, true).use { out ->
                out.write((line + "\n").toByteArray(StandardCharsets.UTF_8))
                out.flush()
            }
        } catch (_: Throwable) {
        }
    }

    private fun rotateLogFile(file: File) {
        try {
            val parent = file.parentFile ?: return
            val backup = File(parent, LOG_BACKUP_NAME)
            if (backup.exists()) {
                backup.delete()
            }
            if (!file.renameTo(backup)) {
                FileInputStream(file).use { input ->
                    FileOutputStream(backup, false).use { output ->
                        input.copyTo(output)
                    }
                }
                FileOutputStream(file, false).use { /* truncate */ }
            }
        } catch (_: Throwable) {
        }
    }

    private fun readLastNonBlankLines(file: File, limit: Int): List<String> {
        return try {
            val ring = ArrayDeque<String>(limit)
            file.bufferedReader(StandardCharsets.UTF_8).useLines { seq ->
                for (raw in seq) {
                    val trimmed = raw.trim()
                    if (trimmed.isEmpty()) continue
                    if (ring.size >= limit) {
                        ring.removeFirst()
                    }
                    ring.addLast(trimmed)
                }
            }
            ring.toList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    private fun createNetworkCallback(source: String): ConnectivityManager.NetworkCallback {
        val handleAvailable: (Network) -> Unit = { network ->
            try {
                onNetworkAvailable(source, network)
            } catch (_: Throwable) {
            }
        }
        val handleLost: (Network) -> Unit = { network ->
            try {
                onNetworkLost(source, network)
            } catch (_: Throwable) {
            }
        }
        val handleCaps: (Network, NetworkCapabilities) -> Unit = { network, caps ->
            try {
                onNetworkCapabilitiesChanged(source, network, caps)
            } catch (_: Throwable) {
            }
        }
        val handleLinkProps: (Network, LinkProperties) -> Unit = { network, lp ->
            try {
                onNetworkLinkPropertiesChanged(source, network, lp)
            } catch (_: Throwable) {
            }
        }

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = handleAvailable(network)
                override fun onLost(network: Network) = handleLost(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleCaps(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleLinkProps(network, linkProperties)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = handleAvailable(network)
                override fun onLost(network: Network) = handleLost(network)
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) =
                    handleCaps(network, networkCapabilities)
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                    handleLinkProps(network, linkProperties)
            }
        }
    }

    private fun registerConnectivityCallbacks(context: Context, handler: Handler) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return

        try {
            val cb = createNetworkCallback("default")
            defaultNetworkCallback = cb
            cm.registerDefaultNetworkCallback(cb, handler)
            defaultCallbackRegistered = true
        } catch (t: Throwable) {
            defaultCallbackRegistered = false
            defaultNetworkCallback = null
            Log.w(TAG, "registerDefaultNetworkCallback failed", t)
        }

        try {
            val cb = createNetworkCallback("wifi")
            wifiNetworkCallback = cb
            val wifiRequest = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            try {
                cm.requestNetwork(wifiRequest, cb, handler)
                wifiCallbackRegistered = true
            } catch (se: SecurityException) {
                Log.w(TAG, "requestNetwork(TRANSPORT_WIFI) denied, falling back to registerNetworkCallback", se)
                cm.registerNetworkCallback(wifiRequest, cb, handler)
                wifiCallbackRegistered = true
            }
        } catch (t: Throwable) {
            wifiCallbackRegistered = false
            wifiNetworkCallback = null
            Log.w(TAG, "Wi-Fi NetworkCallback registration failed", t)
        }
    }

    private fun unregisterConnectivityCallbacks(context: Context) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val defCb = defaultNetworkCallback
        defaultNetworkCallback = null
        if (defaultCallbackRegistered && cm != null && defCb != null) {
            try {
                cm.unregisterNetworkCallback(defCb)
            } catch (_: Throwable) {
            }
        }
        defaultCallbackRegistered = false

        val wfCb = wifiNetworkCallback
        wifiNetworkCallback = null
        if (wifiCallbackRegistered && cm != null && wfCb != null) {
            try {
                cm.unregisterNetworkCallback(wfCb)
            } catch (_: Throwable) {
            }
        }
        wifiCallbackRegistered = false
    }

    @Suppress("DEPRECATION")
    private fun registerWifiBroadcastReceivers(context: Context, handler: Handler) {
        val actions = listOf(
            WifiManager.WIFI_STATE_CHANGED_ACTION,
            WifiManager.SUPPLICANT_STATE_CHANGED_ACTION,
            WifiManager.NETWORK_STATE_CHANGED_ACTION,
            WifiManager.RSSI_CHANGED_ACTION,
        )

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (!running || intent == null) return
                val action = intent.action ?: return
                when (action) {
                    WifiManager.WIFI_STATE_CHANGED_ACTION -> {
                        try {
                            handleWifiStateChanged(intent)
                        } catch (_: Throwable) {
                        }
                    }
                    WifiManager.SUPPLICANT_STATE_CHANGED_ACTION -> {
                        try {
                            handleSupplicantStateChanged(intent)
                        } catch (_: Throwable) {
                        }
                    }
                    WifiManager.NETWORK_STATE_CHANGED_ACTION -> {
                        try {
                            handleWifiNetworkStateChanged(intent)
                        } catch (_: Throwable) {
                        }
                    }
                    WifiManager.RSSI_CHANGED_ACTION -> {
                        try {
                            handleRssiChanged(intent)
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
        }

        val filter = IntentFilter().apply {
            for (action in actions) {
                addAction(action)
            }
        }
        val bulkRegistered = registerSingleReceiver(context, receiver, filter, handler)
        if (bulkRegistered) {
            registeredReceivers.add(receiver)
            return
        }

        // Fallback: register each action individually with try/catch
        for (action in actions) {
            try {
                val singleReceiver = object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context?, intent: Intent?) {
                        if (!running || intent == null) return
                        try {
                            when (intent.action) {
                                WifiManager.WIFI_STATE_CHANGED_ACTION -> handleWifiStateChanged(intent)
                                WifiManager.SUPPLICANT_STATE_CHANGED_ACTION -> handleSupplicantStateChanged(intent)
                                WifiManager.NETWORK_STATE_CHANGED_ACTION -> handleWifiNetworkStateChanged(intent)
                                WifiManager.RSSI_CHANGED_ACTION -> handleRssiChanged(intent)
                            }
                        } catch (_: Throwable) {
                        }
                    }
                }
                if (registerSingleReceiver(context, singleReceiver, IntentFilter(action), handler)) {
                    registeredReceivers.add(singleReceiver)
                }
            } catch (_: Throwable) {
            }
        }
    }

    private fun registerSingleReceiver(
        context: Context,
        receiver: BroadcastReceiver,
        filter: IntentFilter,
        handler: Handler,
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, null, handler, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                context.registerReceiver(receiver, filter, null, handler)
            }
            true
        } catch (t: Throwable) {
            Log.w(TAG, "registerReceiver failed", t)
            false
        }
    }

    private fun unregisterWifiBroadcastReceivers(context: Context) {
        val snapshot = registeredReceivers.toList()
        registeredReceivers.clear()
        for (receiver in snapshot) {
            try {
                context.unregisterReceiver(receiver)
            } catch (_: Throwable) {
            }
        }
    }

    private fun onNetworkAvailable(source: String, network: Network) {
        val ctx = appContext
        val cm = ctx?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val lp = try {
            cm?.getLinkProperties(network)
        } catch (_: Throwable) {
            null
        }
        val caps = try {
            cm?.getNetworkCapabilities(network)
        } catch (_: Throwable) {
            null
        }
        val netHandle = network.networkHandle.toString()
        val ifname = lp?.interfaceName?.trim().orEmpty().ifEmpty { "<none>" }
        val transport = transportLabel(caps)

        var oldHandle: String? = null
        var changed = false
        synchronized(stateLock) {
            if (source == "wifi") {
                latestWifiNetwork = network
                oldHandle = lastWifiNetHandle
                if (oldHandle != netHandle) {
                    lastWifiNetHandle = netHandle
                    lastWifiNetIfname = ifname
                    changed = true
                }
            } else {
                oldHandle = lastDefaultNetHandle
                if (oldHandle != netHandle) {
                    lastDefaultNetHandle = netHandle
                    lastDefaultNetIfname = ifname
                    changed = true
                }
            }
        }
        if (changed) {
            emit("NET_AVAILABLE", "src=$source net=${oldHandle ?: "<none>"} -> $netHandle if=$ifname transport=$transport")
        }

        if (caps != null) {
            onNetworkCapabilitiesChanged(source, network, caps)
        }
        if (lp != null) {
            onNetworkLinkPropertiesChanged(source, network, lp)
        }
    }

    private fun onNetworkLost(source: String, network: Network) {
        val lostHandle = network.networkHandle.toString()
        var oldHandle: String? = null
        var lastIf = "<none>"
        var shouldEmit = false
        synchronized(stateLock) {
            if (source == "wifi") {
                if (latestWifiNetwork == network) {
                    latestWifiNetwork = null
                    latestWifiTransportInfo = null
                }
                oldHandle = lastWifiNetHandle ?: lostHandle
                lastIf = lastWifiNetIfname
                if (lastWifiNetHandle == lostHandle || lastWifiNetHandle == null) {
                    lastWifiNetHandle = "<none>"
                    lastWifiNetIfname = "<none>"
                    shouldEmit = true
                } else {
                    shouldEmit = true
                }
            } else {
                oldHandle = lastDefaultNetHandle ?: lostHandle
                lastIf = lastDefaultNetIfname
                if (lastDefaultNetHandle == lostHandle || lastDefaultNetHandle == null) {
                    lastDefaultNetHandle = "<none>"
                    lastDefaultNetIfname = "<none>"
                    shouldEmit = true
                } else {
                    shouldEmit = true
                }
            }
        }
        if (shouldEmit) {
            emit("NET_LOST", "src=$source net=$lostHandle (prev=${oldHandle ?: "<none>"}) -> <none> if=$lastIf")
        }
    }

    private fun onNetworkCapabilitiesChanged(source: String, network: Network, caps: NetworkCapabilities) {
        val summary = formatCapsSummary(caps)
        var oldSummary: String? = null
        var changed = false
        synchronized(stateLock) {
            if (source == "wifi") {
                latestWifiNetwork = network
                oldSummary = lastWifiCaps
                if (oldSummary != summary) {
                    lastWifiCaps = summary
                    changed = true
                }
            } else {
                oldSummary = lastDefaultCaps
                if (oldSummary != summary) {
                    lastDefaultCaps = summary
                    changed = true
                }
            }
        }
        if (changed) {
            emit("CAPS", "src=$source net=${network.networkHandle} ${oldSummary ?: "<none>"} -> $summary")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            val info = try {
                caps.transportInfo as? WifiInfo
            } catch (_: Throwable) {
                null
            }
            if (info != null) {
                synchronized(stateLock) {
                    latestWifiTransportInfo = info
                }
                processWifiSnapshot(extractWifiSnapshot(info), reason = "caps_$source")
            }
        }
    }

    private fun onNetworkLinkPropertiesChanged(source: String, network: Network, lp: LinkProperties) {
        val link = extractLinkSnapshot(lp)
        val summary = link.linkPropsSummary()
        var oldSummary: String? = null
        var changed = false
        synchronized(stateLock) {
            if (source == "wifi") {
                latestWifiNetwork = network
                if (link.ifname.isNotEmpty()) lastWifiNetIfname = link.ifname
                oldSummary = lastWifiLinkProps
                if (oldSummary != summary) {
                    lastWifiLinkProps = summary
                    changed = true
                }
            } else {
                if (link.ifname.isNotEmpty()) lastDefaultNetIfname = link.ifname
                oldSummary = lastDefaultLinkProps
                if (oldSummary != summary) {
                    lastDefaultLinkProps = summary
                    changed = true
                }
            }
        }
        if (changed) {
            emit("LINKPROPS", "src=$source net=${network.networkHandle} ${oldSummary ?: "<none>"} -> $summary")
        }

        if (source == "wifi" || isWifiInterfaceName(link.ifname)) {
            checkIpChange(link, source = "linkprops_$source")
        }
    }

    private fun handleWifiStateChanged(intent: Intent) {
        val newState = intent.getIntExtra(WifiManager.EXTRA_WIFI_STATE, WifiManager.WIFI_STATE_UNKNOWN)
        val newLabel = wifiStateLabel(newState)
        val enabled = when (newState) {
            WifiManager.WIFI_STATE_ENABLED -> true
            WifiManager.WIFI_STATE_DISABLED -> false
            else -> null
        }

        var oldLabel: String? = null
        var changed = false
        synchronized(stateLock) {
            oldLabel = lastWifiStateLabel
            if (oldLabel != newLabel) {
                lastWifiStateLabel = newLabel
                changed = true
            }
            if (enabled != null) {
                lastWifiEnabled = enabled
            }
        }
        if (changed) {
            emit("WIFI_STATE", "state=${oldLabel ?: "<none>"} -> $newLabel")
        }
    }

    @Suppress("DEPRECATION")
    private fun handleSupplicantStateChanged(intent: Intent) {
        val state = getParcelableCompat(intent, WifiManager.EXTRA_NEW_STATE, SupplicantState::class.java)
        val error = if (intent.hasExtra(WifiManager.EXTRA_SUPPLICANT_ERROR)) {
            intent.getIntExtra(WifiManager.EXTRA_SUPPLICANT_ERROR, 0)
        } else {
            0
        }
        val stateName = state?.name ?: "UNKNOWN"
        val key = if (error != 0) "$stateName(err=$error)" else stateName

        var oldKey: String? = null
        var changed = false
        synchronized(stateLock) {
            oldKey = lastSupplicantKey
            if (oldKey != key) {
                lastSupplicantKey = key
                changed = true
            }
        }
        if (changed) {
            emit("SUPPLICANT", "state=${oldKey ?: "<none>"} -> $key")
        }
    }

    @Suppress("DEPRECATION")
    private fun handleWifiNetworkStateChanged(intent: Intent) {
        val netInfo = getParcelableCompat(
            intent,
            WifiManager.EXTRA_NETWORK_INFO,
            android.net.NetworkInfo::class.java,
        )
        val detailState = netInfo?.detailedState?.name
        if (detailState != null) {
            var oldDetail: String? = null
            var changed = false
            synchronized(stateLock) {
                oldDetail = lastWifiNetworkDetailState
                if (oldDetail != detailState) {
                    lastWifiNetworkDetailState = detailState
                    changed = true
                }
            }
            if (changed) {
                emit("WIFI_STATE", "netState=${oldDetail ?: "<none>"} -> $detailState")
            }
        }

        val wifiInfo = getParcelableCompat(intent, WifiManager.EXTRA_WIFI_INFO, WifiInfo::class.java)
        if (wifiInfo != null) {
            processWifiSnapshot(extractWifiSnapshot(wifiInfo), reason = "broadcast_netstate")
        } else {
            val extraBssid = normalizeBssid(intent.getStringExtra(WifiManager.EXTRA_BSSID))
            if (extraBssid.isNotEmpty()) {
                processBssidAndSsidChange(
                    newBssid = extraBssid,
                    newSsid = null,
                    rssi = INVALID_RSSI,
                    freqMhz = 0,
                    linkSpeedMbps = 0,
                    reason = "broadcast_netstate",
                )
            }
        }
    }

    private fun handleRssiChanged(intent: Intent) {
        if (!intent.hasExtra(WifiManager.EXTRA_NEW_RSSI)) return
        val newRssi = intent.getIntExtra(WifiManager.EXTRA_NEW_RSSI, INVALID_RSSI)
        val (bssid, freq, speed) = synchronized(stateLock) {
            Triple(lastBssid.orEmpty(), lastObservedFreq, lastObservedLinkSpeed)
        }
        maybeEmitRssi(
            newRssi = newRssi,
            bssid = bssid,
            freqMhz = freq,
            linkSpeedMbps = speed,
            bssidChanged = false,
            reason = "broadcast",
        )
    }

    private fun runPollOnce() {
        val ctx = appContext ?: return
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val wm = ctx.getSystemService(Context.WIFI_SERVICE) as? WifiManager

        val anomalies = mutableListOf<String>()

        // 1. Wi-Fi enabled state
        val wifiEnabled: Boolean? = try {
            wm?.isWifiEnabled
        } catch (t: Throwable) {
            anomalies.add("wifi_enabled_err(${t.javaClass.simpleName})")
            null
        }
        if (wifiEnabled != null) {
            var oldEnabled: Boolean? = null
            var changed = false
            synchronized(stateLock) {
                oldEnabled = lastWifiEnabled
                if (oldEnabled != wifiEnabled) {
                    lastWifiEnabled = wifiEnabled
                    if (lastWifiStateLabel == null) {
                        lastWifiStateLabel = if (wifiEnabled) "ENABLED" else "DISABLED"
                    }
                    changed = true
                }
            }
            if (changed) {
                emit("WIFI_STATE", "enabled=${oldEnabled?.toString() ?: "<none>"} -> $wifiEnabled")
            }
        }

        // 2. Default network transport & Wi-Fi network lookup
        val activeNetwork: Network? = try {
            cm?.activeNetwork
        } catch (_: Throwable) {
            null
        }
        val activeCaps: NetworkCapabilities? = try {
            if (activeNetwork != null) cm?.getNetworkCapabilities(activeNetwork) else null
        } catch (_: Throwable) {
            null
        }
        val defaultTransport = if (activeNetwork == null) "NONE" else transportLabel(activeCaps)

        if (activeNetwork != null && activeCaps != null) {
            val defCapsSummary = formatCapsSummary(activeCaps)
            var oldDefCaps: String? = null
            var defCapsChanged = false
            synchronized(stateLock) {
                oldDefCaps = lastDefaultCaps
                if (oldDefCaps != defCapsSummary) {
                    lastDefaultCaps = defCapsSummary
                    defCapsChanged = true
                }
            }
            if (defCapsChanged) {
                emit("CAPS", "src=default net=${activeNetwork.networkHandle} ${oldDefCaps ?: "<none>"} -> $defCapsSummary")
            }
        }

        val wifiNetwork: Network? = findWifiNetwork(cm, activeNetwork, activeCaps)
        val wifiCaps: NetworkCapabilities? = try {
            if (wifiNetwork != null) cm?.getNetworkCapabilities(wifiNetwork) else null
        } catch (_: Throwable) {
            null
        }
        val wifiLp: LinkProperties? = try {
            if (wifiNetwork != null) cm?.getLinkProperties(wifiNetwork) else null
        } catch (_: Throwable) {
            null
        }

        if (wifiNetwork != null && wifiCaps != null) {
            val wfCapsSummary = formatCapsSummary(wifiCaps)
            var oldWfCaps: String? = null
            var wfCapsChanged = false
            synchronized(stateLock) {
                oldWfCaps = lastWifiCaps
                if (oldWfCaps != wfCapsSummary) {
                    lastWifiCaps = wfCapsSummary
                    wfCapsChanged = true
                }
            }
            if (wfCapsChanged) {
                emit("CAPS", "src=wifi net=${wifiNetwork.networkHandle} ${oldWfCaps ?: "<none>"} -> $wfCapsSummary")
            }
        }

        // 3. WifiInfo (prefer NetworkCapabilities.transportInfo with FLAG_INCLUDE_LOCATION_INFO, fallback to connectionInfo)
        val transportWifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val fromCaps = try {
                wifiCaps?.transportInfo as? WifiInfo
            } catch (_: Throwable) {
                null
            }
            fromCaps ?: synchronized(stateLock) { latestWifiTransportInfo }
        } else {
            null
        }
        val legacyWifiInfo: WifiInfo? = try {
            @Suppress("DEPRECATION")
            wm?.connectionInfo
        } catch (_: Throwable) {
            null
        }
        val wifiSnap = mergeWifiSnapshots(transportWifiInfo, legacyWifiInfo)
        if (wifiSnap != null) {
            processWifiSnapshot(wifiSnap, reason = "poll")
        }

        // 4. LinkProperties (IPv4 + prefix, gateway, ifname, ifindex)
        val linkSnap = if (wifiLp != null) extractLinkSnapshot(wifiLp) else LinkSnapshot("", 0, "", "", 0)
        if (wifiNetwork != null && wifiLp != null) {
            val lpSummary = linkSnap.linkPropsSummary()
            var oldLp: String? = null
            var lpChanged = false
            synchronized(stateLock) {
                oldLp = lastWifiLinkProps
                if (oldLp != lpSummary) {
                    lastWifiLinkProps = lpSummary
                    lpChanged = true
                }
            }
            if (lpChanged) {
                emit("LINKPROPS", "src=wifi net=${wifiNetwork.networkHandle} ${oldLp ?: "<none>"} -> $lpSummary")
            }
        }
        checkIpChange(linkSnap, source = "poll")

        // 5. Evaluate POLL_ANOMALY conditions (change-only)
        val hasWifiNetwork = wifiNetwork != null
        val hasAssociatedBssid = wifiSnap != null &&
            wifiSnap.bssid.isNotEmpty() &&
            wifiSnap.bssid != ZERO_BSSID &&
            wifiSnap.bssid != REDACTED_BSSID
        val wifiConnected = hasWifiNetwork || hasAssociatedBssid

        if (wifiEnabled == true && hasWifiNetwork) {
            if (wifiLp == null) {
                anomalies.add("wifi_no_linkprops")
            } else {
                if (linkSnap.ipv4Prefix.isEmpty()) anomalies.add("wifi_no_ipv4")
                if (linkSnap.ipv4Prefix.isNotEmpty() && linkSnap.gateway.isEmpty()) anomalies.add("wifi_no_gateway")
                if (linkSnap.ifname.isNotEmpty() && linkSnap.ifindex == 0) anomalies.add("wifi_ifindex_zero")
            }
            val validated = wifiCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            val internet = wifiCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            if (!internet) {
                anomalies.add("wifi_no_internet_cap")
            } else if (!validated) {
                anomalies.add("wifi_unvalidated")
            }
            if (!defaultTransport.contains("WIFI")) {
                anomalies.add("default_transport=$defaultTransport")
            }
            if (wifiSnap != null) {
                if (wifiSnap.bssid == REDACTED_BSSID || wifiSnap.ssid == UNKNOWN_SSID) {
                    val permHint = if (hasLocationPermission(ctx)) "loc_off_or_redacted" else "no_loc_perm"
                    anomalies.add("bssid_redacted($permHint)")
                }
                if (wifiSnap.rssi == INVALID_RSSI || wifiSnap.rssi <= -100) {
                    anomalies.add("rssi_low_or_invalid(${wifiSnap.rssi})")
                }
            }
        } else if (wifiConnected && wifiEnabled == false) {
            anomalies.add("wifi_disabled_with_active_net")
        }

        val anomalyKey = if (anomalies.isEmpty()) "none" else anomalies.sorted().joinToString(",")
        var oldAnomaly: String? = null
        var anomalyChanged = false
        synchronized(stateLock) {
            oldAnomaly = lastPollAnomaly
            if (oldAnomaly == null) {
                lastPollAnomaly = anomalyKey
                if (anomalyKey != "none") {
                    anomalyChanged = true
                }
            } else if (oldAnomaly != anomalyKey) {
                lastPollAnomaly = anomalyKey
                anomalyChanged = true
            }
        }
        if (anomalyChanged) {
            val detail = buildString {
                append("anomaly=${oldAnomaly ?: "none"} -> $anomalyKey")
                append(" default=$defaultTransport")
                if (wifiSnap != null) {
                    append(" bssid=${wifiSnap.bssid.ifEmpty { "<none>" }}")
                    append(" rssi=${wifiSnap.rssi}")
                }
                if (linkSnap.ipv4Prefix.isNotEmpty() || linkSnap.ifname.isNotEmpty()) {
                    append(" ${linkSnap.ipSummary()}")
                }
            }
            emit("POLL_ANOMALY", detail)
        }
    }

    private fun findWifiNetwork(
        cm: ConnectivityManager?,
        activeNetwork: Network?,
        activeCaps: NetworkCapabilities?,
    ): Network? {
        if (cm == null) return null
        if (activeNetwork != null && activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
            return activeNetwork
        }
        val cached = synchronized(stateLock) { latestWifiNetwork }
        if (cached != null) {
            val cachedCaps = try {
                cm.getNetworkCapabilities(cached)
            } catch (_: Throwable) {
                null
            }
            if (cachedCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
                return cached
            }
        }
        return try {
            @Suppress("DEPRECATION")
            cm.allNetworks.firstOrNull { net ->
                val c = try {
                    cm.getNetworkCapabilities(net)
                } catch (_: Throwable) {
                    null
                }
                c?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
                    !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun processWifiSnapshot(snap: WifiSnapshot, reason: String) {
        val bssidChanged = processBssidAndSsidChange(
            newBssid = snap.bssid,
            newSsid = snap.ssid,
            rssi = snap.rssi,
            freqMhz = snap.freqMhz,
            linkSpeedMbps = snap.linkSpeedMbps,
            reason = reason,
        )
        maybeEmitRssi(
            newRssi = snap.rssi,
            bssid = snap.bssid,
            freqMhz = snap.freqMhz,
            linkSpeedMbps = snap.linkSpeedMbps,
            bssidChanged = bssidChanged,
            reason = reason,
        )
    }

    private fun processBssidAndSsidChange(
        newBssid: String,
        newSsid: String?,
        rssi: Int,
        freqMhz: Int,
        linkSpeedMbps: Int,
        reason: String,
    ): Boolean {
        // Android occasionally reports the redacted/zero BSSID together with an
        // unknown SSID (e.g. while the supplicant re-associates). Treating that as
        // a real roam produces fake BSSID_CHANGE/RSSI events, so keep the last
        // known identity and only remember freq/speed.
        if (!isRealBssid(newBssid) && (newSsid.isNullOrEmpty() || newSsid == UNKNOWN_SSID)) {
            synchronized(stateLock) {
                if (freqMhz > 0) lastObservedFreq = freqMhz
                if (linkSpeedMbps > 0) lastObservedLinkSpeed = linkSpeedMbps
            }
            return false
        }
        val normalizedBssid = newBssid.ifEmpty { "<none>" }
        val normalizedSsid = newSsid?.ifEmpty { "<none>" }

        var oldBssid: String? = null
        var oldSsid: String? = null
        var bssidChanged = false
        var ssidChanged = false

        synchronized(stateLock) {
            if (freqMhz > 0) lastObservedFreq = freqMhz
            if (linkSpeedMbps > 0) lastObservedLinkSpeed = linkSpeedMbps

            oldBssid = lastBssid
            oldSsid = lastSsid

            // Ignore transient placeholder downgrade if we already had nothing
            if (oldBssid != normalizedBssid) {
                lastBssid = normalizedBssid
                // A first observation is a baseline, not a roam.
                bssidChanged = oldBssid != null && isRealBssid(normalizedBssid) && isRealBssid(oldBssid)
                if (rssi == INVALID_RSSI || rssi == Int.MIN_VALUE || rssi > 0) {
                    pendingRssiAfterBssidChange = true
                }
            }
            if (normalizedSsid != null && oldSsid != normalizedSsid) {
                lastSsid = normalizedSsid
                ssidChanged = true
            }
        }

        if (bssidChanged || ssidChanged) {
            val ssidPart = if (normalizedSsid != null && ssidChanged) {
                " ssid=${oldSsid ?: "<none>"} -> $normalizedSsid"
            } else {
                " ssid=${normalizedSsid ?: oldSsid ?: "<none>"}"
            }
            val freqPart = if (freqMhz > 0) " freq=${freqMhz}MHz" else ""
            val speedPart = if (linkSpeedMbps > 0) " speed=${linkSpeedMbps}Mbps" else ""
            val rssiPart = if (rssi != INVALID_RSSI && rssi != Int.MIN_VALUE) " rssi=${rssi}dBm" else ""
            emit(
                "BSSID_CHANGE",
                "bssid=${oldBssid ?: "<none>"} -> $normalizedBssid$ssidPart$freqPart$speedPart$rssiPart src=$reason"
            )
        }
        return bssidChanged
    }

    private fun maybeEmitRssi(
        newRssi: Int,
        bssid: String,
        freqMhz: Int,
        linkSpeedMbps: Int,
        bssidChanged: Boolean,
        reason: String,
    ) {
        if (newRssi == INVALID_RSSI || newRssi == Int.MIN_VALUE || newRssi > 0) return

        var oldRssi: Int? = null
        var shouldEmit = false
        var trigger = ""

        synchronized(stateLock) {
            oldRssi = lastLoggedRssi
            val forceForBssid = bssidChanged || pendingRssiAfterBssidChange
            if (oldRssi == null) {
                lastLoggedRssi = newRssi
                pendingRssiAfterBssidChange = false
                shouldEmit = true
                trigger = "init"
            } else if (forceForBssid) {
                lastLoggedRssi = newRssi
                pendingRssiAfterBssidChange = false
                shouldEmit = true
                trigger = "bssid_change"
            } else if (abs(newRssi - oldRssi!!) >= RSSI_DELTA_THRESHOLD_DBM) {
                lastLoggedRssi = newRssi
                shouldEmit = true
                trigger = "delta=${newRssi - oldRssi!!}"
            }
        }

        if (shouldEmit) {
            val oldText = oldRssi?.toString() ?: "<none>"
            val bssidText = bssid.ifEmpty { "<none>" }
            val freqPart = if (freqMhz > 0) " freq=${freqMhz}MHz" else ""
            val speedPart = if (linkSpeedMbps > 0) " speed=${linkSpeedMbps}Mbps" else ""
            emit(
                "RSSI",
                "rssi=$oldText -> $newRssi dBm ($trigger) bssid=$bssidText$freqPart$speedPart src=$reason"
            )
        }
    }

    private fun checkIpChange(link: LinkSnapshot, source: String) {
        val key = link.ipSummary()
        var oldKey: String? = null
        var changed = false
        synchronized(stateLock) {
            oldKey = lastIpKey
            if (oldKey != key) {
                lastIpKey = key
                changed = true
            }
        }
        if (changed) {
            // The first observation is a baseline, not a change; counting it as
            // IP_CHANGE would inflate the roaming statistics.
            if (oldKey == null) emit("IP_INIT", "$key src=$source")
            else emit("IP_CHANGE", "$oldKey -> $key src=$source")
        }
    }

    private fun mergeWifiSnapshots(primary: WifiInfo?, fallback: WifiInfo?): WifiSnapshot? {
        if (primary == null && fallback == null) return null
        val p = primary?.let { extractWifiSnapshot(it) }
        val f = fallback?.let { extractWifiSnapshot(it) }
        if (p == null) return f
        if (f == null) return p

        val bssid = when {
            isRealBssid(p.bssid) -> p.bssid
            isRealBssid(f.bssid) -> f.bssid
            p.bssid.isNotEmpty() -> p.bssid
            else -> f.bssid
        }
        val ssid = when {
            isRealSsid(p.ssid) -> p.ssid
            isRealSsid(f.ssid) -> f.ssid
            p.ssid.isNotEmpty() -> p.ssid
            else -> f.ssid
        }
        val rssi = if (p.rssi != INVALID_RSSI && p.rssi <= 0) p.rssi else f.rssi
        val freq = if (p.freqMhz > 0) p.freqMhz else f.freqMhz
        val speed = if (p.linkSpeedMbps > 0) p.linkSpeedMbps else f.linkSpeedMbps
        return WifiSnapshot(ssid = ssid, bssid = bssid, rssi = rssi, freqMhz = freq, linkSpeedMbps = speed)
    }

    private fun extractWifiSnapshot(info: WifiInfo): WifiSnapshot {
        val rawSsid = try {
            info.ssid.orEmpty()
        } catch (_: Throwable) {
            ""
        }
        val rawBssid = try {
            info.bssid.orEmpty()
        } catch (_: Throwable) {
            ""
        }
        val rssi = try {
            info.rssi
        } catch (_: Throwable) {
            INVALID_RSSI
        }
        val freq = try {
            info.frequency
        } catch (_: Throwable) {
            0
        }
        val speed = try {
            info.linkSpeed
        } catch (_: Throwable) {
            0
        }
        return WifiSnapshot(
            ssid = normalizeSsid(rawSsid),
            bssid = normalizeBssid(rawBssid),
            rssi = rssi,
            freqMhz = freq,
            linkSpeedMbps = speed,
        )
    }

    private fun extractLinkSnapshot(lp: LinkProperties): LinkSnapshot {
        val ifname = lp.interfaceName?.trim().orEmpty()
        val ifindex = if (ifname.isNotEmpty()) {
            try {
                NetworkInterface.getByName(ifname)?.index ?: 0
            } catch (_: Throwable) {
                0
            }
        } else {
            0
        }

        val ipv4Links = lp.linkAddresses
            .asSequence()
            .filter { addr ->
                val inet = addr.address as? Inet4Address
                inet != null && !inet.isLoopbackAddress && !inet.isAnyLocalAddress && !inet.isLinkLocalAddress
            }
            .toList()
        val chosenLink = ipv4Links.firstOrNull { LinkInfoProvider.isCampusCgnatIpv4(it.address as Inet4Address) }
            ?: ipv4Links.firstOrNull()
        val ipv4Prefix = if (chosenLink != null) {
            "${chosenLink.address.hostAddress}/${chosenLink.prefixLength}"
        } else {
            ""
        }

        val gateway = lp.routes
            .asSequence()
            .filter { it.isDefaultRoute }
            .mapNotNull { it.gateway as? Inet4Address }
            .firstOrNull { !it.isAnyLocalAddress && !it.isLoopbackAddress }
            ?.hostAddress
            .orEmpty()

        return LinkSnapshot(
            ifname = ifname,
            ifindex = ifindex,
            ipv4Prefix = ipv4Prefix,
            gateway = gateway,
            dnsCount = lp.dnsServers.size,
        )
    }

    private fun formatCapsSummary(caps: NetworkCapabilities): String {
        val transport = transportLabel(caps)
        val internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val notVpn = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        return "transport=$transport INTERNET=$internet VALIDATED=$validated CAPTIVE=$captive NOT_VPN=$notVpn"
    }

    private fun transportLabel(caps: NetworkCapabilities?): String {
        if (caps == null) return "NONE"
        val labels = mutableListOf<String>()
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) labels.add("VPN")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) labels.add("WIFI")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) labels.add("CELLULAR")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) labels.add("ETHERNET")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) labels.add("BLUETOOTH")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)) labels.add("WIFI_AWARE")
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_LOWPAN)) labels.add("LOWPAN")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_USB)
        ) {
            labels.add("USB")
        }
        return if (labels.isEmpty()) "OTHER" else labels.joinToString("+")
    }

    private fun wifiStateLabel(state: Int): String = when (state) {
        WifiManager.WIFI_STATE_DISABLED -> "DISABLED"
        WifiManager.WIFI_STATE_DISABLING -> "DISABLING"
        WifiManager.WIFI_STATE_ENABLED -> "ENABLED"
        WifiManager.WIFI_STATE_ENABLING -> "ENABLING"
        else -> "UNKNOWN($state)"
    }

    private fun normalizeSsid(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        if (trimmed.length >= 2 && trimmed.startsWith("\"") && trimmed.endsWith("\"")) {
            return trimmed.substring(1, trimmed.length - 1)
        }
        return trimmed
    }

    private fun normalizeBssid(raw: String?): String {
        val trimmed = raw?.trim()?.lowercase(Locale.US).orEmpty()
        return trimmed
    }

    private fun isRealBssid(bssid: String): Boolean =
        bssid.isNotEmpty() && bssid != REDACTED_BSSID && bssid != ZERO_BSSID

    private fun isRealSsid(ssid: String): Boolean =
        ssid.isNotEmpty() && ssid != UNKNOWN_SSID && ssid != "<none>"

    private fun isWifiInterfaceName(ifname: String): Boolean {
        val lower = ifname.lowercase(Locale.US)
        return lower.startsWith("wlan") || lower.startsWith("swlan") || lower.startsWith("wifi")
    }

    private fun hasLocationPermission(context: Context): Boolean {
        return try {
            context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
    }

    private fun <T> getParcelableCompat(intent: Intent, name: String, clazz: Class<T>): T? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(name, clazz)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(name)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun sanitizeField(value: String): String {
        return value
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trim()
    }
}
