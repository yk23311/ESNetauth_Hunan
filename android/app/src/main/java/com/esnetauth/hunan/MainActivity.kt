package com.esnetauth.hunan

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.MotionEvent
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider

class MainActivity : Activity() {

    private lateinit var cardNativeError: LinearLayout
    private lateinit var tvNativeError: TextView
    private lateinit var tvAuthStatus: TextView
    private lateinit var tvInternetStatus: TextView
    private lateinit var tvSessionDuration: TextView
    private lateinit var tvLinkIp: TextView
    private lateinit var tvPortalServer: TextView
    private lateinit var tvStatusMessage: TextView
    private lateinit var tvTerminalConflictHint: TextView
    private lateinit var tvRootHint: TextView

    private lateinit var btnConnect: Button
    private lateinit var btnDisconnect: Button
    private lateinit var btnForceLogout: Button
    private lateinit var btnStartService: Button
    private lateinit var btnStopService: Button

    private lateinit var etUsername: EditText
    private lateinit var etPassword: EditText
    private lateinit var btnTogglePassword: Button
    private lateinit var etPortal: EditText
    private lateinit var etPortalPort: EditText
    private lateinit var tvProvince: TextView
    private lateinit var swMacPreferLocal: Switch
    private lateinit var swEnabled: Switch
    private lateinit var btnSaveApply: Button

    private lateinit var btnExportRoamLog: Button
    private lateinit var tvRoamStatus: TextView
    private lateinit var logScrollView: ScrollView
    private lateinit var tvLogs: TextView

    private val uiHandler = Handler(Looper.getMainLooper())
    private var currentConfig: AppConfig = AppConfig()
    private var passwordVisible: Boolean = false
    private var lastDisplayedLog: String = ""
    private var lastDisplayedRoamStatus: String = ""
    private var lastShownEventSeq: Long = 0L

    private val statusPollRunnable = object : Runnable {
        override fun run() {
            if (EngineRuntime.isServiceRunning) {
                EngineRuntime.requestStatusRefresh()
            }
            renderStatusAndButtons()
            uiHandler.postDelayed(this, STATUS_REFRESH_MS)
        }
    }

    private val logPollRunnable = object : Runnable {
        override fun run() {
            if (EngineRuntime.isServiceRunning) {
                EngineRuntime.requestLogRefresh(LOG_TAIL_LINES)
            } else if (EngineRuntime.latestLogTail.isEmpty()) {
                val diskTail = ConfigStore.readLogFileTail(this@MainActivity, LOG_TAIL_LINES)
                if (diskTail.isNotEmpty()) {
                    EngineRuntime.updateLogTail(diskTail)
                }
            }
            renderLogs()
            uiHandler.postDelayed(this, LOG_REFRESH_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        applySystemBarInsets()
        bindViews()
        setupListeners()

        RoamMonitor.ensureContext(this)
        currentConfig = ConfigStore.ensureInitialized(this)
        populateConfigFields(currentConfig)
        lastShownEventSeq = EngineRuntime.lastEventSeq

        requestRuntimePermissionsIfNeeded()

        if (NativeClient.isLoaded() && currentConfig.enabled && !EngineRuntime.isServiceRunning) {
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_START, "正在启动服务")
        }

        renderStatusAndButtons()
        renderLogs()
    }

    override fun onStart() {
        super.onStart()
        uiHandler.removeCallbacks(statusPollRunnable)
        uiHandler.removeCallbacks(logPollRunnable)
        uiHandler.post(statusPollRunnable)
        uiHandler.post(logPollRunnable)
    }

    override fun onStop() {
        super.onStop()
        uiHandler.removeCallbacks(statusPollRunnable)
        uiHandler.removeCallbacks(logPollRunnable)
    }

    private fun applySystemBarInsets() {
        val rootContent = findViewById<View>(R.id.rootContent)
        val baseLeft = rootContent.paddingLeft
        val baseTop = rootContent.paddingTop
        val baseRight = rootContent.paddingRight
        val baseBottom = rootContent.paddingBottom

        rootContent.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(
                    baseLeft + bars.left,
                    baseTop + bars.top,
                    baseRight + bars.right,
                    baseBottom + bars.bottom
                )
            } else {
                @Suppress("DEPRECATION")
                v.setPadding(
                    baseLeft + insets.systemWindowInsetLeft,
                    baseTop + insets.systemWindowInsetTop,
                    baseRight + insets.systemWindowInsetRight,
                    baseBottom + insets.systemWindowInsetBottom
                )
            }
            insets
        }
    }

    private fun bindViews() {
        cardNativeError = findViewById(R.id.cardNativeError)
        tvNativeError = findViewById(R.id.tvNativeError)
        tvAuthStatus = findViewById(R.id.tvAuthStatus)
        tvInternetStatus = findViewById(R.id.tvInternetStatus)
        tvSessionDuration = findViewById(R.id.tvSessionDuration)
        tvLinkIp = findViewById(R.id.tvLinkIp)
        tvPortalServer = findViewById(R.id.tvPortalServer)
        tvStatusMessage = findViewById(R.id.tvStatusMessage)
        tvTerminalConflictHint = findViewById(R.id.tvTerminalConflictHint)
        tvRootHint = findViewById(R.id.tvRootHint)

        btnConnect = findViewById(R.id.btnConnect)
        btnDisconnect = findViewById(R.id.btnDisconnect)
        btnForceLogout = findViewById(R.id.btnForceLogout)
        btnStartService = findViewById(R.id.btnStartService)
        btnStopService = findViewById(R.id.btnStopService)

        etUsername = findViewById(R.id.etUsername)
        etPassword = findViewById(R.id.etPassword)
        btnTogglePassword = findViewById(R.id.btnTogglePassword)
        etPortal = findViewById(R.id.etPortal)
        etPortalPort = findViewById(R.id.etPortalPort)
        tvProvince = findViewById(R.id.tvProvince)
        swMacPreferLocal = findViewById(R.id.swMacPreferLocal)
        swEnabled = findViewById(R.id.swEnabled)
        btnSaveApply = findViewById(R.id.btnSaveApply)

        btnExportRoamLog = findViewById(R.id.btnExportRoamLog)
        tvRoamStatus = findViewById(R.id.tvRoamStatus)
        logScrollView = findViewById(R.id.logScrollView)
        tvLogs = findViewById(R.id.tvLogs)
    }

    private fun setupListeners() {
        logScrollView.setOnTouchListener { v, event ->
            if (event.action == MotionEvent.ACTION_DOWN || event.action == MotionEvent.ACTION_MOVE) {
                v.parent?.requestDisallowInterceptTouchEvent(true)
            } else if (event.action == MotionEvent.ACTION_UP || event.action == MotionEvent.ACTION_CANCEL) {
                v.parent?.requestDisallowInterceptTouchEvent(false)
            }
            false
        }

        btnTogglePassword.setOnClickListener {
            passwordVisible = !passwordVisible
            val selection = etPassword.selectionEnd.coerceAtLeast(0)
            etPassword.inputType = if (passwordVisible) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            etPassword.setSelection(selection.coerceAtMost(etPassword.text.length))
            btnTogglePassword.setText(
                if (passwordVisible) R.string.btn_hide_password else R.string.btn_show_password
            )
        }

        btnConnect.setOnClickListener {
            if (!checkNativeAvailable()) return@setOnClickListener
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_CONNECT, "正在连接...")
            renderStatusAndButtons()
        }

        btnDisconnect.setOnClickListener {
            if (!checkNativeAvailable()) return@setOnClickListener
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_DISCONNECT, "正在断开注销...")
            renderStatusAndButtons()
        }

        btnForceLogout.setOnClickListener {
            if (!checkNativeAvailable()) return@setOnClickListener
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_FORCE_LOGOUT, "正在强制注销...")
            renderStatusAndButtons()
        }

        btnStartService.setOnClickListener {
            if (!checkNativeAvailable()) return@setOnClickListener
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_START, "正在启动服务...")
            renderStatusAndButtons()
        }

        btnStopService.setOnClickListener {
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_STOP, "正在停止服务...")
            renderStatusAndButtons()
        }

        btnSaveApply.setOnClickListener {
            saveAndApplyConfig()
        }

        btnExportRoamLog.setOnClickListener {
            exportRoamLog()
        }
    }

    private fun populateConfigFields(config: AppConfig) {
        etUsername.setText(config.username)
        etPassword.setText(config.password)
        etPortal.setText(config.portal)
        etPortalPort.setText(config.portalPort.toString())
        tvProvince.setText(R.string.value_province_hunan)
        swMacPreferLocal.isChecked = config.macPreferLocal
        swEnabled.isChecked = config.enabled
    }

    private fun saveAndApplyConfig() {
        val portal = etPortal.text.toString().trim().ifEmpty { AppConfig.DEFAULT_PORTAL }
        val portText = etPortalPort.text.toString().trim()
        val portalPort = portText.toIntOrNull()
        if (portalPort == null || portalPort !in 1..65535) {
            Toast.makeText(this, "门户端口必须在 1 到 65535 之间", Toast.LENGTH_SHORT).show()
            return
        }

        val updated = currentConfig.copy(
            enabled = swEnabled.isChecked,
            username = etUsername.text.toString().trim(),
            password = etPassword.text.toString(),
            portal = portal,
            portalPort = portalPort,
            province = AppConfig.DEFAULT_PROVINCE,
            macPreferLocal = swMacPreferLocal.isChecked,
            logDir = ConfigStore.logsDir(this).absolutePath,
        )

        val saveResult = ConfigStore.save(this, updated)
        if (saveResult.isFailure) {
            val err = saveResult.exceptionOrNull()?.message ?: "写入失败"
            Toast.makeText(this, "保存配置失败：$err", Toast.LENGTH_LONG).show()
            return
        }

        currentConfig = saveResult.getOrThrow()
        if (!currentConfig.macPreferLocal) {
            EngineRuntime.clearRootMissingHint()
        }

        if (!NativeClient.isLoaded()) {
            Toast.makeText(this, "配置已写入 config.json（原生库未加载，无法应用到引擎）", Toast.LENGTH_LONG).show()
            renderStatusAndButtons()
            return
        }

        if (EngineRuntime.isServiceRunning || currentConfig.enabled) {
            ESNetauthService.dispatchAction(this, ESNetauthService.ACTION_RELOAD, "正在应用配置并重建引擎...")
        } else {
            Toast.makeText(this, "配置已保存，启动服务或连接时生效", Toast.LENGTH_SHORT).show()
        }
        renderStatusAndButtons()
    }

    private fun checkNativeAvailable(): Boolean {
        if (NativeClient.isLoaded()) return true
        val err = EngineRuntime.nativeError
            ?: "未加载原生库 libnetauth.so：${NativeClient.getLoadError() ?: "文件缺失"}"
        Toast.makeText(this, err, Toast.LENGTH_LONG).show()
        renderStatusAndButtons()
        return false
    }

    private fun renderStatusAndButtons() {
        val nativeError = EngineRuntime.nativeError
        if (nativeError != null) {
            cardNativeError.visibility = View.VISIBLE
            tvNativeError.text = nativeError
        } else {
            cardNativeError.visibility = View.GONE
        }

        val serviceRunning = EngineRuntime.isServiceRunning
        val status = EngineRuntime.latestStatus

        tvAuthStatus.text = status.authDisplayText(serviceRunning)
        tvInternetStatus.text = status.internetDisplayText()
        tvSessionDuration.text = status.sessionDurationText()
        tvLinkIp.text = status.linkIpDisplayText()
        tvPortalServer.text = status.serverDisplayText(currentConfig.portal, currentConfig.portalPort)

        val activeOp = EngineRuntime.activeOpLabel
        val detailMessage = when {
            !activeOp.isNullOrEmpty() -> activeOp
            status.message.isNotEmpty() -> status.message
            else -> ""
        }
        if (detailMessage.isNotEmpty()) {
            tvStatusMessage.visibility = View.VISIBLE
            tvStatusMessage.text = detailMessage
        } else {
            tvStatusMessage.visibility = View.GONE
        }

        updateTerminalConflictHint(serviceRunning, status)

        val rootHint = EngineRuntime.rootMissingHint
        if (!rootHint.isNullOrEmpty()) {
            tvRootHint.visibility = View.VISIBLE
            tvRootHint.text = rootHint
        } else {
            tvRootHint.visibility = View.GONE
        }

        val inFlight = EngineRuntime.isOperationInFlight || status.forceLogoutPending
        val nativeReady = NativeClient.isLoaded()

        btnConnect.isEnabled = nativeReady && !inFlight
        btnDisconnect.isEnabled = nativeReady && !inFlight && serviceRunning
        btnForceLogout.isEnabled = nativeReady && !inFlight
        btnStartService.isEnabled = nativeReady && !inFlight && !serviceRunning
        btnStopService.isEnabled = !inFlight && serviceRunning
        btnSaveApply.isEnabled = !inFlight

        val eventSeq = EngineRuntime.lastEventSeq
        val eventMsg = EngineRuntime.lastEventMessage
        if (eventSeq != lastShownEventSeq && !eventMsg.isNullOrEmpty()) {
            lastShownEventSeq = eventSeq
            Toast.makeText(this, eventMsg, Toast.LENGTH_SHORT).show()
        }
    }

    private fun updateTerminalConflictHint(
        serviceRunning: Boolean = EngineRuntime.isServiceRunning,
        status: StatusSnapshot = EngineRuntime.latestStatus,
    ) {
        val showConflictHint = EngineRuntime.hasTerminalTypeConflict(
            serviceRunning = serviceRunning,
            status = status,
            logTail = EngineRuntime.latestLogTail,
        )
        tvTerminalConflictHint.visibility = if (showConflictHint) View.VISIBLE else View.GONE
    }

    private fun renderLogs() {
        renderRoamStatus()
        val logs = EngineRuntime.latestLogTail
        updateTerminalConflictHint()
        val display = if (logs.isBlank()) getString(R.string.placeholder_no_logs) else logs
        if (display == lastDisplayedLog) return

        val wasAtBottom = isLogScrolledToBottom()
        lastDisplayedLog = display
        tvLogs.text = display

        if (wasAtBottom) {
            logScrollView.post {
                logScrollView.fullScroll(View.FOCUS_DOWN)
            }
        }
    }

    private fun renderRoamStatus() {
        val recent = RoamMonitor.recentEvents(this, ROAM_STATUS_MAX_EVENTS)
        val display = if (recent.isEmpty()) {
            getString(R.string.roam_status_empty)
        } else {
            recent.joinToString("\n") { formatRoamStatusLine(it) }
        }
        if (display == lastDisplayedRoamStatus) return
        lastDisplayedRoamStatus = display
        tvRoamStatus.text = display
    }

    private fun formatRoamStatusLine(line: String): String {
        // Strip leading "yyyy-MM-dd " date prefix for compact status display
        return if (line.length > 11 && line[4] == '-' && line[7] == '-' && line[10] == ' ') {
            line.substring(11)
        } else {
            line
        }
    }

    private fun exportRoamLog() {
        val file = RoamMonitor.logFile(this)
        if (!file.exists() || !file.isFile || file.length() == 0L) {
            Toast.makeText(this, R.string.toast_no_roam_log, Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "wifi-events.log")
                clipData = ClipData.newRawUri("wifi-events.log", uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(shareIntent, getString(R.string.btn_export_roam_log)))
        } catch (e: Exception) {
            Toast.makeText(
                this,
                "${getString(R.string.toast_export_roam_log_failed)}：${e.message ?: e.javaClass.simpleName}",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun isLogScrolledToBottom(): Boolean {
        val child = logScrollView.getChildAt(0) ?: return true
        val diff = child.bottom - (logScrollView.height + logScrollView.scrollY)
        return diff <= 48
    }

    private fun requestRuntimePermissionsIfNeeded() {
        val toRequest = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                toRequest.add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES) != PackageManager.PERMISSION_GRANTED) {
                toRequest.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
        }
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            toRequest.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            toRequest.add(Manifest.permission.ACCESS_COARSE_LOCATION)
        }
        if (toRequest.isNotEmpty()) {
            requestPermissions(toRequest.toTypedArray(), REQ_RUNTIME_PERMISSIONS)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQ_RUNTIME_PERMISSIONS) return

        val deniedWifiPerms = mutableListOf<String>()
        for (i in permissions.indices) {
            val perm = permissions[i]
            val granted = i < grantResults.size && grantResults[i] == PackageManager.PERMISSION_GRANTED
            if (!granted && isWifiRoamPermission(perm)) {
                deniedWifiPerms.add(perm.substringAfterLast('.'))
            }
        }
        if (deniedWifiPerms.isNotEmpty()) {
            RoamMonitor.logPermissionDeniedOnce(this, deniedWifiPerms)
            renderRoamStatus()
        }
    }

    private fun isWifiRoamPermission(permission: String): Boolean {
        if (permission == Manifest.permission.ACCESS_FINE_LOCATION) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            permission == Manifest.permission.NEARBY_WIFI_DEVICES
        ) {
            return true
        }
        return false
    }

    companion object {
        private const val STATUS_REFRESH_MS = 1000L
        private const val LOG_REFRESH_MS = 2000L
        private const val LOG_TAIL_LINES = 200
        private const val ROAM_STATUS_MAX_EVENTS = 3
        private const val REQ_RUNTIME_PERMISSIONS = 101
    }
}
