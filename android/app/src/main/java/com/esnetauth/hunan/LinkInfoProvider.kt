package com.esnetauth.hunan

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import java.net.Inet4Address
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.TimeUnit

enum class MacSource(val label: String) {
    ROOT("root"),
    NIC("nic"),
    NONE("none"),
}

data class LinkBase(
    val networkHandle: Long = 0L,
    val ifname: String = "",
    val ipv4: String = "",
    val gateway: String = "",
    val ifindex: Int = 0,
    internal val nic: NetworkInterface? = null,
    val transport: String = "",
    val rejectedCandidates: List<String> = emptyList(),
)

data class LinkInfo(
    val ipv4: String = "",
    val gateway: String = "",
    val mac: String = "",
    val ifindex: Int = 0,
    val ifname: String = "",
    val macSource: MacSource = MacSource.NONE,
    val rootMissing: Boolean = false,
    val networkHandle: Long = 0L,
    val transport: String = "",
    val rejectedCandidates: List<String> = emptyList(),
)

object LinkInfoProvider {
    const val LOG_TAG = "ESNetauth"
    const val NO_CAMPUS_LINK_MESSAGE = "未找到可用的校园网卡（已排除 VPN/蜂窝）"

    private const val SU_TIMEOUT_MS = 3000L
    private const val DUMMY_MAC = "02:00:00:00:00:00"
    private const val ZERO_MAC = "00:00:00:00:00:00"

    private val IFNAME_REGEX = Regex("^[A-Za-z0-9_.:-]{1,32}$")
    private val MAC_REGEX = Regex("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    private val REJECTED_IFNAME_PREFIXES = listOf(
        "tun",
        "tap",
        "ppp",
        "rmnet",
        "ccmni",
        "clat",
        "ipsec",
    )

    internal enum class CandidateTier(val priority: Int) {
        WIFI_CGNAT(1),
        WIFI_OTHER(2),
        NON_VPN_OTHER(3),
    }

    internal data class NetworkCandidate(
        val networkHandle: Long,
        val ifname: String,
        val transport: String,
        val isWifi: Boolean,
        val isVpn: Boolean,
        val isCellular: Boolean,
        val hasCapabilities: Boolean,
        val hasLinkProperties: Boolean,
        val ipv4: String,
        val isCampusCgnatIpv4: Boolean,
        val gateway: String,
    )

    internal data class SelectionResult(
        val chosen: NetworkCandidate?,
        val tier: CandidateTier?,
        val rejected: List<String>,
        val missingGatewayCandidates: List<NetworkCandidate>,
    )

    private data class SelectionLogKey(
        val chosen: Boolean,
        val transport: String,
        val ifname: String,
        val ipv4: String,
        val gateway: String,
        val rejected: List<String>,
        val missingGatewayIfnames: List<String>,
    )

    private data class CachedMac(
        val ifname: String,
        val ifindex: Int,
        val mac: String,
        val macSource: MacSource,
    )

    private val macCacheLock = Any()
    private var cachedMac: CachedMac? = null

    private val selectionLogLock = Any()
    private var lastSelectionLogKey: SelectionLogKey? = null

    fun clearMacCache() {
        synchronized(macCacheLock) {
            cachedMac = null
        }
    }

    fun collectBase(
        context: Context,
        network: Network? = null,
        linkProperties: LinkProperties? = null,
        networkCapabilities: NetworkCapabilities? = null,
        excludedNetwork: Network? = null,
    ): LinkBase {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm == null) {
            logSelectionIfChanged(
                SelectionResult(
                    chosen = null,
                    tier = null,
                    rejected = emptyList(),
                    missingGatewayCandidates = emptyList(),
                )
            )
            return LinkBase()
        }

        @Suppress("DEPRECATION")
        val allNetworks = try {
            cm.allNetworks.toList()
        } catch (e: Exception) {
            Log.w(LOG_TAG, "ConnectivityManager.allNetworks failed", e)
            emptyList()
        }

        val networks = LinkedHashSet<Network>()
        for (net in allNetworks) {
            if (net != excludedNetwork) {
                networks.add(net)
            }
        }
        if (network != null && network != excludedNetwork) {
            networks.add(network)
        }

        val candidates = networks.map { net ->
            val caps = if (net == network && networkCapabilities != null) {
                networkCapabilities
            } else {
                try {
                    cm.getNetworkCapabilities(net)
                } catch (_: Exception) {
                    null
                }
            }
            val lp = if (net == network && linkProperties != null) {
                linkProperties
            } else {
                try {
                    cm.getLinkProperties(net)
                } catch (_: Exception) {
                    null
                }
            }
            buildCandidate(net, caps, lp)
        }

        val selection = selectCandidate(candidates)
        logSelectionIfChanged(selection)

        val chosen = selection.chosen
            ?: return LinkBase(rejectedCandidates = selection.rejected)

        val nic = if (chosen.ifname.isNotEmpty()) {
            try {
                NetworkInterface.getByName(chosen.ifname)
            } catch (e: Exception) {
                Log.w(LOG_TAG, "NetworkInterface.getByName(${chosen.ifname}) failed", e)
                null
            }
        } else {
            null
        }
        val ifindex = nic?.index ?: 0

        return LinkBase(
            networkHandle = chosen.networkHandle,
            ifname = chosen.ifname,
            ipv4 = chosen.ipv4,
            gateway = chosen.gateway,
            ifindex = ifindex,
            nic = nic,
            transport = chosen.transport,
            rejectedCandidates = selection.rejected,
        )
    }

    fun collect(
        context: Context,
        network: Network? = null,
        linkProperties: LinkProperties? = null,
        preferLocalMac: Boolean = AppConfig.DEFAULT_MAC_PREFER_LOCAL,
        networkCapabilities: NetworkCapabilities? = null,
        excludedNetwork: Network? = null,
    ): LinkInfo {
        val base = collectBase(
            context = context,
            network = network,
            linkProperties = linkProperties,
            networkCapabilities = networkCapabilities,
            excludedNetwork = excludedNetwork,
        )
        return collectFromBase(base, preferLocalMac)
    }

    fun collectFromBase(
        base: LinkBase,
        preferLocalMac: Boolean = AppConfig.DEFAULT_MAC_PREFER_LOCAL,
    ): LinkInfo {
        var mac = ""
        var macSource = MacSource.NONE
        var rootMissing = false

        if (base.ifname.isEmpty()) {
            clearMacCache()
        } else if (preferLocalMac) {
            val cached = synchronized(macCacheLock) { cachedMac }
            if (cached != null &&
                cached.ifname == base.ifname &&
                cached.ifindex == base.ifindex &&
                cached.mac.isNotEmpty()
            ) {
                mac = cached.mac
                macSource = cached.macSource
            } else {
                val rootAttempt = readMacViaRoot(base.ifname)
                rootMissing = rootAttempt.rootMissing
                if (rootAttempt.mac != null) {
                    mac = rootAttempt.mac
                    macSource = MacSource.ROOT
                } else {
                    val nicMac = readMacViaNic(base.nic)
                    if (nicMac != null) {
                        mac = nicMac
                        macSource = MacSource.NIC
                    }
                }
                synchronized(macCacheLock) {
                    cachedMac = if (mac.isNotEmpty()) {
                        CachedMac(
                            ifname = base.ifname,
                            ifindex = base.ifindex,
                            mac = mac,
                            macSource = macSource,
                        )
                    } else {
                        null
                    }
                }
            }
        }

        return LinkInfo(
            ipv4 = base.ipv4,
            gateway = base.gateway,
            mac = mac,
            ifindex = base.ifindex,
            ifname = base.ifname,
            macSource = macSource,
            rootMissing = rootMissing,
            networkHandle = base.networkHandle,
            transport = base.transport,
            rejectedCandidates = base.rejectedCandidates,
        )
    }

    internal fun isRejectedInterfaceName(ifname: String): Boolean {
        val lower = ifname.trim().lowercase(Locale.US)
        if (lower.isEmpty()) return false
        return REJECTED_IFNAME_PREFIXES.any { lower.startsWith(it) }
    }

    internal fun isCampusCgnatIpv4(address: Inet4Address): Boolean {
        val bytes = address.address
        if (bytes.size != 4) return false
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        return b0 == 100 && (b1 and 0xC0) == 64
    }

    internal fun selectCandidate(candidates: List<NetworkCandidate>): SelectionResult {
        val rejected = mutableListOf<String>()
        val missingGateway = mutableListOf<NetworkCandidate>()
        val eligible = mutableListOf<Pair<CandidateTier, NetworkCandidate>>()

        for (candidate in candidates) {
            val label = candidate.ifname.ifEmpty { "net#${candidate.networkHandle}" }

            if (!candidate.hasCapabilities) {
                rejected.add("$label(no-caps)")
                continue
            }
            if (!candidate.hasLinkProperties) {
                rejected.add("$label(no-link-props)")
                continue
            }

            val prefixRejected = isRejectedInterfaceName(candidate.ifname)
            if (candidate.isVpn || candidate.isCellular || prefixRejected) {
                val reason = when {
                    candidate.isVpn -> "vpn"
                    candidate.isCellular -> "cellular"
                    else -> "ifname"
                }
                rejected.add("$label($reason)")
                continue
            }

            if (candidate.ifname.isEmpty()) {
                rejected.add("$label(no-ifname)")
                continue
            }

            if (candidate.ipv4.isEmpty()) {
                rejected.add("$label(no-ipv4)")
                continue
            }

            if (candidate.gateway.isEmpty()) {
                missingGateway.add(candidate)
                rejected.add("$label(no-gateway)")
                continue
            }

            val tier = when {
                candidate.isWifi && candidate.isCampusCgnatIpv4 -> CandidateTier.WIFI_CGNAT
                candidate.isWifi -> CandidateTier.WIFI_OTHER
                else -> CandidateTier.NON_VPN_OTHER
            }
            eligible.add(tier to candidate)
        }

        val best = eligible.minWithOrNull(
            compareBy<Pair<CandidateTier, NetworkCandidate>>(
                { it.first.priority },
                { if (it.second.isCampusCgnatIpv4) 0 else 1 },
                { interfaceTieBreakRank(it.second.ifname) },
                { it.second.ifname },
                { it.second.networkHandle },
            )
        )

        return SelectionResult(
            chosen = best?.second,
            tier = best?.first,
            rejected = rejected.distinct().sorted(),
            missingGatewayCandidates = missingGateway.sortedBy { it.ifname },
        )
    }

    private fun interfaceTieBreakRank(ifname: String): Int = when (ifname.lowercase(Locale.US)) {
        "wlan0" -> 0
        "wlan1" -> 1
        else -> 2
    }

    private fun buildCandidate(
        network: Network,
        caps: NetworkCapabilities?,
        lp: LinkProperties?,
    ): NetworkCandidate {
        val ifname = lp?.interfaceName?.trim().orEmpty()
        val transport = transportLabel(caps)
        val isVpn = caps != null && (
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            )
        val isCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        val ipv4Candidates = lp?.linkAddresses
            ?.asSequence()
            ?.mapNotNull { it.address as? Inet4Address }
            ?.filter { !it.isLoopbackAddress && !it.isAnyLocalAddress && !it.isLinkLocalAddress }
            ?.toList()
            .orEmpty()
        val chosenIpv4 = ipv4Candidates.firstOrNull { isCampusCgnatIpv4(it) }
            ?: ipv4Candidates.firstOrNull()
        val ipv4 = chosenIpv4?.hostAddress.orEmpty()
        val isCgnat = chosenIpv4 != null && isCampusCgnatIpv4(chosenIpv4)
        val gateway = if (lp != null) extractDefaultIpv4Gateway(lp) else ""

        return NetworkCandidate(
            networkHandle = network.networkHandle,
            ifname = ifname,
            transport = transport,
            isWifi = isWifi,
            isVpn = isVpn,
            isCellular = isCellular,
            hasCapabilities = caps != null,
            hasLinkProperties = lp != null,
            ipv4 = ipv4,
            isCampusCgnatIpv4 = isCgnat,
            gateway = gateway,
        )
    }

    private fun extractDefaultIpv4Gateway(lp: LinkProperties): String {
        return lp.routes
            .asSequence()
            .filter { it.isDefaultRoute }
            .mapNotNull { it.gateway as? Inet4Address }
            .firstOrNull { !it.isAnyLocalAddress && !it.isLoopbackAddress }
            ?.hostAddress
            .orEmpty()
    }

    private fun transportLabel(caps: NetworkCapabilities?): String {
        if (caps == null) return "UNKNOWN"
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_THREAD)
        ) {
            labels.add("THREAD")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_SATELLITE)
        ) {
            labels.add("SATELLITE")
        }
        return if (labels.isEmpty()) "OTHER" else labels.joinToString("+")
    }

    private fun logSelectionIfChanged(result: SelectionResult) {
        val chosen = result.chosen
        val key = SelectionLogKey(
            chosen = chosen != null,
            transport = chosen?.transport.orEmpty(),
            ifname = chosen?.ifname.orEmpty(),
            ipv4 = chosen?.ipv4.orEmpty(),
            gateway = chosen?.gateway.orEmpty(),
            rejected = result.rejected,
            missingGatewayIfnames = result.missingGatewayCandidates.map { "${it.ifname}:${it.ipv4}" },
        )
        synchronized(selectionLogLock) {
            if (key == lastSelectionLogKey) return
            lastSelectionLogKey = key
        }

        for (missing in result.missingGatewayCandidates) {
            Log.w(
                LOG_TAG,
                "gateway missing: transport=${missing.transport} " +
                    "interface=${missing.ifname} " +
                    "ipv4=${missing.ipv4} " +
                    "gateway=<empty> (no IPv4 default route in LinkProperties; not substituting another network)"
            )
        }

        val rejectedText = if (result.rejected.isEmpty()) {
            "none"
        } else {
            result.rejected.joinToString(", ")
        }

        if (chosen != null) {
            Log.i(
                LOG_TAG,
                "chosen network: transport=${chosen.transport} " +
                    "interface=${chosen.ifname} " +
                    "ipv4=${chosen.ipv4} " +
                    "gateway=${chosen.gateway} " +
                    "rejected=[$rejectedText]"
            )
        } else {
            Log.w(
                LOG_TAG,
                "$NO_CAMPUS_LINK_MESSAGE rejected=[$rejectedText]"
            )
        }
    }

    fun logLinkInfo(info: LinkInfo, reason: String? = null) {
        val reasonPart = if (reason.isNullOrBlank()) "" else " reason=$reason"
        val transportPart = if (info.transport.isEmpty()) "" else " transport=${info.transport}"
        Log.i(
            LOG_TAG,
            "link info:$transportPart ifname=${info.ifname.ifEmpty { "<none>" }} " +
                "ifindex=${info.ifindex} " +
                "ipv4=${info.ipv4.ifEmpty { "<none>" }} " +
                "gateway=${info.gateway.ifEmpty { "<none>" }} " +
                "mac=${maskMac(info.mac)} " +
                "mac_source=${info.macSource.label}$reasonPart"
        )
    }

    fun maskMac(mac: String): String {
        val trimmed = mac.trim()
        if (trimmed.isEmpty()) return "<none>"
        val parts = trimmed.split(':')
        if (parts.size == 6) {
            return "${parts[0]}:${parts[1]}:${parts[2]}:**:**:**"
        }
        return "**:**:**:**:**:**"
    }

    internal fun normalizeValidMac(raw: String?): String? {
        val trimmed = raw?.trim().orEmpty()
        if (!MAC_REGEX.matches(trimmed)) return null
        val normalized = trimmed.lowercase(Locale.US)
        if (normalized == DUMMY_MAC || normalized == ZERO_MAC) return null
        val firstOctet = normalized.substring(0, 2).toIntOrNull(16) ?: return null
        if ((firstOctet and 1) != 0) return null
        return normalized
    }

    private data class RootMacAttempt(
        val mac: String?,
        val rootMissing: Boolean,
    )

    private fun readMacViaRoot(ifname: String): RootMacAttempt {
        if (!IFNAME_REGEX.matches(ifname)) {
            return RootMacAttempt(mac = null, rootMissing = false)
        }
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(
                arrayOf("su", "-c", "cat /sys/class/net/$ifname/address")
            )
            try {
                process.outputStream.close()
            } catch (_: Exception) {
            }

            val finished = process.waitFor(SU_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                Log.w(LOG_TAG, "su timed out reading /sys/class/net/$ifname/address")
                return RootMacAttempt(mac = null, rootMissing = true)
            }

            val exitCode = process.exitValue()
            val stdout = process.inputStream.bufferedReader(StandardCharsets.UTF_8)
                .use { it.readText() }
            if (exitCode != 0) {
                val stderr = try {
                    process.errorStream.bufferedReader(StandardCharsets.UTF_8)
                        .use { it.readText() }
                } catch (_: Exception) {
                    ""
                }
                val missingSysfsNode = stderr.contains("No such file", ignoreCase = true)
                return RootMacAttempt(mac = null, rootMissing = !missingSysfsNode)
            }

            val candidate = stdout
                .lineSequence()
                .map { it.trim() }
                .firstOrNull { it.isNotEmpty() }
            RootMacAttempt(mac = normalizeValidMac(candidate), rootMissing = false)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            RootMacAttempt(mac = null, rootMissing = false)
        } catch (_: Throwable) {
            RootMacAttempt(mac = null, rootMissing = true)
        } finally {
            try {
                process?.inputStream?.close()
            } catch (_: Exception) {
            }
            try {
                process?.errorStream?.close()
            } catch (_: Exception) {
            }
            process?.destroy()
        }
    }

    private fun readMacViaNic(nic: NetworkInterface?): String? {
        if (nic == null) return null
        return try {
            val bytes = nic.hardwareAddress ?: return null
            if (bytes.size != 6) return null
            val formatted = bytes.joinToString(":") { b ->
                String.format(Locale.US, "%02x", b.toInt() and 0xFF)
            }
            normalizeValidMac(formatted)
        } catch (_: Throwable) {
            null
        }
    }
}
