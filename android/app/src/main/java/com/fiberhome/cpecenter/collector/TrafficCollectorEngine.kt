package com.fiberhome.cpecenter.collector

import com.fiberhome.cpecenter.cpe.CpeAuthException
import com.fiberhome.cpecenter.cpe.CpeSessionExpiredException
import com.fiberhome.cpecenter.cpe.FiberHomeApiClient
import com.fiberhome.cpecenter.db.FlowClassifier
import com.fiberhome.cpecenter.db.TrafficDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.math.roundToLong

class TrafficCollectorEngine(
    private val db: TrafficDatabase,
    val api: FiberHomeApiClient,
    private val onAlert: ((String, String) -> Unit)? = null,
    private val onStatusUpdate: ((String, Long, Long, Long) -> Unit)? = null,
    private val onStandbyChanged: ((Boolean) -> Unit)? = null,
    private val isWifiConnected: (() -> Boolean)? = null
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loopJob: Job? = null

    @Volatile var state: String = "CONNECTING"
    @Volatile var lastSampleTs: Long = 0L
    @Volatile var lastProbeTs: Long = 0L
    @Volatile var lastFlowTs: Long = 0L
    @Volatile var probePackets: Long = 0L
    @Volatile var unreadSms: Int = 0
    @Volatile var model: String = "LG6151M"
    @Volatile var firmware: String = ""
    @Volatile var tempC: Double = 0.0
    @Volatile var uptime: String = "-"
    @Volatile var wanIp: String = ""
    @Volatile var networkMode: String = ""
    @Volatile var liveTxBps: Long = 0L
    @Volatile var liveRxBps: Long = 0L
    @Volatile var todayLimitBytes: Long = 0L
    @Volatile var monthLimitBytes: Long = 0L
    @Volatile var lastCpeTotals: JSONObject = JSONObject()
    @Volatile var lastSignal: JSONObject = JSONObject()

    val liveDevices = ConcurrentHashMap<String, JSONObject>()
    private val speedHistory = CopyOnWriteArrayList<JSONObject>()
    @Volatile private var recentLiveFlows: List<JSONObject> = emptyList()
    val ipResolver = IpWhoisResolver()

    private class RawTick(val tsSec: Long, val tx: Double, val rx: Double)

    private var prevSampleMs: Long = 0L
    private val prevHostUpBpsBytes = HashMap<String, Double>()
    private val prevHostDownBpsBytes = HashMap<String, Double>()
    private val pendingRawTx = HashMap<String, Double>()
    private val pendingRawRx = HashMap<String, Double>()
    private val pendingTicks = HashMap<String, ArrayList<RawTick>>()

    private var prevOfficialTodayTx: Long = -1L
    private var prevOfficialTodayRx: Long = -1L
    private var prevDay: String = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd"))

    private val prevOpenWrtTx = HashMap<String, Long>()
    private val prevOpenWrtRx = HashMap<String, Long>()

    private var consecutiveNetErrors = 0
    private val wakeChannel = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var powerWakeUntilMs: Long = 0L
    @Volatile private var lastWakeEventMs: Long = 0L
    private var lastSlowPollMs = 0L
    private var lastHeartbeatMs = 0L
    private var lastAlertDayKey = ""
    private var lastAlertMonthKey = ""
    private val lastAlertDevDayKey = HashMap<String, String>()

    // Empirically matched to device.js speedFormat(val * 1024) bps / 8 = 128 B/s
    private val speedFactorBytesPerSec = 128.0

    fun applyConfigFromDb() {
        api.baseUrl = db.getSetting("cpeHost", "http://192.168.8.1")
        api.username = db.getSetting("cpeUser", "admin")
        val pass = db.getSetting("cpePass", "")
        if (pass.isNotEmpty()) api.password = pass
    }

    private suspend fun sleepInterruptible(ms: Long) {
        withTimeoutOrNull(ms) {
            wakeChannel.receive()
        }
    }

    fun wakeFromStandby(reason: String? = null, boostSec: Long = 180L) {
        val now = System.currentTimeMillis()
        if (state == "STANDBY_POWER_OFF") {
            if (boostSec > 0L) {
                val until = now + boostSec * 1000L
                if (until > powerWakeUntilMs) powerWakeUntilMs = until
            }
            if (!reason.isNullOrBlank() && (now - lastWakeEventMs) > 30_000L) {
                lastWakeEventMs = now
                db.recordPowerEvent("WAKE_SIGNAL", reason)
            }
            wakeChannel.trySend(Unit)
        }
    }

    fun start() {
        if (loopJob?.isActive == true) return
        applyConfigFromDb()
        loopJob = scope.launch {
            db.pruneOldMinuteSamples(7)
            db.pruneOldSecondSamples(3)
            db.pruneOldFlowSamples(7)
            while (isActive) {
                val mode = db.getSetting("sourceMode", "cpe_api")
                val pollSec = (db.getSetting("pollIntervalSec", "2").toLongOrNull() ?: 2L).coerceIn(1L, 30L)
                val standbySec = (db.getSetting("standbyIntervalSec", "60").toLongOrNull() ?: 60L).coerceIn(5L, 600L)

                try {
                    if (api.password.isBlank()) {
                        state = "AUTH_ERROR"
                        sleepInterruptible(5000)
                        continue
                    }
                    val nowMs = System.currentTimeMillis()
                    val inWakeBoost = nowMs < powerWakeUntilMs
                    val wifiUp = isWifiConnected?.invoke() ?: true
                    if (state == "STANDBY_POWER_OFF" && !wifiUp) {
                        val sleepSec = if (inWakeBoost) 15L else maxOf(standbySec, 300L)
                        sleepInterruptible(sleepSec * 1000L)
                        continue
                    }
                    pollOnce(mode)
                    if (state == "STANDBY_POWER_OFF") {
                        db.recordPowerEvent("POWER_ON", "LG6151M 已恢复供电并重新连线，开始续采流量")
                        onStandbyChanged?.invoke(false)
                    }
                    state = "ONLINE"
                    consecutiveNetErrors = 0
                    powerWakeUntilMs = 0L
                    while (wakeChannel.tryReceive().isSuccess) {}
                    sleepInterruptible(pollSec * 1000L)
                } catch (e: CpeSessionExpiredException) {
                    resetIntegrationBaseline()
                    if (e.kickedByOther) {
                        state = "CONFLICT_COOLDOWN"
                        db.recordPowerEvent("SESSION_CONFLICT", "检测到后台在别处登录，退避 30 秒后自动重连")
                        sleepInterruptible(30_000L)
                    } else {
                        sleepInterruptible(2000L)
                    }
                } catch (e: CpeAuthException) {
                    state = "AUTH_ERROR"
                    sleepInterruptible(10_000L)
                } catch (e: Exception) {
                    consecutiveNetErrors++
                    resetIntegrationBaseline()
                    if (consecutiveNetErrors >= 3 && state != "STANDBY_POWER_OFF") {
                        state = "STANDBY_POWER_OFF"
                        db.recordPowerEvent("POWER_OFF", "连续 3 次无法连接 LG6151M（可能宿舍熄灯断电），释放唤醒锁并进入深度省电待机")
                        onStandbyChanged?.invoke(true)
                    }
                    val inWakeBoost = System.currentTimeMillis() < powerWakeUntilMs
                    val waitSec = when {
                        state != "STANDBY_POWER_OFF" -> 3L
                        inWakeBoost -> 15L
                        else -> standbySec
                    }
                    sleepInterruptible(waitSec * 1000L)
                }
            }
        }
    }

    fun stop() {
        loopJob?.cancel()
        loopJob = null
    }

    fun triggerImmediatePoll() {
        stop()
        consecutiveNetErrors = 0
        powerWakeUntilMs = 0L
        if (state == "STANDBY_POWER_OFF") {
            onStandbyChanged?.invoke(false)
        }
        state = "CONNECTING"
        start()
    }

    private fun resetIntegrationBaseline() {
        prevSampleMs = 0L
        prevHostUpBpsBytes.clear()
        prevHostDownBpsBytes.clear()
        pendingRawTx.clear()
        pendingRawRx.clear()
        pendingTicks.clear()
    }

    private suspend fun pollOnce(sourceMode: String) {
        val now = System.currentTimeMillis()
        val today = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd"))
        if (today != prevDay) {
            prevDay = today
            prevOfficialTodayTx = -1L
            prevOfficialTodayRx = -1L
            pendingRawTx.clear()
            pendingRawRx.clear()
            pendingTicks.clear()
            db.pruneOldMinuteSamples(7)
            db.pruneOldSecondSamples(3)
            db.pruneOldFlowSamples(7)
        }

        val ts = api.fetchTrafficStats()
        val hosts = api.fetchOnlineDevices()
        val aliases = db.getDeviceAliasMap()

        val cpeTodayTx = ts.optString("TodayTotalTxBytes").toLongOrNull() ?: 0L
        val cpeTodayRx = ts.optString("TodayTotalRxBytes").toLongOrNull() ?: 0L
        val cpeTodayTotal = ts.optString("TodayTotalBytes").toLongOrNull() ?: (cpeTodayTx + cpeTodayRx)
        val cpeMonthTx = ts.optString("MonthTxBytes").toLongOrNull() ?: 0L
        val cpeMonthRx = ts.optString("MonthRxBytes").toLongOrNull() ?: 0L
        val cpeMonthTotal = ts.optString("MonthTotalBytes").toLongOrNull() ?: (cpeMonthTx + cpeMonthRx)
        val speedTxBytes = ts.optString("SpeedTxBytes").toLongOrNull() ?: 0L
        val speedRxBytes = ts.optString("SpeedRxBytes").toLongOrNull() ?: 0L

        todayLimitBytes = if (ts.optString("DayTrafficSwitch") == "1") {
            ts.optString("DayTrafficInput").toLongOrNull() ?: 0L
        } else 0L
        monthLimitBytes = if (ts.optString("MonthTrafficSwitch") == "1") {
            ts.optString("MonthTrafficInput").toLongOrNull() ?: 0L
        } else 0L

        liveTxBps = speedTxBytes * 8L
        liveRxBps = speedRxBytes * 8L
        lastCpeTotals = JSONObject()
            .put("todayTx", cpeTodayTx)
            .put("todayRx", cpeTodayRx)
            .put("todayTotal", cpeTodayTotal)
            .put("monthTx", cpeMonthTx)
            .put("monthRx", cpeMonthRx)
            .put("monthTotal", cpeMonthTotal)
            .put("monthStartDay", ts.optString("MonthStartDay", "1").toIntOrNull() ?: 1)

        speedHistory.add(JSONObject().put("ts", now).put("txBps", liveTxBps).put("rxBps", liveRxBps))
        while (speedHistory.size > 40) speedHistory.removeAt(0)

        val activeMacs = HashSet<String>(hosts.size)
        for (d in hosts) {
            val mac = d.optString("mac")
            activeMacs.add(mac)
            d.put("alias", aliases[mac] ?: "")
            liveDevices[mac] = d
            db.upsertDevice(
                mac = mac,
                hostname = d.optString("hostName"),
                devName = d.optString("devName"),
                ip = d.optString("ip"),
                ipv6 = d.optString("ipv6"),
                connType = d.optString("connectionType"),
                nowMs = now
            )
        }
        liveDevices.keys.retainAll(activeMacs)

        // Integrate host speeds & reconcile when official CPE counters advance (every ~6-10s)
        // In hybrid mode, automatically fall back to CPE rate integration if OpenWrt probe is stale (> 60s).
        val openwrtActive = lastProbeTs > 0L && (now - lastProbeTs) <= 60_000L
        val useCpeIntegration = sourceMode == "cpe_api" || (sourceMode == "hybrid" && !openwrtActive)
        if (useCpeIntegration) {
            if (prevSampleMs > 0L) {
                val dt = ((now - prevSampleMs) / 1000.0).coerceIn(0.5, 15.0)
                for (d in hosts) {
                    val mac = d.optString("mac")
                    val curUp = d.optDouble("upRaw", 0.0) * speedFactorBytesPerSec
                    val curDn = d.optDouble("downRaw", 0.0) * speedFactorBytesPerSec
                    val pUp = prevHostUpBpsBytes[mac] ?: curUp
                    val pDn = prevHostDownBpsBytes[mac] ?: curDn
                    val segTx = (pUp + curUp) * 0.5 * dt
                    val segRx = (pDn + curDn) * 0.5 * dt
                    pendingRawTx[mac] = (pendingRawTx[mac] ?: 0.0) + segTx
                    pendingRawRx[mac] = (pendingRawRx[mac] ?: 0.0) + segRx
                    if (segTx > 0.0 || segRx > 0.0) {
                        val list = pendingTicks.getOrPut(mac) { ArrayList() }
                        list.add(RawTick(now / 1000L, segTx, segRx))
                        if (list.size > 120) list.removeAt(0)
                    }
                    prevHostUpBpsBytes[mac] = curUp
                    prevHostDownBpsBytes[mac] = curDn
                }
            } else {
                for (d in hosts) {
                    val mac = d.optString("mac")
                    prevHostUpBpsBytes[mac] = d.optDouble("upRaw", 0.0) * speedFactorBytesPerSec
                    prevHostDownBpsBytes[mac] = d.optDouble("downRaw", 0.0) * speedFactorBytesPerSec
                }
            }
            prevSampleMs = now

            if (prevOfficialTodayTx >= 0L && prevOfficialTodayRx >= 0L) {
                val dTx = if (cpeTodayTx >= prevOfficialTodayTx) cpeTodayTx - prevOfficialTodayTx else 0L
                val dRx = if (cpeTodayRx >= prevOfficialTodayRx) cpeTodayRx - prevOfficialTodayRx else 0L
                val maxReasonableJump = 2L * 1024L * 1024L * 1024L
                val initialJumpFromZero = prevOfficialTodayTx == 0L && prevOfficialTodayRx == 0L && (dTx + dRx) > 50L * 1024L * 1024L
                if ((dTx + dRx) > maxReasonableJump || initialJumpFromZero) {
                    // Counter loaded real accumulated totals after login/reboot — sync baseline without spike
                    pendingRawTx.clear()
                    pendingRawRx.clear()
                    pendingTicks.clear()
                    prevOfficialTodayTx = cpeTodayTx
                    prevOfficialTodayRx = cpeTodayRx
                    db.updateCpeDailyTotals(today, cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx, 0L, 0L)
                } else if (dTx > 0L || dRx > 0L) {
                    reconcileAndPersist(now, today, dTx, dRx, cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx)
                    prevOfficialTodayTx = cpeTodayTx
                    prevOfficialTodayRx = cpeTodayRx
                }
            } else if (cpeTodayTx > 0L || cpeTodayRx > 0L) {
                prevOfficialTodayTx = cpeTodayTx
                prevOfficialTodayRx = cpeTodayRx
                db.updateCpeDailyTotals(today, cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx, 0L, 0L)
            }
        } else {
            // In openwrt_push or active hybrid mode, clear pending CPE integration baseline to avoid double-counting
            pendingRawTx.clear()
            pendingRawRx.clear()
            pendingTicks.clear()
            prevOfficialTodayTx = cpeTodayTx
            prevOfficialTodayRx = cpeTodayRx
            db.updateCpeDailyTotals(today, cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx, 0L, 0L)
        }

        lastSampleTs = now
        checkAlerts(today, cpeTodayTotal, cpeMonthTotal, hosts)
        onStatusUpdate?.invoke("ONLINE", cpeTodayTotal, liveTxBps, liveRxBps)

        if (now - lastHeartbeatMs > 25_000L) {
            lastHeartbeatMs = now
            api.heartbeat()
        }

        if (now - lastSlowPollMs > 60_000L) {
            lastSlowPollMs = now
            try {
                val dev = api.fetchDeviceInfo()
                model = dev.optString("model", "LG6151M")
                firmware = dev.optString("softwareVersion")
                tempC = dev.optDouble("tempC", 0.0)
                uptime = dev.optString("uptime", "-")
                val rf = api.fetchRfSignal()
                lastSignal = rf
                db.insertSignalSample(
                    ts = now,
                    workMode = rf.optString("workMode"),
                    band = rf.optString("band"),
                    pci = rf.optString("pci"),
                    rsrp = rf.optString("rsrp").toDoubleOrNull() ?: 0.0,
                    rsrq = rf.optString("rsrq").toDoubleOrNull() ?: 0.0,
                    sinr = rf.optString("sinr").toDoubleOrNull() ?: 0.0,
                    tempC = tempC,
                    wanTxBps = liveTxBps,
                    wanRxBps = liveRxBps
                )
                val wans = api.fetchNetworkInfo()
                if (wans.length() > 0) wanIp = wans.getJSONObject(0).optString("ipv4")
                val sim = api.fetchSimInfo()
                networkMode = sim.optString("networkModeLabel")
                val sms = api.fetchSmsInbox()
                unreadSms = sms.optInt("unread", 0)
            } catch (_: Exception) {
            }
        }
    }

    private fun reconcileAndPersist(
        nowMs: Long,
        day: String,
        officialDTx: Long,
        officialDRx: Long,
        cpeTodayTx: Long,
        cpeTodayRx: Long,
        cpeMonthTx: Long,
        cpeMonthRx: Long
    ) {
        val rawTxSum = pendingRawTx.values.sum()
        val rawRxSum = pendingRawRx.values.sum()
        val allMacs = (pendingRawTx.keys + pendingRawRx.keys).toSet()

        var allocatedTx = 0L
        var allocatedRx = 0L
        val allocTxMap = HashMap<String, Long>()
        val allocRxMap = HashMap<String, Long>()
        var topTxMac: String? = null
        var topTxRaw = -1.0
        var topRxMac: String? = null
        var topRxRaw = -1.0

        for (mac in allMacs) {
            val rTx = pendingRawTx[mac] ?: 0.0
            val rRx = pendingRawRx[mac] ?: 0.0
            val fTx = if (officialDTx > 0L && rawTxSum > 0.0) ((rTx / rawTxSum) * officialDTx).roundToLong() else 0L
            val fRx = if (officialDRx > 0L && rawRxSum > 0.0) ((rRx / rawRxSum) * officialDRx).roundToLong() else 0L
            allocTxMap[mac] = fTx
            allocRxMap[mac] = fRx
            allocatedTx += fTx
            allocatedRx += fRx
            if (rTx > topTxRaw) { topTxRaw = rTx; topTxMac = mac }
            if (rRx > topRxRaw) { topRxRaw = rRx; topRxMac = mac }
        }

        // Assign tiny rounding residual (+/- few bytes) to the top active device instead of creating a noisy 1B unattributed row
        var remTx = officialDTx - allocatedTx
        if (remTx != 0L && rawTxSum > 0.0 && topTxMac != null) {
            allocTxMap[topTxMac] = (allocTxMap[topTxMac] ?: 0L) + remTx
            if (allocTxMap[topTxMac]!! < 0L) allocTxMap[topTxMac] = 0L
            remTx = 0L
        }
        var remRx = officialDRx - allocatedRx
        if (remRx != 0L && rawRxSum > 0.0 && topRxMac != null) {
            allocRxMap[topRxMac] = (allocRxMap[topRxMac] ?: 0L) + remRx
            if (allocRxMap[topRxMac]!! < 0L) allocRxMap[topRxMac] = 0L
            remRx = 0L
        }

        val secondDeltas = ArrayList<TrafficDatabase.SecondDelta>()
        val fallbackTsSec = nowMs / 1000L
        for (mac in allMacs) {
            val rTx = (pendingRawTx[mac] ?: 0.0).roundToLong()
            val rRx = (pendingRawRx[mac] ?: 0.0).roundToLong()
            val fTx = allocTxMap[mac] ?: 0L
            val fRx = allocRxMap[mac] ?: 0L
            db.addTrafficDelta(nowMs, mac, fTx, fRx, rTx, rRx, "cpe_api", writeSecondSample = false)
            distributeAcrossTicks(pendingTicks[mac], fTx, fRx, fallbackTsSec, mac, secondDeltas)
        }

        val finalUnattrTx = remTx.coerceAtLeast(0L)
        val finalUnattrRx = remRx.coerceAtLeast(0L)
        if (finalUnattrTx > 0L || finalUnattrRx > 0L) {
            db.addTrafficDelta(nowMs, TrafficDatabase.UNATTRIBUTED_MAC, finalUnattrTx, finalUnattrRx, 0L, 0L, "cpe_api", writeSecondSample = false)
            secondDeltas.add(TrafficDatabase.SecondDelta(fallbackTsSec, TrafficDatabase.UNATTRIBUTED_MAC, finalUnattrTx, finalUnattrRx, "cpe_api"))
        }
        if (secondDeltas.isNotEmpty()) {
            db.addSecondDeltasBatch(secondDeltas)
        }

        pendingRawTx.clear()
        pendingRawRx.clear()
        pendingTicks.clear()
        db.updateCpeDailyTotals(day, cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx, officialDTx, officialDRx)
    }

    private fun distributeAcrossTicks(
        ticks: List<RawTick>?,
        totalTx: Long,
        totalRx: Long,
        fallbackTsSec: Long,
        mac: String,
        out: MutableList<TrafficDatabase.SecondDelta>
    ) {
        if (totalTx <= 0L && totalRx <= 0L) return
        if (ticks.isNullOrEmpty()) {
            out.add(TrafficDatabase.SecondDelta(fallbackTsSec, mac, totalTx, totalRx, "cpe_api"))
            return
        }
        val n = ticks.size
        val sumTx = ticks.sumOf { it.tx }
        val sumRx = ticks.sumOf { it.rx }
        val txAlloc = LongArray(n)
        val rxAlloc = LongArray(n)

        if (totalTx > 0L) {
            if (sumTx > 0.0) {
                var used = 0L
                var maxIdx = n - 1
                var maxVal = -1.0
                for (i in 0 until n) {
                    val share = ((ticks[i].tx / sumTx) * totalTx).toLong().coerceAtLeast(0L)
                    txAlloc[i] = share
                    used += share
                    if (ticks[i].tx > maxVal) { maxVal = ticks[i].tx; maxIdx = i }
                }
                txAlloc[maxIdx] = txAlloc[maxIdx] + (totalTx - used)
            } else {
                txAlloc[n - 1] = totalTx
            }
        }
        if (totalRx > 0L) {
            if (sumRx > 0.0) {
                var used = 0L
                var maxIdx = n - 1
                var maxVal = -1.0
                for (i in 0 until n) {
                    val share = ((ticks[i].rx / sumRx) * totalRx).toLong().coerceAtLeast(0L)
                    rxAlloc[i] = share
                    used += share
                    if (ticks[i].rx > maxVal) { maxVal = ticks[i].rx; maxIdx = i }
                }
                rxAlloc[maxIdx] = rxAlloc[maxIdx] + (totalRx - used)
            } else {
                rxAlloc[n - 1] = totalRx
            }
        }

        val merged = LinkedHashMap<Long, LongArray>()
        for (i in 0 until n) {
            val tx = txAlloc[i]
            val rx = rxAlloc[i]
            if (tx <= 0L && rx <= 0L) continue
            val pair = merged.getOrPut(ticks[i].tsSec) { LongArray(2) }
            pair[0] += tx
            pair[1] += rx
        }
        for ((tsSec, pair) in merged) {
            out.add(TrafficDatabase.SecondDelta(tsSec, mac, pair[0], pair[1], "cpe_api"))
        }
    }

    fun ingestOpenWrtMetrics(payload: JSONObject): JSONObject {
        val now = System.currentTimeMillis()
        val sourceMode = db.getSetting("sourceMode", "cpe_api")
        val devices = payload.optJSONArray("devices") ?: JSONArray()
        var accepted = 0
        for (i in 0 until devices.length()) {
            val d = devices.getJSONObject(i)
            val mac = d.optString("mac").uppercase()
            if (mac.isBlank()) continue
            val txTotal = d.optLong("tx_bytes", -1L)
            val rxTotal = d.optLong("rx_bytes", -1L)
            if (txTotal < 0L || rxTotal < 0L) continue
            val prevTx = prevOpenWrtTx[mac]
            val prevRx = prevOpenWrtRx[mac]
            val dTx = when {
                prevTx == null -> 0L
                txTotal >= prevTx -> txTotal - prevTx
                else -> txTotal // Router reboot counter reset
            }
            val dRx = when {
                prevRx == null -> 0L
                rxTotal >= prevRx -> rxTotal - prevRx
                else -> rxTotal
            }
            prevOpenWrtTx[mac] = txTotal
            prevOpenWrtRx[mac] = rxTotal
            db.upsertDevice(
                mac = mac,
                hostname = d.optString("hostname"),
                ip = d.optString("ip"),
                nowMs = now
            )
            if (sourceMode != "cpe_api" && (dTx > 0L || dRx > 0L)) {
                db.addTrafficDelta(now, mac, dTx, dRx, dTx, dRx, "openwrt")
            }
            accepted++
        }
        val flowsArr = payload.optJSONArray("flows")
        val flowDeltas = ArrayList<TrafficDatabase.FlowDelta>()
        val liveList = ArrayList<JSONObject>()
        val unresolvedIps = ArrayList<String>()
        if (flowsArr != null && flowsArr.length() > 0) {
            val dstIps = ArrayList<String>(flowsArr.length())
            for (i in 0 until flowsArr.length()) {
                val ip = flowsArr.optJSONObject(i)?.optString("dst_ip")?.trim()?.lowercase().orEmpty()
                if (ip.isNotBlank()) dstIps.add(ip)
            }
            val ipMetaMap = db.getIpMetaMap(dstIps)
            for (i in 0 until flowsArr.length()) {
                val f = flowsArr.optJSONObject(i) ?: continue
                val mac = f.optString("mac").uppercase()
                val dstIp = f.optString("dst_ip").trim().lowercase()
                if (mac.isBlank() || dstIp.isBlank()) continue
                val dstPort = f.optInt("dst_port", 0)
                val proto = f.optString("proto", "tcp").lowercase().ifBlank { "tcp" }
                val domain = f.optString("domain").trim().lowercase()
                val tx = f.optLong("tx_bytes", 0L).coerceAtLeast(0L)
                val rx = f.optLong("rx_bytes", 0L).coerceAtLeast(0L)
                if (tx <= 0L && rx <= 0L) continue
                val meta = ipMetaMap[dstIp]
                if (domain.isBlank() && meta == null && FlowClassifier.isPublicIp(dstIp) && FlowClassifier.classifyByCidr(dstIp) == null) {
                    unresolvedIps.add(dstIp)
                }
                val cls = FlowClassifier.classify(domain, dstIp, dstPort, proto, meta)
                flowDeltas.add(
                    TrafficDatabase.FlowDelta(
                        mac = mac,
                        dstIp = dstIp,
                        dstPort = dstPort,
                        proto = proto,
                        domain = domain,
                        appName = cls.appName,
                        isProxySuspect = cls.isProxySuspect,
                        txBytes = tx,
                        rxBytes = rx
                    )
                )
                liveList.add(
                    JSONObject()
                        .put("mac", mac)
                        .put("domain", domain)
                        .put("dstIp", dstIp)
                        .put("dstPort", dstPort)
                        .put("proto", proto)
                        .put("appName", cls.appName)
                        .put("isProxySuspect", cls.isProxySuspect)
                        .put("ipInfo", meta?.summary().orEmpty())
                        .put("txBytes", tx)
                        .put("rxBytes", rx)
                        .put("totalBytes", tx + rx)
                        .put("ts", now)
                )
            }
            if (flowDeltas.isNotEmpty()) {
                db.addFlowDeltasBatch(now, flowDeltas)
                lastFlowTs = now
                val topLive = liveList.sortedByDescending { it.optLong("totalBytes", 0L) }.take(40)
                recentLiveFlows = topLive
            }
            if (unresolvedIps.isNotEmpty()) {
                ipResolver.enqueueBackground(unresolvedIps, db, scope)
            }
        }

        lastProbeTs = now
        probePackets++
        return JSONObject()
            .put("ok", true)
            .put("accepted", accepted)
            .put("flowsAccepted", flowDeltas.size)
            .put("ts", now)
    }

    fun enqueueFlowIpEnrichment(mac: String?, startMs: Long, endMs: Long) {
        val ips = db.getUnresolvedFlowIps(mac, startMs, endMs, 20)
        if (ips.isNotEmpty()) {
            ipResolver.enqueueBackground(ips, db, scope)
        }
    }

    suspend fun enrichUnresolvedIpsNow(mac: String?, startMs: Long, endMs: Long): Int {
        val ips = db.getUnresolvedFlowIps(mac, startMs, endMs, 80)
        if (ips.isEmpty()) return 0
        return ipResolver.resolveBatch(ips, db)
    }

    fun getLiveFlowsJson(mac: String? = null): JSONArray {
        val arr = JSONArray()
        val now = System.currentTimeMillis()
        val norm = mac?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        for (f in recentLiveFlows) {
            if (now - f.optLong("ts", 0L) > 60_000L) continue
            if (norm != null && f.optString("mac") != norm) continue
            arr.put(f)
        }
        return arr
    }

    private fun checkAlerts(day: String, todayTotal: Long, monthTotal: Long, hosts: List<JSONObject>) {
        val dayGb = db.getSetting("alertDayGb", "0").toDoubleOrNull() ?: 0.0
        val monthGb = db.getSetting("alertMonthGb", "0").toDoubleOrNull() ?: 0.0
        val devDayGb = db.getSetting("alertDeviceDayGb", "0").toDoubleOrNull() ?: 0.0
        if (dayGb > 0 && todayTotal >= (dayGb * 1_073_741_824.0) && lastAlertDayKey != day) {
            lastAlertDayKey = day
            val msg = "今日总流量已达 %.2f GB，超过阈值 %.1f GB".format(todayTotal / 1_073_741_824.0, dayGb)
            db.recordPowerEvent("ALERT", msg)
            onAlert?.invoke("日流量告警", msg)
        }
        val monthKey = day.substring(0, 7)
        if (monthGb > 0 && monthTotal >= (monthGb * 1_073_741_824.0) && lastAlertMonthKey != monthKey) {
            lastAlertMonthKey = monthKey
            val msg = "本月总流量已达 %.2f GB，超过阈值 %.1f GB".format(monthTotal / 1_073_741_824.0, monthGb)
            db.recordPowerEvent("ALERT", msg)
            onAlert?.invoke("月流量告警", msg)
        }
        if (devDayGb > 0) {
            val limBytes = (devDayGb * 1_073_741_824.0).toLong()
            for (d in hosts) {
                val mac = d.optString("mac")
                val k = "$day:$mac"
                if (lastAlertDevDayKey[mac] == k) continue
                val used = db.getTodayDeviceTotal(mac)
                if (used >= limBytes) {
                    lastAlertDevDayKey[mac] = k
                    val name = d.optString("alias").ifBlank { d.optString("devName").ifBlank { d.optString("hostName").ifBlank { mac } } }
                    val msg = "设备 $name 今日已消耗 %.2f GB".format(used / 1_073_741_824.0)
                    db.recordPowerEvent("ALERT", msg)
                    onAlert?.invoke("单设备流量告警", msg)
                }
            }
        }
    }

    fun getSpeedHistoryJson(): JSONArray {
        val arr = JSONArray()
        for (p in speedHistory) arr.put(p)
        return arr
    }

    fun getActiveDevicesJson(): JSONArray {
        val arr = JSONArray()
        val list = liveDevices.values.sortedByDescending { it.optLong("upBps", 0L) + it.optLong("downBps", 0L) }
        for (d in list) arr.put(d)
        return arr
    }
}
