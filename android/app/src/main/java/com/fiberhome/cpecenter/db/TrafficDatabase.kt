package com.fiberhome.cpecenter.db

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

class TrafficDatabase(context: Context) :
    SQLiteOpenHelper(context, "cpe_traffic.db", null, 4) {

    data class SecondDelta(
        val tsSec: Long,
        val mac: String,
        val txBytes: Long,
        val rxBytes: Long,
        val source: String = "cpe_api"
    )

    data class FlowDelta(
        val mac: String,
        val dstIp: String,
        val dstPort: Int,
        val proto: String,
        val domain: String,
        val appName: String,
        val isProxySuspect: Boolean,
        val txBytes: Long,
        val rxBytes: Long
    )

    private class FlowAcc(
        var tx: Long = 0L,
        var rx: Long = 0L,
        var hits: Long = 0L,
        var lastSeen: Long = 0L,
        var isProxy: Boolean = false,
        var isP2p: Boolean = false,
        var appName: String = "",
        var domain: String = "",
        var dstIp: String = "",
        var dstPort: Int = 0,
        var proto: String = "",
        var mac: String = "",
        var ipInfo: String = "",
        val domains: HashSet<String> = HashSet(),
        val endpoints: HashSet<String> = HashSet()
    )

    private class RawFlowRow(
        val mac: String,
        val domain: String,
        val dstIp: String,
        val dstPort: Int,
        val proto: String,
        val tx: Long,
        val rx: Long,
        val hits: Long,
        val lastSeen: Long
    )

    companion object {
        const val UNATTRIBUTED_MAC = "__UNATTRIBUTED__"
        private val DAY_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd")
        private val TIME_HMS_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")
        private val TIME_HM_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm")
        private val DATE_HM_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("MM-dd HH:mm")
    }

    override fun onConfigure(db: SQLiteDatabase) {
        super.onConfigure(db)
        db.enableWriteAheadLogging()
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS devices (
                mac TEXT PRIMARY KEY,
                alias TEXT DEFAULT '',
                hostname TEXT DEFAULT '',
                dev_name TEXT DEFAULT '',
                last_ip TEXT DEFAULT '',
                last_ipv6 TEXT DEFAULT '',
                conn_type TEXT DEFAULT '',
                rssi TEXT DEFAULT '',
                first_seen INTEGER DEFAULT 0,
                last_seen INTEGER DEFAULT 0,
                alert_daily_mb INTEGER DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS traffic_samples_minute (
                bucket_ts INTEGER NOT NULL,
                mac TEXT NOT NULL,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                raw_tx_bytes INTEGER NOT NULL DEFAULT 0,
                raw_rx_bytes INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'cpe_api',
                PRIMARY KEY (bucket_ts, mac)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS traffic_daily (
                day TEXT NOT NULL,
                mac TEXT NOT NULL,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                raw_tx_bytes INTEGER NOT NULL DEFAULT 0,
                raw_rx_bytes INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'cpe_api',
                PRIMARY KEY (day, mac)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS cpe_totals_daily (
                day TEXT PRIMARY KEY,
                cpe_today_tx INTEGER NOT NULL DEFAULT 0,
                cpe_today_rx INTEGER NOT NULL DEFAULT 0,
                cpe_month_tx INTEGER NOT NULL DEFAULT 0,
                cpe_month_rx INTEGER NOT NULL DEFAULT 0,
                accumulated_tx INTEGER NOT NULL DEFAULT 0,
                accumulated_rx INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS signal_history (
                ts INTEGER PRIMARY KEY,
                work_mode TEXT DEFAULT '',
                band TEXT DEFAULT '',
                pci TEXT DEFAULT '',
                rsrp REAL DEFAULT 0,
                rsrq REAL DEFAULT 0,
                sinr REAL DEFAULT 0,
                temp_c REAL DEFAULT 0,
                wan_tx_bps INTEGER DEFAULT 0,
                wan_rx_bps INTEGER DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS power_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS traffic_samples_second (
                ts_sec INTEGER NOT NULL,
                mac TEXT NOT NULL,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'cpe_api',
                PRIMARY KEY (ts_sec, mac)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS traffic_flows_hourly (
                hour_ts INTEGER NOT NULL,
                mac TEXT NOT NULL,
                domain TEXT NOT NULL DEFAULT '',
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL DEFAULT 0,
                proto TEXT NOT NULL DEFAULT 'tcp',
                app_name TEXT NOT NULL DEFAULT '',
                is_proxy INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                hit_count INTEGER NOT NULL DEFAULT 1,
                last_seen INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (hour_ts, mac, domain, dst_ip, dst_port, proto)
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS ip_whois_cache (
                ip TEXT PRIMARY KEY,
                country TEXT DEFAULT '',
                country_code TEXT DEFAULT '',
                region TEXT DEFAULT '',
                city TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                org TEXT DEFAULT '',
                asn TEXT DEFAULT '',
                reverse_host TEXT DEFAULT '',
                updated_at INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS kv_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS traffic_samples_second (
                    ts_sec INTEGER NOT NULL,
                    mac TEXT NOT NULL,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'cpe_api',
                    PRIMARY KEY (ts_sec, mac)
                )
                """.trimIndent()
            )
        }
        if (oldVersion < 3) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS traffic_flows_hourly (
                    hour_ts INTEGER NOT NULL,
                    mac TEXT NOT NULL,
                    domain TEXT NOT NULL DEFAULT '',
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL DEFAULT 0,
                    proto TEXT NOT NULL DEFAULT 'tcp',
                    app_name TEXT NOT NULL DEFAULT '',
                    is_proxy INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    last_seen INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hour_ts, mac, domain, dst_ip, dst_port, proto)
                )
                """.trimIndent()
            )
        }
        if (oldVersion < 4) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS ip_whois_cache (
                    ip TEXT PRIMARY KEY,
                    country TEXT DEFAULT '',
                    country_code TEXT DEFAULT '',
                    region TEXT DEFAULT '',
                    city TEXT DEFAULT '',
                    isp TEXT DEFAULT '',
                    org TEXT DEFAULT '',
                    asn TEXT DEFAULT '',
                    reverse_host TEXT DEFAULT '',
                    updated_at INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent()
            )
        }
    }

    fun getSetting(key: String, defaultValue: String = ""): String {
        readableDatabase.rawQuery("SELECT value FROM kv_settings WHERE key=?", arrayOf(key)).use { c ->
            return if (c.moveToFirst()) c.getString(0) else defaultValue
        }
    }

    fun setSetting(key: String, value: String) {
        val cv = ContentValues().apply {
            put("key", key)
            put("value", value)
        }
        writableDatabase.insertWithOnConflict("kv_settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getOrCreateProbeToken(): String {
        val existing = getSetting("probeToken", "")
        if (existing.isNotBlank()) return existing
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        val token = bytes.joinToString("") { "%02x".format(it) }
        setSetting("probeToken", token)
        return token
    }

    fun regenerateProbeToken(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        val token = bytes.joinToString("") { "%02x".format(it) }
        setSetting("probeToken", token)
        return token
    }

    fun upsertDevice(
        mac: String,
        hostname: String = "",
        devName: String = "",
        ip: String = "",
        ipv6: String = "",
        connType: String = "",
        rssi: String = "",
        nowMs: Long = System.currentTimeMillis()
    ) {
        val norm = mac.uppercase()
        if (norm.isBlank() || norm == UNATTRIBUTED_MAC) return
        val db = writableDatabase
        val exists = db.rawQuery("SELECT first_seen FROM devices WHERE mac=?", arrayOf(norm)).use { it.moveToFirst() }
        if (!exists) {
            val cv = ContentValues().apply {
                put("mac", norm)
                put("hostname", hostname)
                put("dev_name", devName)
                put("last_ip", ip)
                put("last_ipv6", ipv6)
                put("conn_type", connType)
                put("rssi", rssi)
                put("first_seen", nowMs)
                put("last_seen", nowMs)
            }
            db.insert("devices", null, cv)
        } else {
            val cv = ContentValues().apply {
                if (hostname.isNotBlank()) put("hostname", hostname)
                if (devName.isNotBlank()) put("dev_name", devName)
                if (ip.isNotBlank()) put("last_ip", ip)
                if (ipv6.isNotBlank()) put("last_ipv6", ipv6)
                if (connType.isNotBlank()) put("conn_type", connType)
                if (rssi.isNotBlank()) put("rssi", rssi)
                put("last_seen", nowMs)
            }
            db.update("devices", cv, "mac=?", arrayOf(norm))
        }
    }

    fun setDeviceAlias(mac: String, alias: String) {
        val norm = mac.uppercase()
        upsertDevice(norm)
        val cv = ContentValues().apply { put("alias", alias) }
        writableDatabase.update("devices", cv, "mac=?", arrayOf(norm))
    }

    fun getDeviceAliasMap(): Map<String, String> {
        val out = HashMap<String, String>()
        readableDatabase.rawQuery("SELECT mac, alias FROM devices WHERE alias != ''", null).use { c ->
            while (c.moveToNext()) out[c.getString(0)] = c.getString(1)
        }
        return out
    }

    fun addTrafficDelta(
        tsMs: Long,
        mac: String,
        txBytes: Long,
        rxBytes: Long,
        rawTxBytes: Long = txBytes,
        rawRxBytes: Long = rxBytes,
        source: String = "cpe_api",
        writeSecondSample: Boolean = true
    ) {
        if (txBytes <= 0L && rxBytes <= 0L && rawTxBytes <= 0L && rawRxBytes <= 0L) return
        val norm = mac.uppercase()
        val bucketTs = (tsMs / 60_000L) * 60_000L
        val tsSec = tsMs / 1000L
        val day = Instant.ofEpochMilli(tsMs).atZone(ZoneId.systemDefault()).toLocalDate().format(DAY_FMT)
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL(
                "INSERT OR IGNORE INTO traffic_samples_minute(bucket_ts, mac, tx_bytes, rx_bytes, raw_tx_bytes, raw_rx_bytes, source) VALUES(?, ?, 0, 0, 0, 0, ?)",
                arrayOf(bucketTs, norm, source)
            )
            db.execSQL(
                "UPDATE traffic_samples_minute SET tx_bytes = tx_bytes + ?, rx_bytes = rx_bytes + ?, raw_tx_bytes = raw_tx_bytes + ?, raw_rx_bytes = raw_rx_bytes + ?, source = ? WHERE bucket_ts = ? AND mac = ?",
                arrayOf(txBytes, rxBytes, rawTxBytes, rawRxBytes, source, bucketTs, norm)
            )
            db.execSQL(
                "INSERT OR IGNORE INTO traffic_daily(day, mac, tx_bytes, rx_bytes, raw_tx_bytes, raw_rx_bytes, source) VALUES(?, ?, 0, 0, 0, 0, ?)",
                arrayOf(day, norm, source)
            )
            db.execSQL(
                "UPDATE traffic_daily SET tx_bytes = tx_bytes + ?, rx_bytes = rx_bytes + ?, raw_tx_bytes = raw_tx_bytes + ?, raw_rx_bytes = raw_rx_bytes + ?, source = ? WHERE day = ? AND mac = ?",
                arrayOf(txBytes, rxBytes, rawTxBytes, rawRxBytes, source, day, norm)
            )
            if (writeSecondSample && (txBytes > 0L || rxBytes > 0L)) {
                db.execSQL(
                    "INSERT OR IGNORE INTO traffic_samples_second(ts_sec, mac, tx_bytes, rx_bytes, source) VALUES(?, ?, 0, 0, ?)",
                    arrayOf(tsSec, norm, source)
                )
                db.execSQL(
                    "UPDATE traffic_samples_second SET tx_bytes = tx_bytes + ?, rx_bytes = rx_bytes + ?, source = ? WHERE ts_sec = ? AND mac = ?",
                    arrayOf(txBytes, rxBytes, source, tsSec, norm)
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun addSecondDeltasBatch(deltas: List<SecondDelta>) {
        if (deltas.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (d in deltas) {
                if (d.txBytes <= 0L && d.rxBytes <= 0L) continue
                val norm = d.mac.uppercase()
                db.execSQL(
                    "INSERT OR IGNORE INTO traffic_samples_second(ts_sec, mac, tx_bytes, rx_bytes, source) VALUES(?, ?, 0, 0, ?)",
                    arrayOf(d.tsSec, norm, d.source)
                )
                db.execSQL(
                    "UPDATE traffic_samples_second SET tx_bytes = tx_bytes + ?, rx_bytes = rx_bytes + ?, source = ? WHERE ts_sec = ? AND mac = ?",
                    arrayOf(d.txBytes, d.rxBytes, d.source, d.tsSec, norm)
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun updateCpeDailyTotals(
        day: String,
        cpeTodayTx: Long,
        cpeTodayRx: Long,
        cpeMonthTx: Long,
        cpeMonthRx: Long,
        deltaTx: Long,
        deltaRx: Long
    ) {
        val now = System.currentTimeMillis()
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL(
                "INSERT OR IGNORE INTO cpe_totals_daily(day, cpe_today_tx, cpe_today_rx, cpe_month_tx, cpe_month_rx, accumulated_tx, accumulated_rx, updated_at) VALUES(?, 0, 0, 0, 0, 0, 0, ?)",
                arrayOf(day, now)
            )
            db.execSQL(
                "UPDATE cpe_totals_daily SET cpe_today_tx = ?, cpe_today_rx = ?, cpe_month_tx = ?, cpe_month_rx = ?, accumulated_tx = accumulated_tx + ?, accumulated_rx = accumulated_rx + ?, updated_at = ? WHERE day = ?",
                arrayOf(cpeTodayTx, cpeTodayRx, cpeMonthTx, cpeMonthRx, maxOf(0L, deltaTx), maxOf(0L, deltaRx), now, day)
            )
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun insertSignalSample(
        ts: Long,
        workMode: String,
        band: String,
        pci: String,
        rsrp: Double,
        rsrq: Double,
        sinr: Double,
        tempC: Double,
        wanTxBps: Long,
        wanRxBps: Long
    ) {
        val cv = ContentValues().apply {
            put("ts", ts)
            put("work_mode", workMode)
            put("band", band)
            put("pci", pci)
            put("rsrp", rsrp)
            put("rsrq", rsrq)
            put("sinr", sinr)
            put("temp_c", tempC)
            put("wan_tx_bps", wanTxBps)
            put("wan_rx_bps", wanRxBps)
        }
        writableDatabase.insertWithOnConflict("signal_history", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun recordPowerEvent(eventType: String, message: String) {
        val cv = ContentValues().apply {
            put("ts", System.currentTimeMillis())
            put("event_type", eventType)
            put("message", message)
        }
        writableDatabase.insert("power_events", null, cv)
    }

    fun getRecentEvents(limit: Int = 30): JSONArray {
        val arr = JSONArray()
        readableDatabase.rawQuery(
            "SELECT ts, event_type, message FROM power_events ORDER BY id DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                arr.put(
                    JSONObject()
                        .put("ts", c.getLong(0))
                        .put("eventType", c.getString(1))
                        .put("message", c.getString(2))
                )
            }
        }
        return arr
    }

    fun getSignalHistory(limit: Int = 120): JSONArray {
        val list = ArrayList<JSONObject>()
        readableDatabase.rawQuery(
            "SELECT ts, work_mode, band, pci, rsrp, rsrq, sinr, temp_c, wan_tx_bps, wan_rx_bps FROM signal_history ORDER BY ts DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                list.add(
                    JSONObject()
                        .put("ts", c.getLong(0))
                        .put("workMode", c.getString(1))
                        .put("band", c.getString(2))
                        .put("pci", c.getString(3))
                        .put("rsrp", c.getDouble(4))
                        .put("rsrq", c.getDouble(5))
                        .put("sinr", c.getDouble(6))
                        .put("tempC", c.getDouble(7))
                        .put("wanTxBps", c.getLong(8))
                        .put("wanRxBps", c.getLong(9))
                )
            }
        }
        val arr = JSONArray()
        for (i in list.indices.reversed()) arr.put(list[i])
        return arr
    }

    fun resolveDateRange(range: String, startParam: String?, endParam: String?, billingStartDay: Int): Pair<String, String> {
        val today = LocalDate.now()
        return when (range) {
            "yesterday" -> {
                val y = today.minusDays(1).format(DAY_FMT)
                y to y
            }
            "7d" -> today.minusDays(6).format(DAY_FMT) to today.format(DAY_FMT)
            "month" -> {
                val safeDay = billingStartDay.coerceIn(1, 28)
                val start = if (today.dayOfMonth >= safeDay) {
                    today.withDayOfMonth(safeDay)
                } else {
                    today.minusMonths(1).withDayOfMonth(safeDay)
                }
                start.format(DAY_FMT) to today.format(DAY_FMT)
            }
            "custom" -> {
                val s = startParam?.takeIf { it.length == 10 } ?: today.format(DAY_FMT)
                val e = endParam?.takeIf { it.length == 10 } ?: today.format(DAY_FMT)
                s to e
            }
            else -> today.format(DAY_FMT) to today.format(DAY_FMT)
        }
    }

    fun queryDevicesTraffic(startDay: String, endDay: String, liveMap: Map<String, JSONObject>): JSONObject {
        val devicesArr = JSONArray()
        var attrTx = 0L
        var attrRx = 0L
        var unattrTx = 0L
        var unattrRx = 0L

        val sql = """
            SELECT t.mac, SUM(t.tx_bytes) AS tx, SUM(t.rx_bytes) AS rx, MAX(t.source) AS src,
                   d.alias, d.hostname, d.dev_name, d.last_ip, d.last_ipv6
            FROM traffic_daily t
            LEFT JOIN devices d ON t.mac = d.mac
            WHERE t.day BETWEEN ? AND ?
            GROUP BY t.mac
            ORDER BY (SUM(t.tx_bytes) + SUM(t.rx_bytes)) DESC
        """.trimIndent()

        readableDatabase.rawQuery(sql, arrayOf(startDay, endDay)).use { c ->
            while (c.moveToNext()) {
                val mac = c.getString(0)
                val tx = c.getLong(1)
                val rx = c.getLong(2)
                val src = c.getString(3) ?: "cpe_api"
                val isUnattr = mac == UNATTRIBUTED_MAC
                if (isUnattr) {
                    unattrTx += tx
                    unattrRx += rx
                } else {
                    attrTx += tx
                    attrRx += rx
                }
                val live = liveMap[mac]
                devicesArr.put(
                    JSONObject()
                        .put("mac", mac)
                        .put("isUnattributed", isUnattr)
                        .put("alias", c.getString(4) ?: "")
                        .put("hostName", c.getString(5) ?: "")
                        .put("devName", c.getString(6) ?: "")
                        .put("ip", live?.optString("ip") ?: c.getString(7) ?: "")
                        .put("ipv6", live?.optString("ipv6") ?: c.getString(8) ?: "")
                        .put("online", live != null)
                        .put("upBps", live?.optLong("upBps") ?: 0L)
                        .put("downBps", live?.optLong("downBps") ?: 0L)
                        .put("txBytes", tx)
                        .put("rxBytes", rx)
                        .put("totalBytes", tx + rx)
                        .put("source", src)
                )
            }
        }

        val officialTx = attrTx + unattrTx
        val officialRx = attrRx + unattrRx
        return JSONObject()
            .put("startDay", startDay)
            .put("endDay", endDay)
            .put("devices", devicesArr)
            .put(
                "totals",
                JSONObject()
                    .put("attributedTx", attrTx)
                    .put("attributedRx", attrRx)
                    .put("attributedTotal", attrTx + attrRx)
                    .put("unattributedTx", unattrTx)
                    .put("unattributedRx", unattrRx)
                    .put("officialTx", officialTx)
                    .put("officialRx", officialRx)
                    .put("officialTotal", officialTx + officialRx)
            )
    }

    fun queryDailyTotals(days: Int = 14): JSONArray {
        val start = LocalDate.now().minusDays((days - 1).toLong()).format(DAY_FMT)
        val arr = JSONArray()
        readableDatabase.rawQuery(
            """
            SELECT day, SUM(tx_bytes), SUM(rx_bytes)
            FROM traffic_daily
            WHERE day >= ?
            GROUP BY day
            ORDER BY day ASC
            """.trimIndent(),
            arrayOf(start)
        ).use { c ->
            while (c.moveToNext()) {
                val tx = c.getLong(1)
                val rx = c.getLong(2)
                arr.put(JSONObject().put("day", c.getString(0)).put("txBytes", tx).put("rxBytes", rx).put("totalBytes", tx + rx))
            }
        }
        return arr
    }

    fun queryHourlyTraffic(day: String?, mac: String? = null): JSONObject {
        val targetDate = try {
            if (!day.isNullOrBlank()) LocalDate.parse(day, DAY_FMT) else LocalDate.now()
        } catch (_: Exception) {
            LocalDate.now()
        }
        val dayStr = targetDate.format(DAY_FMT)
        val zone = ZoneId.systemDefault()
        val startMs = targetDate.atStartOfDay(zone).toInstant().toEpochMilli()
        val endMs = targetDate.plusDays(1).atStartOfDay(zone).toInstant().toEpochMilli()
        val hours = JSONArray()

        if (!mac.isNullOrBlank()) {
            val norm = mac.uppercase()
            val txArr = LongArray(24)
            val rxArr = LongArray(24)
            readableDatabase.rawQuery(
                """
                SELECT MIN(bucket_ts), COALESCE(SUM(tx_bytes), 0), COALESCE(SUM(rx_bytes), 0)
                FROM traffic_samples_minute
                WHERE mac = ? AND bucket_ts >= ? AND bucket_ts < ?
                GROUP BY (bucket_ts / 900000)
                """.trimIndent(),
                arrayOf(norm, startMs.toString(), endMs.toString())
            ).use { c ->
                while (c.moveToNext()) {
                    val hr = Instant.ofEpochMilli(c.getLong(0)).atZone(zone).hour
                    if (hr in 0..23) {
                        txArr[hr] += c.getLong(1)
                        rxArr[hr] += c.getLong(2)
                    }
                }
            }
            for (h in 0..23) {
                val tx = txArr[h]
                val rx = rxArr[h]
                hours.put(
                    JSONObject()
                        .put("hour", h)
                        .put("label", "%02d:00".format(h))
                        .put("txBytes", tx)
                        .put("rxBytes", rx)
                        .put("totalBytes", tx + rx)
                )
            }
            return JSONObject().put("day", dayStr).put("mac", norm).put("hours", hours)
        }

        val hourTx = LongArray(24)
        val hourRx = LongArray(24)
        val hourDevMaps = Array(24) { LinkedHashMap<String, JSONObject>() }
        readableDatabase.rawQuery(
            """
            SELECT MIN(s.bucket_ts),
                   s.mac,
                   COALESCE(SUM(s.tx_bytes), 0),
                   COALESCE(SUM(s.rx_bytes), 0),
                   COALESCE(d.alias, ''),
                   COALESCE(d.hostname, ''),
                   COALESCE(d.dev_name, ''),
                   COALESCE(d.last_ip, '')
            FROM traffic_samples_minute s
            LEFT JOIN devices d ON s.mac = d.mac
            WHERE s.bucket_ts >= ? AND s.bucket_ts < ?
            GROUP BY (s.bucket_ts / 900000), s.mac
            """.trimIndent(),
            arrayOf(startMs.toString(), endMs.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val hr = Instant.ofEpochMilli(c.getLong(0)).atZone(zone).hour
                if (hr !in 0..23) continue
                val devMac = c.getString(1) ?: continue
                val tx = c.getLong(2)
                val rx = c.getLong(3)
                val total = tx + rx
                if (total <= 0L) continue
                hourTx[hr] += tx
                hourRx[hr] += rx
                val map = hourDevMaps[hr]
                val existing = map[devMac]
                if (existing == null) {
                    map[devMac] = JSONObject()
                        .put("mac", devMac)
                        .put("alias", c.getString(4) ?: "")
                        .put("hostName", c.getString(5) ?: "")
                        .put("devName", c.getString(6) ?: "")
                        .put("ip", c.getString(7) ?: "")
                        .put("txBytes", tx)
                        .put("rxBytes", rx)
                        .put("totalBytes", total)
                        .put("isUnattributed", devMac == UNATTRIBUTED_MAC)
                } else {
                    val newTx = existing.optLong("txBytes", 0L) + tx
                    val newRx = existing.optLong("rxBytes", 0L) + rx
                    existing.put("txBytes", newTx)
                    existing.put("rxBytes", newRx)
                    existing.put("totalBytes", newTx + newRx)
                }
            }
        }

        for (h in 0..23) {
            val sorted = hourDevMaps[h].values.sortedWith(
                compareBy<JSONObject> { it.optBoolean("isUnattributed", false) }
                    .thenByDescending { it.optLong("totalBytes", 0L) }
            )
            val devArr = JSONArray()
            for (d in sorted) devArr.put(d)
            hours.put(
                JSONObject()
                    .put("hour", h)
                    .put("label", "%02d:00".format(h))
                    .put("txBytes", hourTx[h])
                    .put("rxBytes", hourRx[h])
                    .put("totalBytes", hourTx[h] + hourRx[h])
                    .put("devices", devArr)
            )
        }
        return JSONObject().put("day", dayStr).put("hours", hours)
    }

    fun queryDeviceDetail(mac: String, billingStartDay: Int, live: JSONObject?): JSONObject {
        val norm = mac.uppercase()
        val (mStart, mEnd) = resolveDateRange("month", null, null, billingStartDay)
        val today = LocalDate.now().format(DAY_FMT)
        val res = JSONObject().put("mac", norm)
        readableDatabase.rawQuery(
            "SELECT alias, hostname, dev_name, last_ip, last_ipv6 FROM devices WHERE mac=?",
            arrayOf(norm)
        ).use { c ->
            if (c.moveToFirst()) {
                res.put("alias", c.getString(0) ?: live?.optString("alias").orEmpty())
                res.put("hostName", c.getString(1) ?: live?.optString("hostName").orEmpty())
                res.put("devName", c.getString(2) ?: live?.optString("devName").orEmpty())
                res.put("ip", live?.optString("ip") ?: c.getString(3) ?: "")
                res.put("ipv6", live?.optString("ipv6") ?: c.getString(4) ?: "")
            } else if (live != null) {
                res.put("alias", live.optString("alias"))
                res.put("hostName", live.optString("hostName"))
                res.put("devName", live.optString("devName"))
                res.put("ip", live.optString("ip"))
                res.put("ipv6", live.optString("ipv6"))
            }
            Unit
        }
        if (live != null) {
            res.put("maxUsKbps", live.optLong("maxUsKbps", 0L))
            res.put("maxDsKbps", live.optLong("maxDsKbps", 0L))
            res.put("internetAccess", live.optString("internetAccess", "2"))
            res.put("childNodeIdx", live.optString("childNodeIdx", ""))
        }
        readableDatabase.rawQuery(
            "SELECT COALESCE(SUM(tx_bytes),0), COALESCE(SUM(rx_bytes),0) FROM traffic_daily WHERE mac=? AND day BETWEEN ? AND ?",
            arrayOf(norm, mStart, mEnd)
        ).use { c ->
            if (c.moveToFirst()) {
                res.put("monthTxBytes", c.getLong(0))
                res.put("monthRxBytes", c.getLong(1))
            }
        }
        readableDatabase.rawQuery(
            "SELECT COALESCE(SUM(tx_bytes),0), COALESCE(SUM(rx_bytes),0) FROM traffic_daily WHERE mac=? AND day=?",
            arrayOf(norm, today)
        ).use { c ->
            if (c.moveToFirst()) {
                res.put("todayTxBytes", c.getLong(0))
                res.put("todayRxBytes", c.getLong(1))
            }
        }
        val hist = JSONArray()
        val rows = ArrayList<JSONObject>()
        readableDatabase.rawQuery(
            "SELECT day, tx_bytes, rx_bytes FROM traffic_daily WHERE mac=? ORDER BY day DESC LIMIT 14",
            arrayOf(norm)
        ).use { c ->
            while (c.moveToNext()) {
                val d = c.getString(0)
                rows.add(JSONObject().put("label", d.substring(5)).put("txBytes", c.getLong(1)).put("rxBytes", c.getLong(2)))
            }
        }
        for (i in rows.indices.reversed()) hist.put(rows[i])
        res.put("history", hist)
        return res
    }

    fun getTodayDeviceTotal(mac: String): Long {
        val today = LocalDate.now().format(DAY_FMT)
        readableDatabase.rawQuery(
            "SELECT COALESCE(tx_bytes + rx_bytes, 0) FROM traffic_daily WHERE mac=? AND day=?",
            arrayOf(mac.uppercase(), today)
        ).use { c ->
            return if (c.moveToFirst()) c.getLong(0) else 0L
        }
    }

    fun exportCsv(startDay: String, endDay: String): String {
        val clean = Regex("[\\r\\n,]")
        val data = queryDevicesTraffic(startDay, endDay, emptyMap())
        val sb = StringBuilder("\uFEFFMAC,备注/名称,主机名,最后IP,上传字节,下载字节,总字节,数据来源\n")
        val arr = data.getJSONArray("devices")
        for (i in 0 until arr.length()) {
            val d = arr.getJSONObject(i)
            val name = d.optString("alias").ifBlank { d.optString("devName").ifBlank { d.optString("hostName") } }
                .replace(clean, " ")
            val host = d.optString("hostName").replace(clean, " ")
            val ip = d.optString("ip").replace(clean, " ")
            sb.append(
                "${d.optString("mac")},${name},${host},${ip}," +
                    "${d.optLong("txBytes")},${d.optLong("rxBytes")},${d.optLong("totalBytes")},${d.optString("source")}\n"
            )
        }
        return sb.toString()
    }

    fun pruneOldMinuteSamples(daysToKeep: Long = 7) {
        val cutoff = System.currentTimeMillis() - daysToKeep * 86_400_000L
        writableDatabase.delete("traffic_samples_minute", "bucket_ts < ?", arrayOf(cutoff.toString()))
    }

    fun pruneOldSecondSamples(daysToKeep: Long = 3) {
        val cutoffSec = (System.currentTimeMillis() / 1000L) - daysToKeep * 86_400L
        writableDatabase.delete("traffic_samples_second", "ts_sec < ?", arrayOf(cutoffSec.toString()))
    }

    fun pruneOldFlowSamples(daysToKeep: Long = 7) {
        val cutoff = System.currentTimeMillis() - daysToKeep * 86_400_000L
        writableDatabase.delete("traffic_flows_hourly", "hour_ts < ?", arrayOf(cutoff.toString()))
        val whoisCutoff = System.currentTimeMillis() - 30L * 86_400_000L
        writableDatabase.delete("ip_whois_cache", "updated_at < ?", arrayOf(whoisCutoff.toString()))
    }

    fun addFlowDeltasBatch(tsMs: Long, flows: List<FlowDelta>) {
        if (flows.isEmpty()) return
        val hourTs = (tsMs / 3_600_000L) * 3_600_000L
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (f in flows) {
                if (f.txBytes <= 0L && f.rxBytes <= 0L) continue
                val normMac = f.mac.uppercase()
                val dom = f.domain.lowercase()
                val proto = f.proto.lowercase().ifBlank { "tcp" }
                val isProxyInt = if (f.isProxySuspect) 1 else 0
                db.execSQL(
                    """
                    INSERT OR IGNORE INTO traffic_flows_hourly
                    (hour_ts, mac, domain, dst_ip, dst_port, proto, app_name, is_proxy, tx_bytes, rx_bytes, hit_count, last_seen)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
                    """.trimIndent(),
                    arrayOf(hourTs, normMac, dom, f.dstIp, f.dstPort, proto, f.appName, isProxyInt, tsMs)
                )
                db.execSQL(
                    """
                    UPDATE traffic_flows_hourly
                    SET tx_bytes = tx_bytes + ?, rx_bytes = rx_bytes + ?, hit_count = hit_count + 1,
                        app_name = ?, is_proxy = ?, last_seen = ?
                    WHERE hour_ts = ? AND mac = ? AND domain = ? AND dst_ip = ? AND dst_port = ? AND proto = ?
                    """.trimIndent(),
                    arrayOf(f.txBytes, f.rxBytes, f.appName, isProxyInt, tsMs, hourTs, normMac, dom, f.dstIp, f.dstPort, proto)
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun getIpMetaMap(ips: Collection<String>): Map<String, FlowClassifier.IpMeta> {
        val clean = ips.map { it.trim().lowercase() }.filter { it.isNotBlank() }.distinct()
        if (clean.isEmpty()) return emptyMap()
        val out = HashMap<String, FlowClassifier.IpMeta>()
        for (chunk in clean.chunked(200)) {
            val placeholders = chunk.joinToString(",") { "?" }
            readableDatabase.rawQuery(
                """
                SELECT ip, country, country_code, region, city, isp, org, asn, reverse_host, updated_at
                FROM ip_whois_cache
                WHERE ip IN ($placeholders)
                """.trimIndent(),
                chunk.toTypedArray()
            ).use { c ->
                while (c.moveToNext()) {
                    val ip = c.getString(0) ?: continue
                    out[ip] = FlowClassifier.IpMeta(
                        ip = ip,
                        country = c.getString(1) ?: "",
                        countryCode = c.getString(2) ?: "",
                        region = c.getString(3) ?: "",
                        city = c.getString(4) ?: "",
                        isp = c.getString(5) ?: "",
                        org = c.getString(6) ?: "",
                        asn = c.getString(7) ?: "",
                        reverse = c.getString(8) ?: "",
                        updatedAt = c.getLong(9)
                    )
                }
            }
        }
        return out
    }

    fun upsertIpMetaBatch(list: List<FlowClassifier.IpMeta>) {
        if (list.isEmpty()) return
        val db = writableDatabase
        db.beginTransaction()
        try {
            for (m in list) {
                val ip = m.ip.trim().lowercase()
                if (ip.isBlank()) continue
                db.execSQL(
                    """
                    INSERT OR REPLACE INTO ip_whois_cache
                    (ip, country, country_code, region, city, isp, org, asn, reverse_host, updated_at)
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """.trimIndent(),
                    arrayOf(ip, m.country, m.countryCode, m.region, m.city, m.isp, m.org, m.asn, m.reverse, m.updatedAt)
                )
            }
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun getUnresolvedFlowIps(mac: String?, startMs: Long, endMs: Long, limit: Int = 40): List<String> {
        val startHour = (minOf(startMs, endMs) / 3_600_000L) * 3_600_000L
        val endHour = (maxOf(startMs, endMs) / 3_600_000L) * 3_600_000L
        val cutoff = System.currentTimeMillis() - 7L * 86_400_000L
        val normMac = mac?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val sql = if (normMac != null) {
            """
            SELECT LOWER(f.dst_ip) AS ip, SUM(f.tx_bytes + f.rx_bytes) AS tot
            FROM traffic_flows_hourly f
            LEFT JOIN ip_whois_cache w ON LOWER(f.dst_ip) = w.ip
            WHERE f.hour_ts BETWEEN ? AND ? AND f.mac = ? AND f.domain = ''
              AND (w.ip IS NULL OR w.updated_at < ?)
            GROUP BY LOWER(f.dst_ip)
            ORDER BY tot DESC
            LIMIT 200
            """.trimIndent()
        } else {
            """
            SELECT LOWER(f.dst_ip) AS ip, SUM(f.tx_bytes + f.rx_bytes) AS tot
            FROM traffic_flows_hourly f
            LEFT JOIN ip_whois_cache w ON LOWER(f.dst_ip) = w.ip
            WHERE f.hour_ts BETWEEN ? AND ? AND f.domain = ''
              AND (w.ip IS NULL OR w.updated_at < ?)
            GROUP BY LOWER(f.dst_ip)
            ORDER BY tot DESC
            LIMIT 200
            """.trimIndent()
        }
        val args = if (normMac != null) arrayOf(startHour.toString(), endHour.toString(), normMac, cutoff.toString())
        else arrayOf(startHour.toString(), endHour.toString(), cutoff.toString())
        val ips = ArrayList<String>()
        readableDatabase.rawQuery(sql, args).use { c ->
            while (c.moveToNext()) {
                val ip = (c.getString(0) ?: "").trim().lowercase()
                if (FlowClassifier.isPublicIp(ip) && FlowClassifier.classifyByCidr(ip) == null) {
                    ips.add(ip)
                    if (ips.size >= limit) break
                }
            }
        }
        return ips
    }

    fun queryFlows(mac: String?, startMs: Long, endMs: Long, groupBy: String, query: String?): JSONObject {
        val startHour = (minOf(startMs, endMs) / 3_600_000L) * 3_600_000L
        val endHour = (maxOf(startMs, endMs) / 3_600_000L) * 3_600_000L
        val normMac = mac?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val q = query?.trim()?.lowercase()?.takeIf { it.isNotBlank() }

        val lastFlowTs = readableDatabase.rawQuery("SELECT MAX(last_seen) FROM traffic_flows_hourly", null).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else 0L
        }

        // First gather devices that have flow records in the range (unfiltered by mac/q)
        val devMeta = HashMap<String, JSONObject>()
        readableDatabase.rawQuery(
            """
            SELECT f.mac, SUM(f.tx_bytes + f.rx_bytes), COALESCE(d.alias, ''), COALESCE(d.hostname, ''), COALESCE(d.dev_name, ''), COALESCE(d.last_ip, '')
            FROM traffic_flows_hourly f
            LEFT JOIN devices d ON f.mac = d.mac
            WHERE f.hour_ts BETWEEN ? AND ?
            GROUP BY f.mac
            """.trimIndent(),
            arrayOf(startHour.toString(), endHour.toString())
        ).use { c ->
            while (c.moveToNext()) {
                val m = c.getString(0) ?: continue
                devMeta[m] = JSONObject()
                    .put("mac", m)
                    .put("alias", c.getString(2) ?: "")
                    .put("hostName", c.getString(3) ?: "")
                    .put("devName", c.getString(4) ?: "")
                    .put("ip", c.getString(5) ?: "")
                    .put("totalBytes", c.getLong(1))
            }
        }
        val devicesArr = JSONArray()
        for (d in devMeta.values.sortedByDescending { it.optLong("totalBytes", 0L) }) devicesArr.put(d)

        val sql = if (normMac != null) {
            """
            SELECT mac, domain, dst_ip, dst_port, proto,
                   SUM(tx_bytes), SUM(rx_bytes), SUM(hit_count), MAX(last_seen)
            FROM traffic_flows_hourly
            WHERE hour_ts BETWEEN ? AND ? AND mac = ?
            GROUP BY mac, domain, dst_ip, dst_port, proto
            """.trimIndent()
        } else {
            """
            SELECT mac, domain, dst_ip, dst_port, proto,
                   SUM(tx_bytes), SUM(rx_bytes), SUM(hit_count), MAX(last_seen)
            FROM traffic_flows_hourly
            WHERE hour_ts BETWEEN ? AND ?
            GROUP BY mac, domain, dst_ip, dst_port, proto
            """.trimIndent()
        }
        val args = if (normMac != null) arrayOf(startHour.toString(), endHour.toString(), normMac)
        else arrayOf(startHour.toString(), endHour.toString())

        val rawRows = ArrayList<RawFlowRow>()
        val distinctIps = HashSet<String>()
        readableDatabase.rawQuery(sql, args).use { c ->
            while (c.moveToNext()) {
                val rMac = c.getString(0) ?: continue
                val dom = (c.getString(1) ?: "").trim().lowercase()
                val dstIp = (c.getString(2) ?: "").trim().lowercase()
                val dstPort = c.getInt(3)
                val proto = (c.getString(4) ?: "tcp").lowercase()
                val tx = c.getLong(5)
                val rx = c.getLong(6)
                val hits = c.getLong(7)
                val seen = c.getLong(8)
                if (tx <= 0L && rx <= 0L) continue
                rawRows.add(RawFlowRow(rMac, dom, dstIp, dstPort, proto, tx, rx, hits, seen))
                if (dstIp.isNotBlank()) distinctIps.add(dstIp)
            }
        }

        val ipMetaMap = getIpMetaMap(distinctIps)
        val metaCutoff = System.currentTimeMillis() - 7L * 86_400_000L
        val highPortGenericIps = HashSet<String>()
        val unresolvedIps = HashSet<String>()

        // Pass 1: classify on-the-fly with latest rules + offline CIDR + cached WHOIS
        val classified = ArrayList<Pair<RawFlowRow, FlowClassifier.Result>>(rawRows.size)
        for (r in rawRows) {
            val meta = ipMetaMap[r.dstIp]
            if (r.domain.isBlank() && (meta == null || meta.updatedAt < metaCutoff) && FlowClassifier.isPublicIp(r.dstIp) && FlowClassifier.classifyByCidr(r.dstIp) == null) {
                unresolvedIps.add(r.dstIp)
            }
            val cls = FlowClassifier.classify(r.domain, r.dstIp, r.dstPort, r.proto, meta)
            if (cls.kind == "high_port" && cls.appName == "高端口直连 (代理/P2P/PCDN)") {
                highPortGenericIps.add(r.dstIp)
            }
            classified.add(r to cls)
        }
        val isP2pSwarm = highPortGenericIps.size >= 12

        val appMap = HashMap<String, FlowAcc>()
        val groupMap = HashMap<String, FlowAcc>()
        var grandTx = 0L
        var grandRx = 0L
        var proxyTx = 0L
        var proxyRx = 0L
        var p2pTx = 0L
        var p2pRx = 0L

        for ((r, rawCls) in classified) {
            val isSwarmRow = isP2pSwarm && rawCls.kind == "high_port" && rawCls.appName == "高端口直连 (代理/P2P/PCDN)"
            val app = if (isSwarmRow) "多IP高端口 (疑似 P2P / PCDN)" else rawCls.appName
            val isProxy = if (isSwarmRow) false else rawCls.isProxySuspect
            val isP2p = isSwarmRow
            val meta = ipMetaMap[r.dstIp]
            val ipInfo = meta?.summary() ?: ""

            if (q != null) {
                val hay = "$app ${r.domain} ${r.dstIp} ${r.dstPort} ${r.proto} $ipInfo".lowercase()
                if (!hay.contains(q)) continue
            }

            grandTx += r.tx
            grandRx += r.rx
            if (isProxy) {
                proxyTx += r.tx
                proxyRx += r.rx
            }
            if (isP2p) {
                p2pTx += r.tx
                p2pRx += r.rx
            }

            val appAcc = appMap.getOrPut(app) { FlowAcc(appName = app) }
            appAcc.tx += r.tx
            appAcc.rx += r.rx
            appAcc.hits += r.hits
            if (r.lastSeen > appAcc.lastSeen) appAcc.lastSeen = r.lastSeen
            if (isProxy) appAcc.isProxy = true
            if (isP2p) appAcc.isP2p = true
            if (r.domain.isNotBlank()) appAcc.domains.add(r.domain)
            appAcc.endpoints.add("${r.dstIp}:${r.dstPort}")

            val key = when (groupBy) {
                "app" -> app
                "endpoint" -> "${r.mac}|${r.dstIp}|${r.dstPort}|${r.proto}"
                else -> if (r.domain.isNotBlank()) "D|${r.domain}|$app" else "I|${r.dstIp}|${r.dstPort}|${r.proto}|$app"
            }
            val gAcc = groupMap.getOrPut(key) {
                FlowAcc(
                    appName = app,
                    domain = r.domain,
                    dstIp = r.dstIp,
                    dstPort = r.dstPort,
                    proto = r.proto,
                    mac = r.mac,
                    ipInfo = ipInfo
                )
            }
            gAcc.tx += r.tx
            gAcc.rx += r.rx
            gAcc.hits += r.hits
            if (r.lastSeen > gAcc.lastSeen) gAcc.lastSeen = r.lastSeen
            if (isProxy) gAcc.isProxy = true
            if (isP2p) gAcc.isP2p = true
            if (gAcc.ipInfo.isBlank() && ipInfo.isNotBlank()) gAcc.ipInfo = ipInfo
            if (groupBy == "endpoint" && gAcc.domain.isBlank() && r.domain.isNotBlank()) {
                gAcc.domain = r.domain
                gAcc.appName = app
            }
            if (r.domain.isNotBlank()) gAcc.domains.add(r.domain)
            gAcc.endpoints.add("${r.dstIp}:${r.dstPort}")
        }

        val appsArr = JSONArray()
        for (a in appMap.values.sortedByDescending { it.tx + it.rx }.take(20)) {
            val topDomArr = JSONArray()
            for (d in a.domains.take(4)) topDomArr.put(d)
            appsArr.put(
                JSONObject()
                    .put("appName", a.appName)
                    .put("txBytes", a.tx)
                    .put("rxBytes", a.rx)
                    .put("totalBytes", a.tx + a.rx)
                    .put("isProxySuspect", a.isProxy)
                    .put("isP2pSuspect", a.isP2p)
                    .put("domainsCount", a.domains.size)
                    .put("endpointsCount", a.endpoints.size)
                    .put("topDomains", topDomArr)
            )
        }

        val itemsArr = JSONArray()
        for (it in groupMap.values.sortedByDescending { it.tx + it.rx }.take(120)) {
            val domPreview = when {
                groupBy == "app" -> it.domains.take(3).joinToString(", ")
                else -> it.domain
            }
            itemsArr.put(
                JSONObject()
                    .put("appName", it.appName)
                    .put("domain", domPreview)
                    .put("dstIp", if (groupBy == "app" && it.endpoints.size > 1) "${it.endpoints.size} 个目标" else it.dstIp)
                    .put("dstPort", if (groupBy == "app" && it.endpoints.size > 1) 0 else it.dstPort)
                    .put("proto", if (groupBy == "app") "" else it.proto)
                    .put("mac", if (groupBy == "endpoint") it.mac else "")
                    .put("ipInfo", if (groupBy == "app" && it.endpoints.size > 1) "" else it.ipInfo)
                    .put("isProxySuspect", it.isProxy)
                    .put("isP2pSuspect", it.isP2p)
                    .put("txBytes", it.tx)
                    .put("rxBytes", it.rx)
                    .put("totalBytes", it.tx + it.rx)
                    .put("hits", it.hits)
                    .put("domainsCount", it.domains.size)
                    .put("endpointsCount", it.endpoints.size)
                    .put("lastSeen", it.lastSeen)
            )
        }

        return JSONObject()
            .put("hasFlowData", lastFlowTs > 0L)
            .put("lastFlowTs", lastFlowTs)
            .put("groupBy", groupBy)
            .put("mac", normMac ?: "")
            .put("totalTxBytes", grandTx)
            .put("totalRxBytes", grandRx)
            .put("totalBytes", grandTx + grandRx)
            .put("proxyTxBytes", proxyTx)
            .put("proxyRxBytes", proxyRx)
            .put("proxyTotalBytes", proxyTx + proxyRx)
            .put("p2pTxBytes", p2pTx)
            .put("p2pRxBytes", p2pRx)
            .put("p2pTotalBytes", p2pTx + p2pRx)
            .put("unresolvedIpCount", unresolvedIps.size)
            .put("devices", devicesArr)
            .put("apps", appsArr)
            .put("items", itemsArr)
    }

    fun queryRangeTraffic(startMs: Long, endMs: Long, liveDevices: Map<String, JSONObject>): JSONObject {
        val sMs = minOf(startMs, endMs)
        val eMs = maxOf(startMs, endMs)
        val startSec = sMs / 1000L
        val endSec = maxOf(startSec, eMs / 1000L)
        val spanSec = maxOf(1L, endSec - startSec)
        val zone = ZoneId.systemDefault()

        val minSecAvailable: Long? = readableDatabase.rawQuery(
            "SELECT MIN(ts_sec) FROM traffic_samples_second",
            null
        ).use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else null
        }

        val splitMinMs = if (minSecAvailable != null) ((minSecAvailable / 60L) + 1L) * 60_000L else Long.MAX_VALUE
        val splitSec = if (minSecAvailable != null) splitMinMs / 1000L else Long.MAX_VALUE

        val precision = when {
            minSecAvailable != null && startSec >= minSecAvailable -> "second"
            minSecAvailable == null || endSec < splitSec -> "minute"
            else -> "hybrid"
        }

        var bucketSec = when {
            spanSec <= 40L -> 2L
            spanSec <= 60L -> 5L
            spanSec <= 300L -> 10L
            spanSec <= 900L -> 30L
            spanSec <= 3600L -> 120L
            spanSec <= 14400L -> 600L
            spanSec <= 86400L -> 1800L
            else -> 3600L
        }
        if (precision == "minute" && bucketSec < 60L) {
            bucketSec = 60L
        }
        while ((endSec / bucketSec) - (startSec / bucketSec) >= 60L) {
            bucketSec *= 2L
        }

        val devMap = HashMap<String, LongArray>()
        val devSource = HashMap<String, String>()
        val seriesMap = HashMap<Long, LongArray>()

        fun accumulate(tsSec: Long, mac: String, tx: Long, rx: Long, src: String) {
            if (tx <= 0L && rx <= 0L) return
            val dv = devMap.getOrPut(mac) { LongArray(2) }
            dv[0] += tx
            dv[1] += rx
            if (src.isNotBlank()) devSource[mac] = src
            val bKey = (tsSec / bucketSec) * bucketSec
            val sv = seriesMap.getOrPut(bKey) { LongArray(2) }
            sv[0] += tx
            sv[1] += rx
        }

        val startMinMs = (sMs / 60_000L) * 60_000L
        val endMinMs = (eMs / 60_000L) * 60_000L

        when (precision) {
            "second" -> {
                readableDatabase.rawQuery(
                    """
                    SELECT ts_sec, mac, tx_bytes, rx_bytes, source
                    FROM traffic_samples_second
                    WHERE ts_sec >= ? AND ts_sec <= ?
                    """.trimIndent(),
                    arrayOf(startSec.toString(), endSec.toString())
                ).use { c ->
                    while (c.moveToNext()) {
                        val m = c.getString(1) ?: continue
                        accumulate(c.getLong(0), m, c.getLong(2), c.getLong(3), c.getString(4) ?: "cpe_api")
                    }
                }
            }
            "minute" -> {
                readableDatabase.rawQuery(
                    """
                    SELECT bucket_ts, mac, tx_bytes, rx_bytes, source
                    FROM traffic_samples_minute
                    WHERE bucket_ts >= ? AND bucket_ts <= ?
                    """.trimIndent(),
                    arrayOf(startMinMs.toString(), endMinMs.toString())
                ).use { c ->
                    while (c.moveToNext()) {
                        val m = c.getString(1) ?: continue
                        accumulate(c.getLong(0) / 1000L, m, c.getLong(2), c.getLong(3), c.getString(4) ?: "cpe_api")
                    }
                }
            }
            else -> {
                if (startMinMs < splitMinMs) {
                    readableDatabase.rawQuery(
                        """
                        SELECT bucket_ts, mac, tx_bytes, rx_bytes, source
                        FROM traffic_samples_minute
                        WHERE bucket_ts >= ? AND bucket_ts < ?
                        """.trimIndent(),
                        arrayOf(startMinMs.toString(), splitMinMs.toString())
                    ).use { c ->
                        while (c.moveToNext()) {
                            val m = c.getString(1) ?: continue
                            accumulate(c.getLong(0) / 1000L, m, c.getLong(2), c.getLong(3), c.getString(4) ?: "cpe_api")
                        }
                    }
                }
                val secFrom = maxOf(startSec, splitSec)
                if (secFrom <= endSec) {
                    readableDatabase.rawQuery(
                        """
                        SELECT ts_sec, mac, tx_bytes, rx_bytes, source
                        FROM traffic_samples_second
                        WHERE ts_sec >= ? AND ts_sec <= ?
                        """.trimIndent(),
                        arrayOf(secFrom.toString(), endSec.toString())
                    ).use { c ->
                        while (c.moveToNext()) {
                            val m = c.getString(1) ?: continue
                            accumulate(c.getLong(0), m, c.getLong(2), c.getLong(3), c.getString(4) ?: "cpe_api")
                        }
                    }
                }
            }
        }

        val metaMap = HashMap<String, JSONObject>()
        if (devMap.isNotEmpty()) {
            readableDatabase.rawQuery(
                "SELECT mac, alias, hostname, dev_name, last_ip FROM devices",
                null
            ).use { c ->
                while (c.moveToNext()) {
                    val m = c.getString(0) ?: continue
                    metaMap[m] = JSONObject()
                        .put("alias", c.getString(1) ?: "")
                        .put("hostName", c.getString(2) ?: "")
                        .put("devName", c.getString(3) ?: "")
                        .put("ip", c.getString(4) ?: "")
                }
            }
        }

        var attributedTx = 0L
        var attributedRx = 0L
        var unattributedTx = 0L
        var unattributedRx = 0L
        val devList = ArrayList<JSONObject>()

        for ((mac, pair) in devMap) {
            val tx = pair[0]
            val rx = pair[1]
            val total = tx + rx
            val isUnattr = mac == UNATTRIBUTED_MAC
            if (isUnattr) {
                unattributedTx += tx
                unattributedRx += rx
            } else {
                attributedTx += tx
                attributedRx += rx
            }
            val meta = metaMap[mac]
            val live = liveDevices[mac]
            val alias = meta?.optString("alias").orEmpty().ifBlank { live?.optString("alias").orEmpty() }
            val hostName = meta?.optString("hostName").orEmpty().ifBlank { live?.optString("hostName").orEmpty() }
            val devName = meta?.optString("devName").orEmpty().ifBlank { live?.optString("devName").orEmpty() }
            val ip = live?.optString("ip").orEmpty().ifBlank { meta?.optString("ip").orEmpty() }
            devList.add(
                JSONObject()
                    .put("mac", mac)
                    .put("alias", alias)
                    .put("hostName", hostName)
                    .put("devName", devName)
                    .put("ip", ip)
                    .put("txBytes", tx)
                    .put("rxBytes", rx)
                    .put("totalBytes", total)
                    .put("source", devSource[mac] ?: "cpe_api")
                    .put("isUnattributed", isUnattr)
                    .put("online", live != null)
                    .put("upBps", live?.optLong("upBps", 0L) ?: 0L)
                    .put("downBps", live?.optLong("downBps", 0L) ?: 0L)
            )
        }

        val sorted = devList.sortedWith(
            compareBy<JSONObject> { it.optBoolean("isUnattributed", false) }
                .thenByDescending { it.optLong("totalBytes", 0L) }
        )
        val devicesArr = JSONArray()
        for (d in sorted) devicesArr.put(d)

        val fmt = when {
            spanSec > 86400L -> DATE_HM_FMT
            bucketSec < 60L -> TIME_HMS_FMT
            else -> TIME_HM_FMT
        }
        val seriesArr = JSONArray()
        val firstBucket = (startSec / bucketSec) * bucketSec
        val lastBucket = (endSec / bucketSec) * bucketSec
        var cur = firstBucket
        while (cur <= lastBucket) {
            val sv = seriesMap[cur]
            val tx = sv?.get(0) ?: 0L
            val rx = sv?.get(1) ?: 0L
            val lbl = Instant.ofEpochSecond(cur).atZone(zone).format(fmt)
            seriesArr.put(
                JSONObject()
                    .put("tsSec", cur)
                    .put("label", lbl)
                    .put("txBytes", tx)
                    .put("rxBytes", rx)
            )
            cur += bucketSec
        }

        val totals = JSONObject()
            .put("attributedTx", attributedTx)
            .put("attributedRx", attributedRx)
            .put("attributedTotal", attributedTx + attributedRx)
            .put("unattributedTx", unattributedTx)
            .put("unattributedRx", unattributedRx)
            .put("grandTotal", attributedTx + attributedRx + unattributedTx + unattributedRx)

        return JSONObject()
            .put("startMs", sMs)
            .put("endMs", eMs)
            .put("precision", precision)
            .put("bucketSec", bucketSec)
            .put("secondDataSinceMs", minSecAvailable?.times(1000L) ?: 0L)
            .put("totals", totals)
            .put("devices", devicesArr)
            .put("series", seriesArr)
    }
}
