package com.fiberhome.cpecenter.server

import android.content.Context
import com.fiberhome.cpecenter.collector.TrafficCollectorEngine
import com.fiberhome.cpecenter.db.TrafficDatabase
import fi.iki.elonen.NanoHTTPD
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.URLDecoder

class LocalWebServer(
    private val context: Context,
    private val db: TrafficDatabase,
    private val engine: TrafficCollectorEngine,
    port: Int = 8686
) : NanoHTTPD("0.0.0.0", port) {

    fun getLanUrl(): String {
        val ip = findLanIpv4() ?: "127.0.0.1"
        return "http://$ip:$listeningPort"
    }

    private fun findLanIpv4(): String? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                        return addr.hostAddress
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    override fun serve(session: IHTTPSession): Response {
        val uri = session.uri
        val method = session.method
        if (method == Method.OPTIONS) {
            return addCors(newFixedLengthResponse(Response.Status.OK, "text/plain", ""))
        }

        return try {
            if (uri.startsWith("/api/")) {
                addCors(handleApi(session, uri, method))
            } else {
                serveAsset(uri)
            }
        } catch (e: IllegalArgumentException) {
            addCors(jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", e.message ?: "Bad Request")))
        } catch (e: Exception) {
            addCors(jsonResp(Response.Status.INTERNAL_ERROR, JSONObject().put("error", e.message ?: "Internal error")))
        }
    }

    private fun addCors(resp: Response): Response {
        resp.addHeader("Access-Control-Allow-Origin", "*")
        resp.addHeader("Access-Control-Allow-Headers", "Content-Type, X-Probe-Token")
        resp.addHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        return resp
    }

    private fun jsonResp(status: Response.Status, obj: Any): Response {
        return newFixedLengthResponse(status, "application/json; charset=utf-8", obj.toString())
    }

    private fun readBodyJson(session: IHTTPSession): JSONObject {
        val files = HashMap<String, String>()
        session.parseBody(files)
        var raw = files["postData"].orEmpty()
        if (raw.isBlank()) {
            // NanoHTTPD 2.3.1 puts raw JSON into parameters keys if Content-Type is application/x-www-form-urlencoded
            val jsonKey = session.parameters.keys.firstOrNull { it.trimStart().startsWith("{") }
            if (jsonKey != null) raw = jsonKey
        }
        if (raw.isBlank()) return JSONObject()
        return try {
            JSONObject(raw)
        } catch (_: Exception) {
            throw IllegalArgumentException("Invalid JSON body")
        }
    }

    private fun serveAsset(rawUri: String): Response {
        val path = if (rawUri == "/" || rawUri.isBlank()) "index.html" else rawUri.trimStart('/')
        if (path.contains("..")) {
            return newFixedLengthResponse(Response.Status.FORBIDDEN, "text/plain", "Forbidden")
        }
        return try {
            val stream = context.assets.open("web/$path")
            val bytes = stream.use { it.readBytes() }
            val mime = when {
                path.endsWith(".html") -> "text/html; charset=utf-8"
                path.endsWith(".css") -> "text/css; charset=utf-8"
                path.endsWith(".js") -> "application/javascript; charset=utf-8"
                path.endsWith(".json") -> "application/json; charset=utf-8"
                path.endsWith(".svg") -> "image/svg+xml"
                path.endsWith(".png") -> "image/png"
                else -> "application/octet-stream"
            }
            newFixedLengthResponse(Response.Status.OK, mime, ByteArrayInputStream(bytes), bytes.size.toLong())
        } catch (_: Exception) {
            newFixedLengthResponse(Response.Status.NOT_FOUND, "text/plain", "Not Found")
        }
    }

    private fun handleApi(session: IHTTPSession, uri: String, method: Method): Response {
        val params = session.parameters
        val billDay = db.getSetting("billingStartDay", "1").toIntOrNull() ?: 1
        val api = engine.api

        return when {
            uri == "/api/status" -> jsonResp(
                Response.Status.OK,
                JSONObject()
                    .put("state", engine.state)
                    .put("sourceMode", db.getSetting("sourceMode", "cpe_api"))
                    .put("lastSampleTs", engine.lastSampleTs)
                    .put("unreadSms", engine.unreadSms)
                    .put("model", engine.model)
                    .put("firmware", engine.firmware)
                    .put("lanUrl", getLanUrl())
            )

            uri == "/api/traffic/summary" -> jsonResp(
                Response.Status.OK,
                JSONObject()
                    .put("cpe", engine.lastCpeTotals)
                    .put("todayLimitBytes", engine.todayLimitBytes)
                    .put("monthLimitBytes", engine.monthLimitBytes)
                    .put("liveTxBps", engine.liveTxBps)
                    .put("liveRxBps", engine.liveRxBps)
                    .put("onlineCount", engine.liveDevices.size)
                    .put("wanIp", engine.wanIp)
                    .put("networkMode", engine.networkMode)
                    .put("tempC", engine.tempC)
                    .put("uptime", engine.uptime)
                    .put("signal", engine.lastSignal)
                    .put("speedHistory", engine.getSpeedHistoryJson())
                    .put("activeDevices", engine.getActiveDevicesJson())
                    .put("events", db.getRecentEvents(20))
            )

            uri == "/api/traffic/devices" -> {
                val range = params["range"]?.firstOrNull() ?: "today"
                val (s, e) = db.resolveDateRange(range, params["start"]?.firstOrNull(), params["end"]?.firstOrNull(), billDay)
                val out = db.queryDevicesTraffic(s, e, engine.liveDevices)
                out.put("cpeOfficial", engine.lastCpeTotals)
                jsonResp(Response.Status.OK, out)
            }

            uri.startsWith("/api/traffic/device/") -> {
                val rawMac = uri.removePrefix("/api/traffic/device/")
                val mac = URLDecoder.decode(rawMac, "UTF-8").uppercase()
                jsonResp(Response.Status.OK, db.queryDeviceDetail(mac, billDay, engine.liveDevices[mac]))
            }

            uri == "/api/traffic/daily" -> {
                val days = params["days"]?.firstOrNull()?.toIntOrNull() ?: 14
                jsonResp(Response.Status.OK, JSONObject().put("days", db.queryDailyTotals(days)))
            }

            uri == "/api/traffic/hourly" -> {
                val day = params["day"]?.firstOrNull()
                val mac = params["mac"]?.firstOrNull()?.trim()?.takeIf { it.isNotBlank() }
                jsonResp(Response.Status.OK, db.queryHourlyTraffic(day, mac))
            }

            uri == "/api/traffic/range" -> {
                val startMs = params["startMs"]?.firstOrNull()?.toLongOrNull()
                val endMs = params["endMs"]?.firstOrNull()?.toLongOrNull()
                if (startMs == null || endMs == null) {
                    return jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", "缺少有效的 startMs / endMs 参数"))
                }
                if (endMs < startMs) {
                    return jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", "结束时间不能早于开始时间"))
                }
                if ((endMs - startMs) > 31L * 86_400_000L) {
                    return jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", "单次查询跨度不能超过 31 天"))
                }
                jsonResp(Response.Status.OK, db.queryRangeTraffic(startMs, endMs, engine.liveDevices))
            }

            uri == "/api/traffic/flows" -> {
                val mac = params["mac"]?.firstOrNull()?.trim()?.takeIf { it.isNotBlank() }
                val range = params["range"]?.firstOrNull() ?: "today"
                val groupBy = params["groupBy"]?.firstOrNull()?.let {
                    if (it == "app" || it == "endpoint" || it == "domain") it else "domain"
                } ?: "domain"
                val q = params["q"]?.firstOrNull()?.trim()
                val now = System.currentTimeMillis()
                val (sMs, eMs) = when (range) {
                    "1h" -> (now - 3_600_000L) to now
                    "24h" -> (now - 86_400_000L) to now
                    "7d" -> (now - 7L * 86_400_000L) to now
                    "custom" -> {
                        val s = params["startMs"]?.firstOrNull()?.toLongOrNull() ?: (now - 86_400_000L)
                        val e = params["endMs"]?.firstOrNull()?.toLongOrNull() ?: now
                        s to e
                    }
                    else -> {
                        val z = java.time.ZoneId.systemDefault()
                        val startOfDay = java.time.LocalDate.now(z).atStartOfDay(z).toInstant().toEpochMilli()
                        startOfDay to now
                    }
                }
                val out = db.queryFlows(mac, sMs, eMs, groupBy, q)
                out.put("liveFlows", engine.getLiveFlowsJson(mac))
                engine.enqueueFlowIpEnrichment(mac, sMs, eMs)
                jsonResp(Response.Status.OK, out)
            }

            uri == "/api/traffic/flows/enrich" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                val mac = b.optString("mac").trim().takeIf { it.isNotBlank() }
                val range = b.optString("range", "today")
                val now = System.currentTimeMillis()
                val (sMs, eMs) = when (range) {
                    "1h" -> (now - 3_600_000L) to now
                    "24h" -> (now - 86_400_000L) to now
                    "7d" -> (now - 7L * 86_400_000L) to now
                    else -> {
                        val z = java.time.ZoneId.systemDefault()
                        val startOfDay = java.time.LocalDate.now(z).atStartOfDay(z).toInstant().toEpochMilli()
                        startOfDay to now
                    }
                }
                val resolved = engine.enrichUnresolvedIpsNow(mac, sMs, eMs)
                val remaining = db.getUnresolvedFlowIps(mac, sMs, eMs, 200).size
                jsonResp(Response.Status.OK, JSONObject().put("ok", true).put("resolved", resolved).put("remaining", remaining))
            }

            uri == "/api/traffic/export.csv" -> {
                val range = params["range"]?.firstOrNull() ?: "month"
                val (s, e) = db.resolveDateRange(range, params["start"]?.firstOrNull(), params["end"]?.firstOrNull(), billDay)
                val csv = db.exportCsv(s, e)
                val r = newFixedLengthResponse(Response.Status.OK, "text/csv; charset=utf-8", csv)
                r.addHeader("Content-Disposition", "attachment; filename=\"cpe-traffic-$s-$e.csv\"")
                r
            }

            uri == "/api/traffic/cpe-settings" && method == Method.GET -> runBlocking {
                val ts = api.fetchTrafficStats()
                ts.put("dayLimitMb", (ts.optString("DayTrafficInput").toLongOrNull() ?: 0L) / 1_048_576L)
                ts.put("monthLimitGb", (ts.optString("MonthTrafficInput").toLongOrNull() ?: 0L) / 1_073_741_824L)
                jsonResp(Response.Status.OK, ts)
            }

            uri == "/api/traffic/cpe-settings" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.updateTrafficSettings(
                    b.optString("daySwitch", "0"),
                    b.optLong("dayLimitMb", 0L),
                    b.optString("monthSwitch", "0"),
                    b.optLong("monthLimitGb", 0L),
                    b.optInt("monthStartDay", 1)
                )
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/traffic/calibrate" && method == Method.POST -> runBlocking {
                api.calibrateTraffic(readBodyJson(session).optDouble("gb", 0.0))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/traffic/clear" && method == Method.POST -> runBlocking {
                api.clearTraffic()
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/traffic/wifi-stats" -> runBlocking {
                jsonResp(Response.Status.OK, JSONObject().put("ssids", api.fetchWifiPacketStats()))
            }

            uri == "/api/devices/online" -> jsonResp(Response.Status.OK, JSONObject().put("devices", engine.getActiveDevicesJson()))

            uri == "/api/devices/offline" -> runBlocking {
                jsonResp(Response.Status.OK, JSONObject().put("devices", api.fetchOfflineDevices()))
            }

            uri == "/api/devices/offline/delete" && method == Method.POST -> runBlocking {
                val arr = readBodyJson(session).optJSONArray("indexes") ?: JSONArray()
                val list = ArrayList<String>()
                for (i in 0 until arr.length()) list.add(arr.getString(i))
                api.deleteOfflineDevices(list)
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/devices/alias" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                val mac = b.optString("mac").uppercase()
                val alias = b.optString("alias")
                db.setDeviceAlias(mac, alias)
                engine.liveDevices[mac]?.put("alias", alias)
                if (b.optBoolean("syncCpe", false)) {
                    val idx = engine.liveDevices[mac]?.optString("childNodeIdx").orEmpty()
                    if (idx.isNotBlank()) try { api.renameDevice(idx, alias) } catch (_: Exception) {}
                }
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/devices/limit" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                val mac = b.optString("mac").uppercase()
                val idx = engine.liveDevices[mac]?.optString("childNodeIdx").orEmpty()
                if (idx.isBlank()) return@runBlocking jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", "设备当前不在线"))
                api.setDeviceSpeedLimit(idx, b.optInt("upMbps", 0), b.optInt("downMbps", 0))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/devices/blacklist" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                val mac = b.optString("mac").uppercase()
                val idx = engine.liveDevices[mac]?.optString("childNodeIdx").orEmpty()
                if (idx.isBlank()) return@runBlocking jsonResp(Response.Status.BAD_REQUEST, JSONObject().put("error", "设备当前不在线"))
                api.setDeviceBlacklist(idx, b.optBoolean("block", false))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/devices/dhcp" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.setStaticDhcp(b.optString("mac").uppercase(), b.optString("ip"), b.optBoolean("bind", true))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/signal" -> runBlocking {
                val cur = try { api.fetchRfSignal() } catch (_: Exception) { engine.lastSignal }
                jsonResp(Response.Status.OK, JSONObject().put("current", cur).put("history", db.getSignalHistory(120)))
            }

            uri == "/api/ca" -> runBlocking {
                jsonResp(Response.Status.OK, JSONObject().put("carriers", api.fetchCarrierAggregation()))
            }

            uri == "/api/sim" -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchSimInfo())
            }

            uri == "/api/network" -> runBlocking {
                jsonResp(Response.Status.OK, JSONObject().put("wans", api.fetchNetworkInfo()))
            }

            uri == "/api/sms/inbox" -> runBlocking {
                val res = api.fetchSmsInbox()
                engine.unreadSms = res.optInt("unread", 0)
                jsonResp(Response.Status.OK, res)
            }

            uri == "/api/sms/send" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.sendSms(b.optString("phone"), b.optString("content"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/sms/mark-read" && method == Method.POST -> runBlocking {
                val arr = readBodyJson(session).optJSONArray("ids") ?: JSONArray()
                val list = ArrayList<String>()
                for (i in 0 until arr.length()) list.add(arr.getString(i))
                api.markSmsRead(list)
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/sms/delete" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.deleteSms(b.optString("id"), b.optString("direction", "recv"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/sms/delete-session" && method == Method.POST -> runBlocking {
                api.deleteSmsSession(readBodyJson(session).optString("phone"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/sms/switch" && method == Method.POST -> runBlocking {
                api.setSmsSwitch(readBodyJson(session).optBoolean("enable", true))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/control/mobile" && method == Method.GET -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchMobileSettings())
            }

            uri == "/api/control/mobile" && method == Method.POST -> runBlocking {
                api.saveMobileSettings(readBodyJson(session))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/control/apn" -> runBlocking {
                jsonResp(Response.Status.OK, JSONObject().put("list", api.fetchApnList()))
            }

            uri == "/api/control/apn/add" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.addApn(b.optString("profileName"), b.optString("apn"), b.optString("username"), b.optString("password"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/control/apn/delete" && method == Method.POST -> runBlocking {
                api.deleteApn(readBodyJson(session).optString("index"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/control/apn/restore" && method == Method.POST -> runBlocking {
                api.restoreDefaultApn()
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/developer/bands" && method == Method.GET -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchLockBands())
            }

            uri == "/api/developer/bands" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.saveLockBands(b.optString("enable", "0"), b.optString("lteBands"), b.optString("nrBands"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/developer/cells" -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchLockCells())
            }

            uri == "/api/developer/cells/toggle" && method == Method.POST -> runBlocking {
                api.setLockCellEnable(readBodyJson(session).optString("enable", "0"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/developer/cells/add" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.addLockCell(b.optString("act", "2"), b.optString("arfcn"), b.optString("pci"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/developer/cells/delete" && method == Method.POST -> runBlocking {
                api.deleteLockCell(readBodyJson(session).optString("index"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/developer/wifi-area" && method == Method.GET -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchWifiArea())
            }

            uri == "/api/developer/wifi-area" && method == Method.POST -> runBlocking {
                api.saveWifiArea(readBodyJson(session).optString("code", "CN"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/wifi/all" -> runBlocking {
                jsonResp(Response.Status.OK, api.fetchWifiAll())
            }

            uri == "/api/wifi/basic" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.saveWifiBasic(b.optBoolean("is5g"), b.optString("radioEnable", "1"), b.optString("ssid"), b.optString("password"), b.optString("hide", "1"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/wifi/band-steering" && method == Method.POST -> runBlocking {
                api.saveBandSteering(readBodyJson(session).optString("enable", "0"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/wifi/guest" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.saveGuestWifi(b.optString("enable", "0"), b.optString("ssid"), b.optString("password"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/wifi/mlo" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.saveMlo(b.optString("enable", "0"), b.optString("ssid"), b.optString("password"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/info" -> runBlocking {
                val info = api.fetchDeviceInfo()
                info.put("timedReboot", try { api.fetchTimedReboot() } catch (_: Exception) { JSONObject() })
                jsonResp(Response.Status.OK, info)
            }

            uri == "/api/system/led" && method == Method.POST -> runBlocking {
                api.setLed(readBodyJson(session).optString("enable", "1"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/fan" && method == Method.POST -> runBlocking {
                api.setFan(readBodyJson(session).optString("mode", "1"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/timed-reboot" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                api.saveTimedReboot(
                    b.optString("enable", "0"),
                    b.optString("time", "04:00"),
                    b.optString("repeatDays", "Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday")
                )
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/reboot" && method == Method.POST -> runBlocking {
                api.rebootNow()
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/ping" && method == Method.POST -> runBlocking {
                api.startPing(readBodyJson(session).optString("host", "223.5.5.5"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/ping/result" -> runBlocking {
                jsonResp(Response.Status.OK, api.pollPing())
            }

            uri == "/api/system/traceroute" && method == Method.POST -> runBlocking {
                api.startTraceroute(readBodyJson(session).optString("host", "223.5.5.5"))
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/system/traceroute/result" -> runBlocking {
                jsonResp(Response.Status.OK, api.pollTraceroute())
            }

            uri == "/api/settings" && method == Method.GET -> jsonResp(
                Response.Status.OK,
                JSONObject()
                    .put("cpeHost", db.getSetting("cpeHost", "http://192.168.8.1"))
                    .put("cpeUser", db.getSetting("cpeUser", "admin"))
                    .put("pollIntervalSec", db.getSetting("pollIntervalSec", "2").toIntOrNull() ?: 2)
                    .put("standbyIntervalSec", db.getSetting("standbyIntervalSec", "60").toIntOrNull() ?: 60)
                    .put("billingStartDay", billDay)
                    .put("alertDayGb", db.getSetting("alertDayGb", "0").toDoubleOrNull() ?: 0.0)
                    .put("alertMonthGb", db.getSetting("alertMonthGb", "0").toDoubleOrNull() ?: 0.0)
                    .put("alertDeviceDayGb", db.getSetting("alertDeviceDayGb", "0").toDoubleOrNull() ?: 0.0)
                    .put("sourceMode", db.getSetting("sourceMode", "cpe_api"))
                    .put("probeToken", db.getOrCreateProbeToken())
                    .put("lanUrl", getLanUrl())
                    .put("lastProbeTs", engine.lastProbeTs)
                    .put("probePackets", engine.probePackets)
            )

            uri == "/api/settings" && method == Method.POST -> runBlocking {
                val b = readBodyJson(session)
                if (b.has("cpeHost")) db.setSetting("cpeHost", b.optString("cpeHost"))
                if (b.has("cpeUser")) db.setSetting("cpeUser", b.optString("cpeUser"))
                if (b.optString("cpePass").isNotEmpty()) db.setSetting("cpePass", b.optString("cpePass"))
                if (b.has("pollIntervalSec")) db.setSetting("pollIntervalSec", b.optInt("pollIntervalSec", 2).toString())
                if (b.has("standbyIntervalSec")) db.setSetting("standbyIntervalSec", b.optInt("standbyIntervalSec", 60).toString())
                if (b.has("billingStartDay")) db.setSetting("billingStartDay", b.optInt("billingStartDay", 1).toString())
                if (b.has("alertDayGb")) db.setSetting("alertDayGb", b.optDouble("alertDayGb", 0.0).toString())
                if (b.has("alertMonthGb")) db.setSetting("alertMonthGb", b.optDouble("alertMonthGb", 0.0).toString())
                if (b.has("alertDeviceDayGb")) db.setSetting("alertDeviceDayGb", b.optDouble("alertDeviceDayGb", 0.0).toString())
                if (b.has("sourceMode")) db.setSetting("sourceMode", b.optString("sourceMode", "cpe_api"))
                if (b.optBoolean("regenProbeToken", false)) db.regenerateProbeToken()
                engine.applyConfigFromDb()
                api.resetAuthState()
                engine.triggerImmediatePoll()
                jsonResp(Response.Status.OK, JSONObject().put("ok", true))
            }

            uri == "/api/settings/test" && method == Method.POST -> runBlocking {
                api.ensureLoggedIn(forceRefresh = true)
                jsonResp(Response.Status.OK, api.fetchDeviceInfo())
            }

            uri == "/api/openwrt/ingest" && method == Method.POST -> {
                val expected = db.getOrCreateProbeToken()
                val got = session.headers["x-probe-token"].orEmpty().ifBlank {
                    params["token"]?.firstOrNull().orEmpty()
                }
                if (expected.isNotBlank() && got != expected) {
                    return jsonResp(Response.Status.UNAUTHORIZED, JSONObject().put("error", "Invalid probe token"))
                }
                val body = readBodyJson(session)
                jsonResp(Response.Status.OK, engine.ingestOpenWrtMetrics(body))
            }

            else -> jsonResp(Response.Status.NOT_FOUND, JSONObject().put("error", "Unknown API: $uri"))
        }
    }
}
