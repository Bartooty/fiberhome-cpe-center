package com.fiberhome.cpecenter.cpe

import com.fiberhome.cpecenter.crypto.FiberHomeCrypto
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

class CpeSessionExpiredException(val kickedByOther: Boolean) : IOException("CPE session expired")
class CpeAuthException(message: String) : IOException(message)

class FiberHomeApiClient(
    @Volatile var baseUrl: String = "http://192.168.8.1",
    @Volatile var username: String = "admin",
    @Volatile var password: String = ""
) {
    private val mutex = Mutex()
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val userAgent = "Mozilla/5.0 FiberHomeCPECenter/1.0"
    private val cookieStore = HashMap<String, MutableList<Cookie>>()

    private val client = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .cookieJar(object : CookieJar {
            override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                val list = cookieStore.getOrPut(url.host) { mutableListOf() }
                for (c in cookies) {
                    list.removeAll { it.name == c.name }
                    list.add(c)
                }
            }

            override fun loadForRequest(url: HttpUrl): List<Cookie> {
                return cookieStore[url.host]?.toList() ?: emptyList()
            }
        })
        .build()

    @Volatile private var secret5: String = ""
    @Volatile var loggedIn: Boolean = false
        private set
    @Volatile private var xmlNodes: Map<String, String> = DEFAULT_XML_NODES

    private fun origin(): String = baseUrl.trimEnd('/')

    private fun buildRequest(path: String, body: String? = null): Request.Builder {
        val b = Request.Builder()
            .url(origin() + path)
            .header("User-Agent", userAgent)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Accept", "application/json, text/javascript, */*; q=0.01")
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Origin", origin())
            .header("Referer", "${origin()}/${if (loggedIn) "main.html" else "login.html"}")
        if (body != null) {
            b.post(body.toRequestBody(jsonMedia))
        }
        return b
    }

    private fun httpGetText(path: String): String {
        client.newCall(buildRequest(path).build()).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (resp.code == 418) {
                loggedIn = false
                throw CpeSessionExpiredException(text.trim() == "-1")
            }
            if (resp.code == 403) {
                loggedIn = false
                throw CpeSessionExpiredException(false)
            }
            if (!resp.isSuccessful) throw IOException("GET $path HTTP ${resp.code}")
            return text
        }
    }

    private fun httpPostText(path: String, body: String): String {
        client.newCall(buildRequest(path, body).build()).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (resp.code == 418) {
                loggedIn = false
                throw CpeSessionExpiredException(text.trim() == "-1")
            }
            if (resp.code == 403) {
                loggedIn = false
                throw CpeSessionExpiredException(false)
            }
            if (!resp.isSuccessful) throw IOException("POST $path HTTP ${resp.code}")
            return text
        }
    }

    private fun ensureSecret5Unlocked() {
        if (secret5.length == 5) return
        val txt = httpGetText("/fh_api/tmp/FHNCAPIS?ajaxmethod=is_encrypt")
        val data = JSONObject(txt).optString("data")
        secret5 = FiberHomeCrypto.decryptSecret5(data)
    }

    private fun fetchSessionIdUnlocked(): String {
        var lastErr: Exception? = null
        repeat(2) {
            try {
                val txt = httpGetText("/fh_api/tmp/FHNCAPIS?ajaxmethod=get_refresh_sessionid")
                if (txt.isNotBlank()) {
                    val sid = JSONObject(txt).optString("sessionid")
                    if (sid.isNotBlank()) return sid
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw lastErr ?: IOException("Empty get_refresh_sessionid response")
    }

    private fun postRawUnlocked(
        method: String,
        dataObj: Any?,
        check: Boolean = true,
        isSign: Boolean = false
    ): JSONObject {
        ensureSecret5Unlocked()
        val sessionId = fetchSessionIdUnlocked()
        val bodyObj = JSONObject()
            .put("ajaxmethod", method)
            .put("sessionid", sessionId)
        if (dataObj == null) bodyObj.put("dataObj", JSONObject.NULL)
        else bodyObj.put("dataObj", dataObj)

        val (keyStr, encBody) = FiberHomeCrypto.encryptPayload(sessionId, secret5, bodyObj.toString())
        val rand = Math.random()
        val path = when {
            isSign -> "/fh_api/sign/$method?_$rand"
            check -> "/fh_api/tmp/FHAPIS?_$rand"
            else -> "/fh_api/tmp/FHNCAPIS?_$rand"
        }
        val respText = httpPostText(path, encBody)
        return if (isSign) {
            try {
                JSONObject(respText)
            } catch (_: Exception) {
                JSONObject().put("raw", respText.trim())
            }
        } else {
            JSONObject(FiberHomeCrypto.decryptPayload(keyStr, respText))
        }
    }

    private fun x(name: String): String = xmlNodes[name] ?: DEFAULT_XML_NODES[name] ?: ""

    suspend fun ensureLoggedIn(forceRefresh: Boolean = false) = mutex.withLock {
        if (loggedIn && !forceRefresh) return@withLock
        if (password.isBlank()) throw CpeAuthException("请先在设置页填写 LG6151M 管理员密码")
        secret5 = ""
        ensureSecret5Unlocked()
        try {
            val xmlRes = postRawUnlocked("get_xmlnode_js_file", null, check = false)
            val parsed = FiberHomeCrypto.parseXmlNodeJs(xmlRes.optString("xml"))
            if (parsed.size > 100) xmlNodes = parsed
        } catch (_: Exception) {
            // Keep fallback map
        }
        val loginObj = JSONObject().put("username", username).put("password", password)
        val res = postRawUnlocked("DO_WEB_LOGIN", loginObj, check = true, isSign = true)
        val code = res.optInt("result", -1)
        if (code != 0) {
            loggedIn = false
            throw CpeAuthException("登录失败 result=$code")
        }
        loggedIn = true
        try {
            httpGetText("/fh_api/tmp/FHAPIS?ajaxmethod=set_developer_mode")
        } catch (_: Exception) {
        }
    }

    suspend fun resetAuthState() = mutex.withLock {
        loggedIn = false
        secret5 = ""
        cookieStore.clear()
    }

    private suspend fun callAuthed(method: String, dataObj: Any?): JSONObject {
        ensureLoggedIn()
        return try {
            mutex.withLock {
                postRawUnlocked(method, dataObj, check = true)
            }
        } catch (e: CpeSessionExpiredException) {
            if (e.kickedByOther) throw e
            ensureLoggedIn(forceRefresh = true)
            mutex.withLock {
                postRawUnlocked(method, dataObj, check = true)
            }
        }
    }

    suspend fun heartbeat(): Boolean {
        if (!loggedIn) return false
        return mutex.withLock {
            try {
                httpGetText("/fh_api/tmp/heartbeat")
                true
            } catch (e: CpeSessionExpiredException) {
                loggedIn = false
                false
            } catch (_: Exception) {
                false
            }
        }
    }

    suspend fun fetchTrafficStats(): JSONObject {
        val ts = x("x_TrafficStats_obj")
        val req = JSONObject()
            .put("SpeedTxBytes", ts + x("x_SpeedTxBytes"))
            .put("SpeedRxBytes", ts + x("x_SpeedRxBytes"))
            .put("TodayTotalTxBytes", ts + x("x_TodayTotalTxBytes"))
            .put("TodayTotalRxBytes", ts + x("x_TodayTotalRxBytes"))
            .put("TodayTotalBytes", ts + x("x_TodayTotalBytes"))
            .put("MonthTxBytes", ts + x("x_MonthTxBytes"))
            .put("MonthRxBytes", ts + x("x_MonthRxBytes"))
            .put("MonthTotalBytes", ts + x("x_MonthTotalBytes"))
            .put("DayTrafficSwitch", ts + x("x_TodayThresholdSwitch"))
            .put("MonthTrafficSwitch", ts + x("x_MonthThresholdSwitch"))
            .put("DayTrafficInput", ts + x("x_TodayThresholdBytes"))
            .put("MonthTrafficInput", ts + x("x_MonthThresholdBytes"))
            .put("MonthStartDay", ts + x("x_MonthStartDay"))
        return callAuthed("get_value_by_xmlnode", req)
    }

    suspend fun updateTrafficSettings(
        daySwitch: String,
        dayLimitMb: Long,
        monthSwitch: String,
        monthLimitGb: Long,
        monthStartDay: Int
    ) {
        val ts = x("x_TrafficStats_obj")
        val urlObj = JSONObject()
            .put("DayTrafficSwitch", ts + x("x_TodayThresholdSwitch"))
            .put("DayTrafficInput", ts + x("x_TodayThresholdBytes"))
            .put("MonthTrafficSwitch", ts + x("x_MonthThresholdSwitch"))
            .put("MonthTrafficInput", ts + x("x_MonthThresholdBytes"))
            .put("MonthStartDay", ts + x("x_MonthStartDay"))
        val valObj = JSONObject()
            .put("DayTrafficSwitch", daySwitch)
            .put("DayTrafficInput", (dayLimitMb * 1_048_576L).toString())
            .put("MonthTrafficSwitch", monthSwitch)
            .put("MonthTrafficInput", (monthLimitGb * 1_073_741_824L).toString())
            .put("MonthStartDay", monthStartDay.coerceIn(1, 28).toString())
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
        callAuthed("do_cmd_web", JSONObject().put("key", "RECORD_MESSAGE_WEB"))
    }

    suspend fun calibrateTraffic(gb: Double) {
        val bytes = (gb * 1_073_741_824.0).toLong().toString()
        callAuthed("traffic_clear_calibration", JSONObject().put("action", "calibration").put("calibrationVal", bytes))
        callAuthed("do_cmd_web", JSONObject().put("key", "RECORD_MESSAGE_WEB"))
    }

    suspend fun clearTraffic() {
        callAuthed("traffic_clear_calibration", JSONObject().put("action", "clear"))
        callAuthed("do_cmd_web", JSONObject().put("key", "RECORD_MESSAGE_WEB"))
    }

    suspend fun fetchWifiPacketStats(): JSONArray {
        val req = JSONObject()
            .put("url", x("x_wifi_SSID_obj"))
            .put(
                "node",
                JSONObject()
                    .put("Enable", x("x_wifi_Enable"))
                    .put("SSID", x("x_wifi_SSID"))
                    .put("TotalBytesReceived", x("x_wifi_BytesReceived"))
                    .put("TotalBytesSent", x("x_wifi_BytesSent"))
            )
        val res = callAuthed("get_xml_childnode_value", req)
        val data = res.optJSONArray("data") ?: return JSONArray()
        val out = JSONArray()
        for (i in 0 until data.length()) {
            val d = data.getJSONObject(i)
            out.put(
                JSONObject()
                    .put("ssid", d.optString("SSID"))
                    .put("enable", d.optString("Enable"))
                    .put("rxBytes", d.optString("TotalBytesReceived").toLongOrNull() ?: 0L)
                    .put("txBytes", d.optString("TotalBytesSent").toLongOrNull() ?: 0L)
            )
        }
        return out
    }

    suspend fun fetchOnlineDevices(): List<JSONObject> {
        val req = JSONObject()
            .put("url", x("x_Hosts_Host_obj"))
            .put(
                "node",
                JSONObject()
                    .put("HostName", x("x_Host_HostName"))
                    .put("DevName", x("x_Host_DevName"))
                    .put("MACAddress", x("x_Host_MacAddress"))
                    .put("IPAddress", x("x_Host_IPAddress"))
                    .put("IPv6Address", x("x_Host_IPv6Address"))
                    .put("Active", x("x_Host_Active"))
                    .put("UpSpeed", x("x_Host_UpSpeed"))
                    .put("DownSpeed", x("x_Host_DownSpeed"))
                    .put("MaxUSBandwidth", x("x_Host_MaxUSBandwidth"))
                    .put("MaxDSBandwidth", x("x_Host_MaxDSBandwidth"))
                    .put("InternetAccess", x("x_Host_InternetAccess"))
                    .put("ConnectionType", x("x_Host_ConnectionType"))
                    .put("OnlineTime", x("x_Host_OnlineTime"))
                    .put("Layer2Interface", x("x_Host_Layer2Interface"))
            )
        val res = callAuthed("get_xml_childnode_value", req)
        val arr = res.optJSONArray("data") ?: return emptyList()
        val out = ArrayList<JSONObject>()
        for (i in 0 until arr.length()) {
            val d = arr.getJSONObject(i)
            if (d.optString("Active") != "1") continue
            val mac = d.optString("MACAddress").uppercase()
            val upRaw = d.optString("UpSpeed").toDoubleOrNull() ?: 0.0
            val dnRaw = d.optString("DownSpeed").toDoubleOrNull() ?: 0.0
            out.add(
                JSONObject()
                    .put("mac", mac)
                    .put("hostName", d.optString("HostName"))
                    .put("devName", d.optString("DevName"))
                    .put("ip", d.optString("IPAddress"))
                    .put("ipv6", d.optString("IPv6Address"))
                    .put("connectionType", d.optString("ConnectionType"))
                    .put("onlineTime", d.optString("OnlineTime").toLongOrNull() ?: 0L)
                    .put("upRaw", upRaw)
                    .put("downRaw", dnRaw)
                    .put("upBps", (upRaw * 1024.0).toLong())
                    .put("downBps", (dnRaw * 1024.0).toLong())
                    .put("maxUsKbps", d.optString("MaxUSBandwidth").toLongOrNull() ?: 0L)
                    .put("maxDsKbps", d.optString("MaxDSBandwidth").toLongOrNull() ?: 0L)
                    .put("internetAccess", d.optString("InternetAccess", "2"))
                    .put("childNodeIdx", d.optString("child_node_idx"))
            )
        }
        return out
    }

    suspend fun fetchOfflineDevices(): JSONArray {
        val res = callAuthed("get_lan_device_info_all", null)
        val arr = res.optJSONArray("data") ?: return JSONArray()
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val d = arr.getJSONObject(i)
            if (d.optString("Active") == "1") continue
            out.put(
                JSONObject()
                    .put("mac", d.optString("MACAddress").uppercase())
                    .put("hostName", d.optString("HostName"))
                    .put("devName", d.optString("DevName"))
                    .put("ip", d.optString("IPAddress"))
                    .put("connectionType", d.optString("ConnectionType"))
                    .put("index", d.optString("index"))
            )
        }
        return out
    }

    suspend fun renameDevice(childIdx: String, newName: String) {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject()
                .put("url", "${x("x_Hosts_Host_obj")}$childIdx.${x("x_Host_DevName")}")
                .put("value", newName)
        )
    }

    suspend fun setDeviceSpeedLimit(childIdx: String, upMbps: Int, downMbps: Int) {
        val base = "${x("x_Hosts_Host_obj")}$childIdx."
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("MaxUSBandwidth", base + x("x_Host_MaxUSBandwidth"))
                        .put("MaxDSBandwidth", base + x("x_Host_MaxDSBandwidth"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("MaxUSBandwidth", if (upMbps > 0) (upMbps * 1024).toString() else "0")
                        .put("MaxDSBandwidth", if (downMbps > 0) (downMbps * 1024).toString() else "0")
                )
        )
    }

    suspend fun setDeviceBlacklist(childIdx: String, block: Boolean) {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject()
                .put("url", "${x("x_Hosts_Host_obj")}$childIdx.${x("x_Host_InternetAccess")}")
                .put("value", if (block) "1" else "2")
        )
    }

    suspend fun setStaticDhcp(mac: String, ip: String, bind: Boolean) {
        val normMac = mac.uppercase()
        val base = x("x_LANHostConfigManagement_obj") + x("x_StaticDhcp")
        val existing = callAuthed(
            "get_xml_childnode_value",
            JSONObject()
                .put("url", base)
                .put("node", JSONObject().put("MAC", x("x_Host_MacAddress")).put("IP", x("x_Host_IPAddress")))
        ).optJSONArray("data") ?: JSONArray()

        var foundIdx = ""
        var foundIp = ""
        for (i in 0 until existing.length()) {
            val row = existing.getJSONObject(i)
            if (row.optString("MAC").equals(normMac, ignoreCase = true)) {
                foundIdx = row.optString("child_node_idx")
                foundIp = row.optString("IP")
                break
            }
        }

        if (bind) {
            if (foundIdx.isNotBlank() && foundIp == ip) return
            if (foundIdx.isNotBlank()) {
                callAuthed("del_xmlnode", JSONObject().put("url", base).put("index", foundIdx))
            }
            callAuthed(
                "add_set_xmlnode",
                JSONObject()
                    .put("url", base)
                    .put(
                        "setNode",
                        JSONObject()
                            .put("url", JSONObject().put("MAC", x("x_Host_MacAddress")).put("IP", x("x_Host_IPAddress")))
                            .put("value", JSONObject().put("MAC", normMac).put("IP", ip))
                    )
            )
        } else if (foundIdx.isNotBlank()) {
            callAuthed("del_xmlnode", JSONObject().put("url", base).put("index", foundIdx))
        }
    }

    suspend fun deleteOfflineDevices(indexes: List<String>) {
        if (indexes.isEmpty()) return
        val arr = JSONArray()
        indexes.take(70).forEach { arr.put(JSONObject().put("index", it)) }
        callAuthed("set_attr_hide", arr)
    }

    suspend fun fetchDeviceInfo(): JSONObject {
        val d = x("x_DeviceInfo_obj")
        val req = JSONObject()
            .put("ModelName", d + x("x_DeviceInfo_ModelName"))
            .put("SoftwareVersion", d + x("x_DeviceInfo_SoftwareVersion"))
            .put("HardwareVersion", d + x("x_DeviceInfo_HardwareVersion"))
            .put("SerialNumber", d + x("x_DeviceInfo_SerialNumber"))
            .put("LedSwitch", d + x("x_DeviceInfo_LedSwitch"))
            .put("Modem5GTemperature", x("x_Temperature_obj") + x("x_Modem5GTemperature"))
            .put("FanMode", x("x_FH_MobileNetwork_obj") + x("x_fan_mode"))
        val info = callAuthed("get_value_by_xmlnode", req)
        val uptimeRes = try {
            callAuthed("get_cmd_result_web", JSONObject().put("key", "UPTIME"))
        } catch (_: Exception) {
            JSONObject()
        }
        val tempRaw = info.optString("Modem5GTemperature").toDoubleOrNull() ?: 0.0
        val rawUptime = uptimeRes.optString("result", uptimeRes.optString("uptime", "-"))
        val uptimeSec = rawUptime.toDoubleOrNull()?.toLong() ?: -1L
        val uptimeFormatted = if (uptimeSec >= 0L) formatUptime(uptimeSec) else rawUptime
        return JSONObject()
            .put("model", info.optString("ModelName", "LG6151M"))
            .put("softwareVersion", info.optString("SoftwareVersion"))
            .put("hardwareVersion", info.optString("HardwareVersion"))
            .put("serialNumber", info.optString("SerialNumber"))
            .put("ledSwitch", info.optString("LedSwitch", "1"))
            .put("fanMode", info.optString("FanMode", "1"))
            .put("tempC", if (tempRaw > 1000) tempRaw / 1000.0 else tempRaw)
            .put("uptimeSec", if (uptimeSec >= 0L) uptimeSec else 0L)
            .put("uptime", uptimeFormatted)
    }

    private fun formatUptime(sec: Long): String {
        val d = sec / 86400L
        val h = (sec % 86400L) / 3600L
        val m = (sec % 3600L) / 60L
        return when {
            d > 0L -> "${d}天 ${h}小时 ${m}分"
            h > 0L -> "${h}小时 ${m}分"
            else -> "${m}分 ${sec % 60L}秒"
        }
    }

    suspend fun fetchRfSignal(): JSONObject {
        val r = x("x_RadioSignalParameter_obj")
        val req = JSONObject()
            .put("WorkMode", r + x("x_RadioSignal_WorkMode"))
            .put("NR_Band", r + x("x_RadioSignal_NR_Band"))
            .put("NR_PCI", r + x("x_RadioSignal_NR_PCI"))
            .put("NR_Power", r + x("x_RadioSignal_NR_Power"))
            .put("NR_CQI", r + x("x_RadioSignal_NR_CQI"))
            .put("NR_QCI", r + x("x_RadioSignal_NR_QCI"))
            .put("SSB_RSRP", r + x("x_RadioSignal_SSB_RSRP"))
            .put("SSB_RSRQ", r + x("x_RadioSignal_SSB_RSRQ"))
            .put("SSB_SINR", r + x("x_RadioSignal_SSB_SINR"))
            .put("SSB_RSSI", r + x("x_RadioSignal_SSB_RSSI"))
            .put("RSRP", r + x("x_RadioSignal_RSRP"))
            .put("RSRQ", r + x("x_RadioSignal_RSRQ"))
            .put("SINR", r + x("x_RadioSignal_SINR"))
            .put("RSSI", r + x("x_RadioSignal_RSSI"))
            .put("BAND", r + x("x_RadioSignal_BAND"))
            .put("PCI", r + x("x_RadioSignal_PCI"))
            .put("NCGI", r + x("x_RadioSignal_NCGI"))
            .put("ECGI", r + x("x_RadioSignal_ECGI"))
            .put("TAC", r + x("x_RadioSignal_TAC"))
            .put("DL_AMBR", r + x("x_RadioSignal_DL_AMBR"))
            .put("UL_AMBR", r + x("x_RadioSignal_UL_AMBR"))
        val raw = callAuthed("get_value_by_xmlnode", req)
        val isNr = raw.optString("SSB_RSRP").isNotBlank() && raw.optString("SSB_RSRP") != "-"
        return JSONObject()
            .put("workMode", raw.optString("WorkMode"))
            .put("band", if (isNr) raw.optString("NR_Band") else raw.optString("BAND"))
            .put("pci", if (isNr) raw.optString("NR_PCI") else raw.optString("PCI"))
            .put("rsrp", if (isNr) raw.optString("SSB_RSRP") else raw.optString("RSRP"))
            .put("rsrq", if (isNr) raw.optString("SSB_RSRQ") else raw.optString("RSRQ"))
            .put("sinr", if (isNr) raw.optString("SSB_SINR") else raw.optString("SINR"))
            .put("rssi", if (isNr) raw.optString("SSB_RSSI") else raw.optString("RSSI"))
            .put("cqi", if (isNr) raw.optString("NR_CQI") else "")
            .put("qci", if (isNr) raw.optString("NR_QCI") else "")
            .put("txPower", raw.optString("NR_Power"))
            .put("cellId", raw.optString("NCGI").ifBlank { raw.optString("ECGI") })
            .put("tac", raw.optString("TAC"))
            .put("dlAmbr", raw.optString("DL_AMBR"))
            .put("ulAmbr", raw.optString("UL_AMBR"))
    }

    suspend fun fetchCarrierAggregation(): JSONArray {
        val out = JSONArray()
        try {
            val p = x("x_PCCInfo_obj")
            val pcc = callAuthed(
                "get_value_by_xmlnode",
                JSONObject()
                    .put("Type", p + x("x_PCCInfo_Type"))
                    .put("Band", p + x("x_PCCInfo_Band"))
                    .put("DlBandWidth", p + x("x_PCCInfo_DlBandWidth"))
                    .put("UlBandWidth", p + x("x_PCCInfo_UlBandWidth"))
            )
            if (pcc.optString("Type").isNotBlank() && pcc.optString("Type") != "-") {
                out.put(
                    JSONObject()
                        .put("name", pcc.optString("Type"))
                        .put("state", "activated")
                        .put("band", pcc.optString("Band"))
                        .put("dlBandwidth", pcc.optString("DlBandWidth"))
                        .put("ulBandwidth", pcc.optString("UlBandWidth"))
                )
            }
        } catch (_: Exception) {
        }
        try {
            val scc = callAuthed(
                "get_xml_childnode_value",
                JSONObject()
                    .put("url", x("x_SCCInfo_obj"))
                    .put("num", 4)
                    .put(
                        "node",
                        JSONObject()
                            .put("Type", x("x_SCCInfo_Type"))
                            .put("State", x("x_SCCInfo_State"))
                            .put("Band", x("x_SCCInfo_Band"))
                            .put("DlBandWidth", x("x_SCCInfo_DlBandWidth"))
                            .put("UlBandWidth", x("x_SCCInfo_UlBandWidth"))
                    )
            )
            val arr = scc.optJSONArray("data") ?: JSONArray()
            for (i in 0 until arr.length()) {
                val c = arr.getJSONObject(i)
                val type = c.optString("Type").replace("\"", "")
                if (type.isBlank() || type == "-") continue
                out.put(
                    JSONObject()
                        .put("name", type)
                        .put("state", c.optString("State"))
                        .put("band", c.optString("Band"))
                        .put("dlBandwidth", c.optString("DlBandWidth"))
                        .put("ulBandwidth", c.optString("UlBandWidth"))
                )
            }
        } catch (_: Exception) {
        }
        return out
    }

    suspend fun fetchSimInfo(): JSONObject {
        val s = x("x_SIM_1_obj")
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("SIMStatus", s + x("x_SIM_1_SIMStatus"))
                .put("IMEI", s + x("x_SIM_1_IMEI"))
                .put("IMSI", s + x("x_SIM_1_IMSI"))
                .put("ICCID", s + x("x_SIM_1_ICCID"))
                .put("NetworkMode", s + x("x_SIM_1_NetworkMode"))
                .put("CarrierName", s + x("x_SIM_1_CarrierName"))
                .put("RegisterStatus", s + x("x_SIM_1_RegisterStatus"))
                .put("PLMN", s + x("x_SIM_1_plmn"))
        )
        val modeMap = mapOf("1" to "3G", "2" to "4G", "3" to "5G", "4" to "4G+", "5" to "5G+", "6" to "5GA")
        val statusMap = mapOf("-1" to "未知", "0" to "正常", "1" to "异常")
        val regMap = mapOf("-1" to "未知", "0" to "已注册", "1" to "被拒绝")
        return JSONObject()
            .put("carrierName", raw.optString("CarrierName"))
            .put("networkMode", raw.optString("NetworkMode"))
            .put("networkModeLabel", modeMap[raw.optString("NetworkMode")] ?: raw.optString("NetworkMode"))
            .put("simStatusLabel", statusMap[raw.optString("SIMStatus")] ?: "未插卡")
            .put("registerStatusLabel", regMap[raw.optString("RegisterStatus")] ?: "未注册")
            .put("imei", raw.optString("IMEI"))
            .put("imsi", raw.optString("IMSI"))
            .put("iccid", raw.optString("ICCID"))
            .put("plmn", raw.optString("PLMN"))
    }

    suspend fun fetchNetworkInfo(): JSONArray {
        val wans = JSONArray()
        val res = callAuthed(
            "get_xml_childnode_value",
            JSONObject()
                .put("url", "${x("x_WANDevice_1_obj")}${x("x_WANConnectionDevice")}1.${x("x_WANIPConnection")}")
                .put(
                    "node",
                    JSONObject()
                        .put("Name", x("x_wan_Name"))
                        .put("Status", x("x_wan_ConnectionStatus"))
                        .put("IPv4", x("x_wan_ExternalIPAddress"))
                        .put("Mask", x("x_wan_SubnetMask"))
                        .put("Gateway", x("x_wan_DefaultGateway"))
                        .put("DNS", x("x_wan_DNSServers"))
                        .put("IPv6", x("x_wan_IPv6IPAddress"))
                        .put("IPv6DNS", x("x_wan_IPv6DNSServers"))
                )
        )
        val arr = res.optJSONArray("data") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val w = arr.getJSONObject(i)
            wans.put(
                JSONObject()
                    .put("name", w.optString("Name", "WAN"))
                    .put("status", w.optString("Status"))
                    .put("ipv4", w.optString("IPv4"))
                    .put("mask", w.optString("Mask"))
                    .put("gateway", w.optString("Gateway"))
                    .put("dns", w.optString("DNS"))
                    .put("ipv6", w.optString("IPv6"))
                    .put("ipv6Dns", w.optString("IPv6DNS"))
            )
        }
        return wans
    }

    suspend fun fetchSmsInbox(): JSONObject {
        val smsSwitchRes = try {
            callAuthed(
                "get_value_by_xmlnode",
                JSONObject().put("SMSDisable", x("x_NetworkSettings_obj") + x("x_NetworkSet_SMSDisable"))
            )
        } catch (_: Exception) {
            JSONObject()
        }
        val raw = callAuthed("get_sms_data", null)
        val threads = JSONArray()
        var totalUnread = 0
        val keys = raw.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val session = raw.optJSONObject(k) ?: continue
            val phone = session.optString("session_phone", k)
            val msgs = JSONArray()
            var unread = 0
            var latestText = ""
            val mk = session.keys()
            while (mk.hasNext()) {
                val mName = mk.next()
                if (!mName.startsWith("message_item")) continue
                val m = session.optJSONObject(mName) ?: continue
                val dir = m.optString("rcvorsend", "recv")
                val opened = m.optString("isOpened", "1")
                if (dir == "recv" && opened == "0") {
                    unread++
                    totalUnread++
                }
                val content = m.optString("msg_content")
                latestText = content
                msgs.put(
                    JSONObject()
                        .put("id", m.optString("childnode"))
                        .put("direction", dir)
                        .put("content", content)
                        .put("time", m.optString("time"))
                        .put("isOpened", opened)
                )
            }
            threads.put(
                JSONObject()
                    .put("phone", phone)
                    .put("unread", unread)
                    .put("latestText", latestText)
                    .put("messages", msgs)
            )
        }
        return JSONObject()
            .put("smsEnabled", smsSwitchRes.optString("SMSDisable", "0") != "1")
            .put("unread", totalUnread)
            .put("threads", threads)
    }

    suspend fun sendSms(phone: String, content: String) {
        val hasUnicode = content.any { it.code >= 1000 }
        val res = callAuthed(
            "send_msg",
            JSONObject()
                .put("recv_number", phone)
                .put("encode_schema", if (hasUnicode) "GSM_UCS2" else "GSM_8BIT")
                .put("content", content)
        )
        if (res.has("result")) {
            val r = res.optString("result")
            if (r.isNotEmpty() && r != "0") {
                throw IOException("短信发送失败 (result=$r)")
            }
        }
    }

    suspend fun markSmsRead(ids: List<String>) {
        if (ids.isEmpty()) return
        val urlObj = JSONObject()
        val valObj = JSONObject()
        ids.take(70).forEach { id ->
            urlObj.put("sms$id", "${x("x_SMS_recv_obj")}$id.${x("x_SMS_recv_isOpened_obj")}")
            valObj.put("sms$id", "1")
        }
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun deleteSms(id: String, direction: String) {
        val url = if (direction == "send") x("x_SMS_send_obj") else x("x_SMS_recv_obj")
        callAuthed("del_xmlnode", JSONObject().put("url", url).put("index", id))
    }

    suspend fun deleteSmsSession(phone: String) {
        callAuthed("sms_del_session", JSONObject().put("del_phone", phone))
    }

    suspend fun setSmsSwitch(enable: Boolean) {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject()
                .put("url", x("x_NetworkSettings_obj") + x("x_NetworkSet_SMSDisable"))
                .put("value", if (enable) "0" else "1")
        )
    }

    suspend fun fetchMobileSettings(): JSONObject {
        val ns = x("x_NetworkSettings_obj")
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("NetworkMode", ns + x("x_NetworkSet_NetworkMode"))
                .put("ENDC", ns + x("x_NetworkSet_ENDC"))
                .put("RoamingEnable", ns + x("x_NetworkSet_RoamingEnable"))
                .put("AirplaneEnable", ns + x("x_NetworkSet_AirplaneEnable"))
                .put("CaEnable", x("x_FH_MobileNetwork_obj") + x("x_NetworkSet_CaEnable"))
                .put("DataEnable", "${x("x_WANDevice_1_obj")}${x("x_WANConnectionDevice")}1.${x("x_WANIPConnection")}1.${x("x_wan_Enable")}")
        )
        return JSONObject()
            .put("networkMode", raw.optString("NetworkMode", "3"))
            .put("endc", raw.optString("ENDC", "3"))
            .put("roamingEnable", raw.optString("RoamingEnable", "0"))
            .put("airplaneEnable", raw.optString("AirplaneEnable", "0"))
            .put("caEnable", raw.optString("CaEnable", "1"))
            .put("dataEnable", raw.optString("DataEnable", "1"))
    }

    suspend fun saveMobileSettings(p: JSONObject) {
        val ns = x("x_NetworkSettings_obj")
        val urlObj = JSONObject()
            .put("NetworkMode", ns + x("x_NetworkSet_NetworkMode"))
            .put("ENDC", ns + x("x_NetworkSet_ENDC"))
            .put("RoamingEnable", ns + x("x_NetworkSet_RoamingEnable"))
            .put("AirplaneEnable", ns + x("x_NetworkSet_AirplaneEnable"))
            .put("CaEnable", x("x_FH_MobileNetwork_obj") + x("x_NetworkSet_CaEnable"))
            .put("DataEnable", "${x("x_WANDevice_1_obj")}${x("x_WANConnectionDevice")}1.${x("x_WANIPConnection")}1.${x("x_wan_Enable")}")
        val valObj = JSONObject()
            .put("NetworkMode", p.optString("networkMode", "3"))
            .put("ENDC", p.optString("endc", "3"))
            .put("RoamingEnable", p.optString("roamingEnable", "0"))
            .put("AirplaneEnable", p.optString("airplaneEnable", "0"))
            .put("CaEnable", p.optString("caEnable", "1"))
            .put("DataEnable", p.optString("dataEnable", "1"))
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun fetchApnList(): JSONArray {
        val res = callAuthed(
            "get_xml_childnode_value",
            JSONObject()
                .put("url", x("x_Configuration_Management_obj"))
                .put(
                    "node",
                    JSONObject()
                        .put("ProfileName", x("x_Management_ProfileName"))
                        .put("Enable", x("x_Management_Enable"))
                        .put("APN", x("x_Management_APN"))
                )
        )
        val arr = res.optJSONArray("data") ?: return JSONArray()
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val a = arr.getJSONObject(i)
            out.put(
                JSONObject()
                    .put("index", a.optString("child_node_idx"))
                    .put("profileName", a.optString("ProfileName"))
                    .put("apn", a.optString("APN"))
                    .put("enable", a.optString("Enable"))
            )
        }
        return out
    }

    suspend fun addApn(profileName: String, apn: String, user: String, pass: String) {
        val base = x("x_Configuration_Management_obj")
        val addRes = callAuthed("add_xmlnode", JSONObject().put("Management", base))
        val idx = addRes.optString("Management")
        if (idx.isBlank()) return
        val p = "$base$idx."
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("ProfileName", p + x("x_Management_ProfileName"))
                        .put("APN", p + x("x_Management_APN"))
                        .put("UserName", p + x("x_Management_UserName"))
                        .put("Password", p + x("x_Management_Password"))
                        .put("Enable", p + x("x_Management_Enable"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("ProfileName", profileName)
                        .put("APN", apn)
                        .put("UserName", user)
                        .put("Password", pass)
                        .put("Enable", "1")
                )
        )
    }

    suspend fun deleteApn(index: String) {
        callAuthed("del_xmlnode", JSONObject().put("url", x("x_Configuration_Management_obj")).put("index", index))
    }

    suspend fun restoreDefaultApn() {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject().put("url", "${x("x_Configuration_Management_obj")}1.${x("x_Management_Enable")}").put("value", "1")
        )
    }

    suspend fun fetchLockBands(): JSONObject {
        val ns = x("x_NetworkSettings_obj")
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("enable", ns + x("x_NetworkSet_LockBandEnable"))
                .put("lteBands", ns + x("x_NetworkSet_LTELockBAND"))
                .put("nrBands", ns + x("x_NetworkSet_NRLockBAND"))
        )
        return raw
    }

    suspend fun saveLockBands(enable: String, lteBands: String, nrBands: String) {
        val ns = x("x_NetworkSettings_obj")
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("enable", ns + x("x_NetworkSet_LockBandEnable"))
                        .put("band4", ns + x("x_NetworkSet_LTELockBAND"))
                        .put("band5", ns + x("x_NetworkSet_NRLockBAND"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("enable", enable)
                        .put("band4", lteBands)
                        .put("band5", nrBands)
                )
        )
    }

    suspend fun fetchLockCells(): JSONObject {
        val base = x("x_LockCellList_obj")
        val en = callAuthed("get_value_by_xmlnode", JSONObject().put("enable", base + x("x_LockCellList_LockEnable")))
        val listRes = callAuthed(
            "get_xml_childnode_value",
            JSONObject()
                .put("url", base + x("x_LockCellList_LockCell"))
                .put(
                    "node",
                    JSONObject()
                        .put("act", x("x_LockCellList_act"))
                        .put("arfcn", x("x_LockCellList_arfcn"))
                        .put("pci", x("x_LockCellList_pci"))
                )
        )
        val out = JSONArray()
        val arr = listRes.optJSONArray("data") ?: JSONArray()
        for (i in 0 until arr.length()) {
            val c = arr.getJSONObject(i)
            out.put(
                JSONObject()
                    .put("index", c.optString("child_node_idx"))
                    .put("act", c.optString("act"))
                    .put("arfcn", c.optString("arfcn"))
                    .put("pci", c.optString("pci"))
            )
        }
        return JSONObject().put("enable", en.optString("enable", "0")).put("list", out)
    }

    suspend fun setLockCellEnable(enable: String) {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject().put("url", x("x_LockCellList_obj") + x("x_LockCellList_LockEnable")).put("value", enable)
        )
    }

    suspend fun addLockCell(act: String, arfcn: String, pci: String) {
        callAuthed(
            "add_set_xmlnode",
            JSONObject()
                .put("url", x("x_LockCellList_obj") + x("x_LockCellList_LockCell"))
                .put(
                    "setNode",
                    JSONObject()
                        .put(
                            "url",
                            JSONObject()
                                .put("act", x("x_LockCellList_act"))
                                .put("arfcn", x("x_LockCellList_arfcn"))
                                .put("pci", x("x_LockCellList_pci"))
                        )
                        .put("value", JSONObject().put("act", act).put("arfcn", arfcn).put("pci", pci))
                )
        )
    }

    suspend fun deleteLockCell(index: String) {
        callAuthed(
            "del_xmlnode",
            JSONObject().put("url", x("x_LockCellList_obj") + x("x_LockCellList_LockCell")).put("index", index)
        )
    }

    suspend fun fetchWifiArea(): JSONObject {
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject().put("code", "${x("x_wifi_Radio_obj")}1.${x("x_wifi_RegulatoryDomain")}")
        )
        return raw
    }

    suspend fun saveWifiArea(code: String) {
        val r = x("x_wifi_Radio_obj")
        val rd = x("x_wifi_RegulatoryDomain")
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put("url", JSONObject().put("r2", "${r}1.$rd").put("r5", "${r}2.$rd"))
                .put("value", JSONObject().put("r2", code).put("r5", code))
        )
    }

    suspend fun fetchWifiAll(): JSONObject {
        val ssidBase = x("x_wifi_SSID_obj")
        val apBase = x("x_wifi_AccessPoint_obj")
        val rBase = x("x_wifi_Radio_obj")
        val idx5 = try {
            callAuthed("get_value_by_xmlnode", JSONObject().put("idx", x("x_MainSSIDIndex_58G_obj")))
                .optString("idx", "5")
        } catch (_: Exception) {
            "5"
        }
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("r24", "${rBase}1.${x("x_wifi_Enable")}")
                .put("s24", "${ssidBase}1.${x("x_wifi_SSID")}")
                .put("p24", "${apBase}1.${x("x_wifi_PreSharedKey")}")
                .put("h24", "${apBase}1.${x("x_wifi_SSIDAdvertisementEnabled")}")
                .put("r5", "${rBase}2.${x("x_wifi_Enable")}")
                .put("s5", "${ssidBase}$idx5.${x("x_wifi_SSID")}")
                .put("p5", "${apBase}$idx5.${x("x_wifi_PreSharedKey")}")
                .put("h5", "${apBase}$idx5.${x("x_wifi_SSIDAdvertisementEnabled")}")
                .put("bs", x("x_wifi_WifiBandSteering_obj") + x("x_wifi_Enable"))
                .put("ge", "${ssidBase}3.${x("x_wifi_Enable")}")
                .put("gs", "${ssidBase}3.${x("x_wifi_SSID")}")
                .put("gp", "${apBase}3.${x("x_wifi_PreSharedKey")}")
                .put("me", "${x("x_wifi_MultiLinkGroup_obj")}1.${x("x_wifi_Enable")}")
                .put("ms", "${x("x_wifi_MultiLinkGroup_obj")}1.${x("x_wifi_SSID")}")
                .put("mp", "${x("x_wifi_MultiLinkGroup_obj")}1.${x("x_wifi_PreSharedKey")}")
        )
        return JSONObject()
            .put("idx5g", idx5)
            .put(
                "wifi24",
                JSONObject()
                    .put("radioEnable", raw.optString("r24", "1"))
                    .put("ssid", raw.optString("s24"))
                    .put("password", raw.optString("p24"))
                    .put("hide", raw.optString("h24", "1"))
            )
            .put(
                "wifi5",
                JSONObject()
                    .put("radioEnable", raw.optString("r5", "1"))
                    .put("ssid", raw.optString("s5"))
                    .put("password", raw.optString("p5"))
                    .put("hide", raw.optString("h5", "1"))
            )
            .put("bandSteering", raw.optString("bs", "0"))
            .put(
                "guest",
                JSONObject()
                    .put("enable", raw.optString("ge", "0"))
                    .put("ssid", raw.optString("gs"))
                    .put("password", raw.optString("gp"))
            )
            .put(
                "mlo",
                JSONObject()
                    .put("enable", raw.optString("me", "0"))
                    .put("ssid", raw.optString("ms"))
                    .put("password", raw.optString("mp"))
            )
    }

    suspend fun saveWifiBasic(is5g: Boolean, radioEnable: String, ssid: String, pwd: String, hide: String) {
        val radioIdx = if (is5g) "2" else "1"
        val ssidIdx = if (is5g) {
            try {
                callAuthed("get_value_by_xmlnode", JSONObject().put("idx", x("x_MainSSIDIndex_58G_obj")))
                    .optString("idx", "5")
            } catch (_: Exception) {
                "5"
            }
        } else "1"
        val urlObj = JSONObject()
            .put("radio", "${x("x_wifi_Radio_obj")}$radioIdx.${x("x_wifi_Enable")}")
            .put("ssid", "${x("x_wifi_SSID_obj")}$ssidIdx.${x("x_wifi_SSID")}")
            .put("hide", "${x("x_wifi_AccessPoint_obj")}$ssidIdx.${x("x_wifi_SSIDAdvertisementEnabled")}")
        val valObj = JSONObject()
            .put("radio", radioEnable)
            .put("ssid", ssid)
            .put("hide", hide)
        if (pwd.isNotEmpty()) {
            urlObj.put("pwd", "${x("x_wifi_AccessPoint_obj")}$ssidIdx.${x("x_wifi_PreSharedKey")}")
            valObj.put("pwd", pwd)
        }
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun saveBandSteering(enable: String) {
        val wifi = fetchWifiAll()
        val idx5 = wifi.optString("idx5g", "5")
        val ssid24 = wifi.optJSONObject("wifi24")?.optString("ssid").orEmpty()
        val ssidBase = x("x_wifi_SSID_obj")
        val rBase = x("x_wifi_Radio_obj")
        val urlObj = JSONObject().put("bs", x("x_wifi_WifiBandSteering_obj") + x("x_wifi_Enable"))
        val valObj = JSONObject().put("bs", enable)
        if (ssid24.isNotBlank()) {
            val target5 = if (enable == "1") ssid24 else if (ssid24.endsWith("-5G")) ssid24 else "$ssid24-5G"
            urlObj.put("SSID5g", "${ssidBase}$idx5.${x("x_wifi_SSID")}")
            valObj.put("SSID5g", target5)
        }
        if (enable == "1") {
            urlObj.put("r24", "${rBase}1.${x("x_wifi_Enable")}")
            urlObj.put("r5", "${rBase}2.${x("x_wifi_Enable")}")
            urlObj.put("e24", "${ssidBase}1.${x("x_wifi_Enable")}")
            urlObj.put("e5", "${ssidBase}$idx5.${x("x_wifi_Enable")}")
            valObj.put("r24", "1").put("r5", "1").put("e24", "1").put("e5", "1")
        }
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun saveGuestWifi(enable: String, ssid: String, pwd: String) {
        val urlObj = JSONObject()
            .put("en", "${x("x_wifi_SSID_obj")}3.${x("x_wifi_Enable")}")
            .put("ssid", "${x("x_wifi_SSID_obj")}3.${x("x_wifi_SSID")}")
        val valObj = JSONObject().put("en", enable).put("ssid", ssid)
        if (enable == "1") {
            urlObj.put("iso", "${x("x_wifi_AccessPoint_obj")}3.${x("x_wifi_IsolationEnable")}")
            valObj.put("iso", "1")
        }
        if (pwd.isNotEmpty()) {
            urlObj.put("pwd", "${x("x_wifi_AccessPoint_obj")}3.${x("x_wifi_PreSharedKey")}")
            valObj.put("pwd", pwd)
        }
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun saveMlo(enable: String, ssid: String, pwd: String) {
        val idx5 = try {
            callAuthed("get_value_by_xmlnode", JSONObject().put("idx", x("x_MainSSIDIndex_58G_obj")))
                .optString("idx", "5")
        } catch (_: Exception) {
            "5"
        }
        val base = "${x("x_wifi_MultiLinkGroup_obj")}1."
        val urlObj = JSONObject()
            .put("en", base + x("x_wifi_Enable"))
            .put("ssid", base + x("x_wifi_SSID"))
            .put("idx", base + x("x_wifi_SSIDIndex"))
        val valObj = JSONObject()
            .put("en", enable)
            .put("ssid", ssid)
            .put("idx", "1,$idx5")
        if (pwd.isNotEmpty()) {
            urlObj.put("pwd", base + x("x_wifi_PreSharedKey"))
            valObj.put("pwd", pwd)
        }
        callAuthed("set_value_by_xmlnode", JSONObject().put("url", urlObj).put("value", valObj))
    }

    suspend fun setLed(enable: String) {
        callAuthed(
            "set_single_by_xmlnode",
            JSONObject().put("url", x("x_DeviceInfo_obj") + x("x_DeviceInfo_LedSwitch")).put("value", enable)
        )
    }

    suspend fun setFan(mode: String) {
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put("url", JSONObject().put("mode", x("x_FH_MobileNetwork_obj") + x("x_fan_mode")))
                .put("value", JSONObject().put("mode", mode))
        )
    }

    suspend fun fetchTimedReboot(): JSONObject {
        val b = x("x_TimedReboot_obj")
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("enable", b + x("x_TimedReboot_enable"))
                .put("time", b + x("x_TimedReboot_time"))
                .put("repeatDays", b + x("x_TimedReboot_repeatdays"))
        )
        if (raw.optString("repeatDays").isBlank()) {
            raw.put("repeatDays", ALL_WEEK_DAYS)
        }
        return raw
    }

    suspend fun saveTimedReboot(enable: String, time: String, repeatDays: String = ALL_WEEK_DAYS) {
        val b = x("x_TimedReboot_obj")
        val days = repeatDays.ifBlank { ALL_WEEK_DAYS }
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("en", b + x("x_TimedReboot_enable"))
                        .put("tm", b + x("x_TimedReboot_time"))
                        .put("days", b + x("x_TimedReboot_repeatdays"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("en", enable)
                        .put("tm", time)
                        .put("days", days)
                )
        )
    }

    suspend fun rebootNow() {
        callAuthed("do_cmd_web", JSONObject().put("key", "RECORD_MESSAGE_WEB"))
        callAuthed("do_cmd_web", JSONObject().put("key", "REBOOT_WEB"))
    }

    suspend fun startPing(host: String) {
        val p = x("x_PING_obj")
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("Host", p + x("x_PING_host"))
                        .put("Count", p + x("x_PING_count"))
                        .put("Timeout", p + x("x_PING_Timeout"))
                        .put("Size", p + x("x_PING_DataBlockSize"))
                        .put("State", p + x("x_PING_DiagnosticsState"))
                        .put("Owner", p + x("x_PING_FH_Owner"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("Host", host)
                        .put("Count", "4")
                        .put("Timeout", "20")
                        .put("Size", "56")
                        .put("State", "Requested")
                        .put("Owner", "web")
                )
        )
    }

    suspend fun pollPing(): JSONObject {
        val p = x("x_PING_obj")
        val raw = callAuthed(
            "get_value_by_xmlnode",
            JSONObject()
                .put("State", p + x("x_PING_DiagnosticsState"))
                .put("Success", p + x("x_PING_SuccessCount"))
                .put("Failure", p + x("x_PING_FailureCount"))
                .put("Avg", p + x("x_PING_AverageResponseTime"))
                .put("Min", p + x("x_PING_MinimumResponseTime"))
                .put("Max", p + x("x_PING_MaximumResponseTime"))
        )
        val done = raw.optString("State") != "Requested"
        val out = "状态: ${raw.optString("State")}\n成功: ${raw.optString("Success")} / 失败: ${raw.optString("Failure")}\n延迟(ms): 最小 ${raw.optString("Min")} / 平均 ${raw.optString("Avg")} / 最大 ${raw.optString("Max")}"
        return JSONObject().put("done", done).put("output", out)
    }

    suspend fun startTraceroute(host: String) {
        val t = x("x_TRACE_obj")
        callAuthed(
            "set_value_by_xmlnode",
            JSONObject()
                .put(
                    "url",
                    JSONObject()
                        .put("Host", t + x("x_TRACE_host"))
                        .put("Tries", t + x("x_TRACE_NumberOfTries"))
                        .put("Timeout", t + x("x_TRACE_Timeout"))
                        .put("Size", t + x("x_TRACE_DataBlockSize"))
                        .put("MaxHop", t + x("x_TRACE_MaxHopCount"))
                        .put("State", t + x("x_TRACE_DiagnosticsState"))
                        .put("Owner", t + x("x_TRACE_FH_Owner"))
                )
                .put(
                    "value",
                    JSONObject()
                        .put("Host", host)
                        .put("Tries", "3")
                        .put("Timeout", "5000")
                        .put("Size", "60")
                        .put("MaxHop", "30")
                        .put("State", "Requested")
                        .put("Owner", "web")
                )
        )
    }

    suspend fun pollTraceroute(): JSONObject {
        val st = callAuthed(
            "get_value_by_xmlnode",
            JSONObject().put("State", x("x_TRACE_obj") + x("x_TRACE_DiagnosticsState"))
        ).optString("State")
        if (st == "Requested") return JSONObject().put("done", false).put("output", "路由追踪进行中...")
        val res = callAuthed("get_traceroute_result", null)
        val count = res.optInt("resultcount", 0)
        val formatted = if (count > 0) {
            val lines = ArrayList<String>(count)
            for (i in 1..count) {
                val line = res.optString("DiagnosticsResult$i")
                if (line.isNotEmpty()) lines.add(line)
            }
            if (lines.isNotEmpty()) lines.joinToString("\n") else res.toString(2)
        } else {
            res.toString(2)
        }
        return JSONObject().put("done", true).put("output", formatted)
    }

    companion object {
        const val ALL_WEEK_DAYS = "Monday,Tuesday,Wednesday,Thursday,Friday,Saturday,Sunday"
        val DEFAULT_XML_NODES = mapOf(
            "x_DeviceInfo_obj" to "DeviceInfo.",
            "x_DeviceInfo_SerialNumber" to "SerialNumber",
            "x_DeviceInfo_SoftwareVersion" to "SoftwareVersion",
            "x_DeviceInfo_HardwareVersion" to "HardwareVersion",
            "x_DeviceInfo_ModelName" to "ModelName",
            "x_DeviceInfo_LedSwitch" to "X_FH_LedControl.Switch",
            "x_Temperature_obj" to "X_FH_MobileNetwork.Temperature.",
            "x_Modem5GTemperature" to "Modem5GTemperature",
            "x_FH_MobileNetwork_obj" to "X_FH_MobileNetwork.",
            "x_fan_mode" to "FanAutoConfig.mode",
            "x_TrafficStats_obj" to "X_FH_MobileNetwork.TrafficStats.",
            "x_SpeedTxBytes" to "SpeedTxBytes",
            "x_SpeedRxBytes" to "SpeedRxBytes",
            "x_TodayTotalTxBytes" to "TodayTotalTxBytes",
            "x_TodayTotalRxBytes" to "TodayTotalRxBytes",
            "x_TodayTotalBytes" to "TodayTotalBytes",
            "x_MonthTxBytes" to "MonthTxBytes",
            "x_MonthRxBytes" to "MonthRxBytes",
            "x_MonthTotalBytes" to "MonthTotalBytes",
            "x_TodayThresholdSwitch" to "TodayThresholdSwitch",
            "x_MonthThresholdSwitch" to "monthThresholdSwitch",
            "x_TodayThresholdBytes" to "TodayThresholdBytes",
            "x_MonthThresholdBytes" to "MonthThresholdBytes",
            "x_MonthStartDay" to "MonthStartDay",
            "x_Hosts_Host_obj" to "LANDevice.1.Hosts.Host.",
            "x_Host_HostName" to "HostName",
            "x_Host_DevName" to "DevName",
            "x_Host_MacAddress" to "MACAddress",
            "x_Host_IPAddress" to "IPAddress",
            "x_Host_IPv6Address" to "IPv6Address",
            "x_Host_Active" to "Active",
            "x_Host_UpSpeed" to "UpSpeed",
            "x_Host_DownSpeed" to "DownSpeed",
            "x_Host_MaxUSBandwidth" to "MaxUSBandwidth",
            "x_Host_MaxDSBandwidth" to "MaxDSBandwidth",
            "x_Host_InternetAccess" to "InternetAccess",
            "x_Host_ConnectionType" to "ConnectionType",
            "x_Host_OnlineTime" to "OnlineTime",
            "x_Host_Layer2Interface" to "Layer2Interface",
            "x_SIM_1_obj" to "X_FH_MobileNetwork.SIM.1.",
            "x_SIM_1_SIMStatus" to "SIMStatus",
            "x_SIM_1_IMEI" to "IMEI",
            "x_SIM_1_IMSI" to "IMSI",
            "x_SIM_1_ICCID" to "ICCID",
            "x_SIM_1_NetworkMode" to "NetworkMode",
            "x_SIM_1_CarrierName" to "CarrierName",
            "x_SIM_1_RegisterStatus" to "RegisterStatus",
            "x_SIM_1_plmn" to "plmn",
            "x_RadioSignalParameter_obj" to "X_FH_MobileNetwork.RadioSignalParameter.",
            "x_RadioSignal_WorkMode" to "WorkMode",
            "x_RadioSignal_NR_Band" to "NR_Band",
            "x_RadioSignal_NR_PCI" to "NR_PCI",
            "x_RadioSignal_NR_Power" to "NR_Power",
            "x_RadioSignal_NR_CQI" to "NR_CQI",
            "x_RadioSignal_NR_QCI" to "NR_QCI",
            "x_RadioSignal_SSB_RSRP" to "SSB_RSRP",
            "x_RadioSignal_SSB_RSRQ" to "SSB_RSRQ",
            "x_RadioSignal_SSB_SINR" to "SSB_SINR",
            "x_RadioSignal_SSB_RSSI" to "SSB_RSSI",
            "x_RadioSignal_RSRP" to "RSRP",
            "x_RadioSignal_RSRQ" to "RSRQ",
            "x_RadioSignal_SINR" to "SINR",
            "x_RadioSignal_RSSI" to "RSSI",
            "x_RadioSignal_BAND" to "BAND",
            "x_RadioSignal_PCI" to "PCI",
            "x_RadioSignal_NCGI" to "NCGI",
            "x_RadioSignal_ECGI" to "ECGI",
            "x_RadioSignal_TAC" to "TAC",
            "x_RadioSignal_DL_AMBR" to "DL_AMBR",
            "x_RadioSignal_UL_AMBR" to "UL_AMBR",
            "x_SMS_recv_obj" to "InternetGatewayDevice.X_FH_MobileNetwork.SMS_Recv.",
            "x_SMS_recv_isOpened_obj" to "isOpened",
            "x_SMS_send_obj" to "InternetGatewayDevice.X_FH_MobileNetwork.SMS_Send.",
            "x_wifi_SSID_obj" to "WiFi.SSID.",
            "x_wifi_AccessPoint_obj" to "WiFi.AccessPoint.",
            "x_wifi_Radio_obj" to "WiFi.Radio.",
            "x_wifi_Enable" to "Enable",
            "x_wifi_SSID" to "SSID",
            "x_wifi_PreSharedKey" to "Security.PreSharedKey",
            "x_wifi_SSIDAdvertisementEnabled" to "SSIDAdvertisementEnabled",
            "x_wifi_RegulatoryDomain" to "RegulatoryDomain",
            "x_NetworkSettings_obj" to "X_FH_MobileNetwork.NetworkSettings.",
            "x_NetworkSet_NetworkMode" to "NetworkMode",
            "x_NetworkSet_SMSDisable" to "sms_disable"
        )
    }
}
