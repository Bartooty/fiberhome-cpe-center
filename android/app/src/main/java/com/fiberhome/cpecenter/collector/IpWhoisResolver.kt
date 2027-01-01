package com.fiberhome.cpecenter.collector

import com.fiberhome.cpecenter.db.FlowClassifier
import com.fiberhome.cpecenter.db.TrafficDatabase
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class IpWhoisResolver {
    private val http = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .writeTimeout(6, TimeUnit.SECONDS)
        .build()

    private val inFlight = ConcurrentHashMap.newKeySet<String>()
    private val lastBatchMs = AtomicLong(0L)
    private val cacheTtlMs = 7L * 86_400_000L
    private val minIntervalMs = 4_500L

    fun enqueueBackground(ips: List<String>, db: TrafficDatabase, scope: CoroutineScope) {
        val candidates = filterCandidates(ips, db, 20)
        if (candidates.isEmpty()) return
        val now = System.currentTimeMillis()
        val prev = lastBatchMs.get()
        if (prev > 0L && now - prev < minIntervalMs) return
        val reserved = ArrayList<String>()
        for (ip in candidates) {
            if (inFlight.add(ip)) reserved.add(ip)
        }
        if (reserved.isEmpty()) return
        scope.launch(Dispatchers.IO) {
            try {
                resolveReserved(reserved, db, respectCooldown = true)
            } catch (_: Exception) {
            } finally {
                for (ip in reserved) inFlight.remove(ip)
            }
        }
    }

    suspend fun resolveBatch(ips: List<String>, db: TrafficDatabase): Int {
        val candidates = filterCandidates(ips, db, 80)
        if (candidates.isEmpty()) return 0
        val reserved = ArrayList<String>()
        for (ip in candidates) {
            if (inFlight.add(ip)) reserved.add(ip)
        }
        if (reserved.isEmpty()) {
            // All candidates are currently being fetched by an in-flight background batch — wait briefly
            var tries = 0
            while (tries < 4 && candidates.any { it in inFlight }) {
                delay(800)
                tries++
            }
            val refreshed = db.getIpMetaMap(candidates)
            return candidates.count { ip ->
                val m = refreshed[ip]
                m != null && (m.country.isNotBlank() || m.org.isNotBlank() || m.isp.isNotBlank() || m.reverse.isNotBlank())
            }
        }
        return try {
            val prev = lastBatchMs.get()
            if (prev > 0L) {
                val waitMs = minIntervalMs - (System.currentTimeMillis() - prev)
                if (waitMs > 0L) delay(waitMs)
            }
            withContext(Dispatchers.IO) {
                resolveReserved(reserved, db, respectCooldown = false)
            }
        } catch (_: Exception) {
            0
        } finally {
            for (ip in reserved) inFlight.remove(ip)
        }
    }

    private fun filterCandidates(ips: List<String>, db: TrafficDatabase, limit: Int): List<String> {
        val clean = ips.map { it.trim().lowercase() }
            .filter { FlowClassifier.isPublicIp(it) && FlowClassifier.classifyByCidr(it) == null }
            .distinct()
            .take(limit * 2)
        if (clean.isEmpty()) return emptyList()
        val existing = db.getIpMetaMap(clean)
        val cutoff = System.currentTimeMillis() - cacheTtlMs
        return clean.filter { ip ->
            val m = existing[ip]
            m == null || m.updatedAt < cutoff
        }.take(limit)
    }

    private fun resolveReserved(ips: List<String>, db: TrafficDatabase, respectCooldown: Boolean): Int {
        if (ips.isEmpty()) return 0
        val now = System.currentTimeMillis()
        val prev = lastBatchMs.get()
        if (respectCooldown && prev > 0L && now - prev < minIntervalMs) {
            return 0
        }
        lastBatchMs.set(now)

        val batch = ips.take(80)
        val payload = JSONArray()
        for (ip in batch) {
            payload.put(JSONObject().put("query", ip))
        }
        val req = Request.Builder()
            .url("http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp,org,as,reverse")
            .post(payload.toString().toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()

        val resolved = ArrayList<FlowClassifier.IpMeta>()
        var successCount = 0
        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return 0
            val bodyStr = resp.body?.string().orEmpty()
            if (bodyStr.isBlank()) return 0
            val arr = JSONArray(bodyStr)
            val ts = System.currentTimeMillis()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                // Index-map back to exact requested key so uncompressed IPv6 matches SQLite dst_ip
                val reqIp = batch.getOrNull(i) ?: o.optString("query").trim().lowercase()
                if (reqIp.isBlank()) continue
                if (o.optString("status") != "success") {
                    resolved.add(FlowClassifier.IpMeta(ip = reqIp, updatedAt = ts))
                    continue
                }
                successCount++
                resolved.add(
                    FlowClassifier.IpMeta(
                        ip = reqIp,
                        country = o.optString("country"),
                        countryCode = o.optString("countryCode"),
                        region = o.optString("regionName"),
                        city = o.optString("city"),
                        isp = o.optString("isp"),
                        org = o.optString("org"),
                        asn = o.optString("as"),
                        reverse = o.optString("reverse"),
                        updatedAt = ts
                    )
                )
            }
        }
        if (resolved.isNotEmpty()) {
            db.upsertIpMetaBatch(resolved)
        }
        return successCount
    }
}
