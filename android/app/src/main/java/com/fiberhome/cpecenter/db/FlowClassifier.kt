package com.fiberhome.cpecenter.db

object FlowClassifier {
    data class Result(
        val appName: String,
        val isProxySuspect: Boolean,
        val kind: String = "normal" // "normal" | "proxy" | "high_port"
    )

    data class IpMeta(
        val ip: String,
        val country: String = "",
        val countryCode: String = "",
        val region: String = "",
        val city: String = "",
        val isp: String = "",
        val org: String = "",
        val asn: String = "",
        val reverse: String = "",
        val updatedAt: Long = 0L
    ) {
        fun summary(): String {
            val locParts = listOf(country, region, city)
                .map { it.trim() }
                .filter { it.isNotBlank() }
                .distinct()
            val loc = locParts.joinToString(" ")
            val asnShort = asn.trim().substringBefore(' ').takeIf { it.startsWith("AS", ignoreCase = true) } ?: ""
            val provider = org.trim().ifBlank { isp.trim() }
            val provWithAsn = when {
                provider.isNotBlank() && asnShort.isNotBlank() -> "$provider ($asnShort)"
                provider.isNotBlank() -> provider
                asnShort.isNotBlank() -> asnShort
                else -> ""
            }
            return listOf(loc, provWithAsn).filter { it.isNotBlank() }.joinToString(" · ")
        }
    }

    private data class CidrRule(val network: Long, val mask: Long, val label: String)

    private val PROXY_PORTS = setOf(
        7890, 7891, 8388, 8443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096,
        51820, 1194, 4500, 1080, 10808, 10809, 9443, 4433
    )

    private val PROXY_KEYWORDS = listOf(
        "airport", "proxy", "v2ray", "trojan", "clash", "ss-", "vmess",
        "vless", "hysteria", "tuic", "vpn", "shadowsocks", "wireguard",
        "sing-box", "subconverter"
    )

    private val DOMAIN_RULES: List<Pair<List<String>, String>> = listOf(
        // Apple broken out specifically for download-heavy iPhone audits
        listOf(
            "mesu.apple.com", "appldnld.apple.com", "swcdn.apple.com",
            "updates.cdn-apple.com", "updates-http.cdn-apple.com",
            "gdmf.apple.com", "mesu-cdn.origin-apple.com.akadns.net"
        ) to "Apple 系统更新 / OTA",
        listOf(
            "icloud-content.com", "icloud.com", "gateway.icloud.com",
            "icloud-content.com.", "icloud.com."
        ) to "Apple iCloud 同步/备份",
        listOf("mzstatic.com", "itunes.apple.com", "apps.apple.com", "iosapps.itunes.apple.com") to "Apple App Store",
        listOf(
            "cdn-apple.com", "aaplimg.com", "apple.com",
            "apple-dns.cn", "apple-dns.net", "apple-relay",
            ".apple.com.", "-apple.com."
        ) to "Apple 系统服务",

        // Social / Messaging / Video / Cloud Drives / Utilities
        listOf("weixin", "wechat", "wx.qq.com", "qpic.cn", "qlogo.cn") to "微信",
        listOf("v.qq.com", "video.qq.com") to "腾讯视频",
        listOf("qq.com", "gtimg.com", "gtimg.cn", "myqcloud.com", "tencent.com") to "QQ / 腾讯系",
        listOf("douyinvod", "douyin", "iesdouyin", "bytedance", "byteimg", "bytetos", "zjcdn", "snssdk", "toutiao", "amemv", "pstatp") to "抖音 / 字节跳动",
        listOf("bilivideo", "bilibili", "hdslb", "biliapi", "acgvideo", "bilicdn", "biliimg") to "哔哩哔哩",
        listOf("xiaohongshu", "xhscdn") to "小红书",
        listOf("kuaishou", "kwimgs", "gifshow", "yximgs") to "快手",
        listOf("weibo", "sinaimg", "sinajs") to "微博",
        listOf("aliyundrive", "alipan") to "阿里云盘",
        listOf("quark.cn") to "夸克网盘/浏览器",
        listOf("youku") to "优酷视频",
        listOf("taobao", "tmall", "alicdn", "alipay", "alibaba") to "淘宝 / 阿里系",
        listOf("baidupcs", "pan.baidu.com") to "百度网盘",
        listOf("baidu.com", "bdstatic", "bcebos", "shifen.com") to "百度系",
        listOf("iqiyi", "qy.net", "71.am") to "爱奇艺",
        listOf("music.163.com", "music.126.net", "netease", "163.com") to "网易云 / 网易",
        listOf("jd.com", "360buyimg") to "京东",
        listOf("pinduoduo", "yangkeduo", "pddpic") to "拼多多",
        listOf("meituan", "dpfile") to "美团",
        listOf("zhihu", "zhimg") to "知乎",
        listOf("xunlei", "sandai", "onethingpcs", "xycdn", "pcdn") to "迅雷 / PCDN",
        listOf("landrop.app") to "LANDrop 局域网传输",
        listOf("alidns.com", "doh.pub", "dns.google", "cloudflare-dns.com", "dns.quad9.net") to "加密 DNS (DoH/DoT)",

        // International Services
        listOf("googlevideo", "youtube", "ytimg") to "YouTube",
        listOf("googleapis", "google.com", "gstatic", "gvt1.com", "gvt2.com") to "Google 服务",
        listOf("githubusercontent", "github.com", "githubassets") to "GitHub",
        listOf("steamcontent", "steampowered", "steamstatic", "steamcommunity", "steamserver.net") to "Steam",
        listOf("nflxvideo", "netflix") to "Netflix",
        listOf("telegram", "t.me") to "Telegram",
        listOf("twimg", "twitter", "x.com") to "X / Twitter",
        listOf("cdninstagram", "instagram", "fbcdn", "facebook") to "Meta / Instagram",
        listOf("tiktokcdn", "tiktok") to "TikTok",
        listOf("onedrive", "windowsupdate", "microsoft", "office.com", "live.com", "msedge", "azure") to "Microsoft / OneDrive",

        // Generic CDNs (kept AFTER specific apps so app-branded CNAMEs win first)
        listOf("ks-cdn.com", "ksyuncdn.com", "ksyungslb.com") to "金山云 CDN",
        listOf("wscdns.com", "wscloudcdn.com", "ourdvs.com", "lxdns.com") to "网宿 CDN",
        listOf("fastly.net", "fastly-edge.com") to "Fastly CDN",
        listOf("cloudflare") to "Cloudflare",
        listOf("amazonaws") to "AWS",
        listOf("akamai") to "Akamai CDN"
    )

    private val CIDR_RULES: List<CidrRule> = listOf(
        cidr("17.0.0.0/8", "Apple 服务 (IP 直连)"),
        cidr("223.5.5.5/32", "阿里加密 DNS (DoH/DoT)"),
        cidr("223.6.6.6/32", "阿里加密 DNS (DoH/DoT)"),
        cidr("119.29.29.29/32", "腾讯加密 DNS (DoH/DoT)"),
        cidr("1.12.12.12/32", "腾讯加密 DNS (DoH/DoT)"),
        cidr("120.53.53.53/32", "腾讯加密 DNS (DoH/DoT)"),
        cidr("114.114.114.114/32", "114 DNS"),
        cidr("114.114.115.115/32", "114 DNS"),
        cidr("1.1.1.1/32", "Cloudflare (CDN/代理常用)"),
        cidr("1.0.0.1/32", "Cloudflare (CDN/代理常用)"),
        cidr("104.16.0.0/12", "Cloudflare (CDN/代理常用)"),
        cidr("172.64.0.0/13", "Cloudflare (CDN/代理常用)"),
        cidr("162.158.0.0/15", "Cloudflare (CDN/代理常用)"),
        cidr("188.114.96.0/20", "Cloudflare (CDN/代理常用)"),
        cidr("8.8.8.8/32", "Google 服务 (IP 直连)"),
        cidr("8.8.4.4/32", "Google 服务 (IP 直连)"),
        cidr("142.250.0.0/15", "Google 服务 (IP 直连)"),
        cidr("172.217.0.0/16", "Google 服务 (IP 直连)"),
        cidr("216.58.192.0/19", "Google 服务 (IP 直连)"),
        cidr("149.154.160.0/20", "Telegram (IP 直连)"),
        cidr("91.108.4.0/22", "Telegram (IP 直连)"),
        cidr("91.108.8.0/22", "Telegram (IP 直连)"),
        cidr("91.108.12.0/22", "Telegram (IP 直连)"),
        cidr("91.108.16.0/22", "Telegram (IP 直连)"),
        cidr("91.108.56.0/22", "Telegram (IP 直连)"),
        cidr("140.82.112.0/20", "GitHub (IP 直连)"),
        cidr("103.28.54.0/24", "Steam (IP 直连)"),
        cidr("155.133.224.0/19", "Steam (IP 直连)"),
        cidr("162.254.192.0/21", "Steam (IP 直连)")
    )

    private val ORG_RULES: List<Pair<List<String>, String>> = listOf(
        listOf("apple") to "Apple 服务 (IP 归属)",
        listOf("tencent", "腾讯") to "腾讯系 (IP 归属)",
        listOf("alibaba", "aliyun", "阿里") to "阿里系 (IP 归属)",
        listOf("bytedance", "douyin", "字节") to "抖音 / 字节跳动 (IP 归属)",
        listOf("bilibili", "哔哩哔哩") to "哔哩哔哩 (IP 归属)",
        listOf("baidu", "百度") to "百度系 (IP 归属)",
        listOf("kingsoft", "ksyun", "金山") to "金山云 CDN (IP 归属)",
        listOf("wangsu", "chinanetcenter", "网宿") to "网宿 CDN (IP 归属)",
        listOf("cloudflare") to "Cloudflare (IP 归属)",
        listOf("google") to "Google 服务 (IP 归属)",
        listOf("amazon", "amazon web services") to "AWS (IP 归属)",
        listOf("microsoft", "azure") to "Microsoft (IP 归属)",
        listOf("fastly") to "Fastly CDN (IP 归属)",
        listOf("akamai") to "Akamai CDN (IP 归属)",
        listOf("valve", "steam") to "Steam (IP 归属)",
        listOf("telegram") to "Telegram (IP 归属)",
        listOf("huawei", "华为") to "华为云 (IP 归属)",
        listOf("netease", "网易") to "网易系 (IP 归属)",
        listOf("jd.com", "jingdong", "京东") to "京东 (IP 归属)"
    )

    private val VPS_KEYWORDS = listOf(
        "vultr", "choopa", "digitalocean", "linode", "hetzner", "ovh", "dmit",
        "it7", "bandwagon", "leaseweb", "contabo", "racknerd", "misaka", "xtom",
        "clawcloud", "oracle", "zenlayer", "gcore", "m247", "datacamp", "cdn77"
    )

    private fun ipv4ToLong(ip: String): Long? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        var res = 0L
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            res = (res shl 8) or v.toLong()
        }
        return res
    }

    private fun cidr(spec: String, label: String): CidrRule {
        val (ipStr, bitsStr) = spec.split('/')
        val bits = bitsStr.toInt()
        val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
        val net = (ipv4ToLong(ipStr) ?: 0L) and mask
        return CidrRule(net, mask, label)
    }

    fun isPublicIp(ip: String): Boolean {
        val s = ip.trim().lowercase()
        if (s.isBlank()) return false
        if (s.contains(':')) {
            return !(s.startsWith("fe80:") || s.startsWith("fc") || s.startsWith("fd") ||
                s.startsWith("ff") || s == "::1" || s == "0000:0000:0000:0000:0000:0000:0000:0001" ||
                s == "0000:0000:0000:0000:0000:0000:0000:0000")
        }
        val parts = s.split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        if (a == 10 || a == 127 || a == 0 || a >= 224) return false
        if (a == 192 && b == 168) return false
        if (a == 172 && b in 16..31) return false
        if (a == 169 && b == 254) return false
        if (a == 100 && b in 64..127) return false
        return true
    }

    fun classifyByCidr(ip: String): String? {
        val v = ipv4ToLong(ip.trim()) ?: return null
        for (r in CIDR_RULES) {
            if ((v and r.mask) == r.network) return r.label
        }
        return null
    }

    private fun matchesRule(domain: String, needle: String): Boolean {
        return when {
            needle.startsWith('.') || needle.startsWith('-') || needle.endsWith('.') -> domain.contains(needle)
            needle.contains('.') -> domain == needle || domain.endsWith(".$needle")
            else -> domain.contains(needle)
        }
    }

    fun classifyByIpMeta(meta: IpMeta): Pair<String, Boolean>? {
        val rev = meta.reverse.trim().lowercase()
        if (rev.isNotEmpty()) {
            for ((needles, label) in DOMAIN_RULES) {
                if (needles.any { matchesRule(rev, it) }) {
                    return label to false
                }
            }
        }
        val hay = "${meta.org} ${meta.isp} ${meta.asn}".lowercase()
        if (hay.isNotBlank()) {
            for ((needles, label) in ORG_RULES) {
                if (needles.any { hay.contains(it) }) {
                    return label to false
                }
            }
            if (VPS_KEYWORDS.any { hay.contains(it) }) {
                val loc = meta.country.ifBlank { meta.countryCode.ifBlank { "未知地区" } }
                return "海外 VPS/节点 ($loc)" to true
            }
        }
        return null
    }

    fun classify(domain: String, dstIp: String, dstPort: Int, proto: String, ipMeta: IpMeta? = null): Result {
        val d = domain.trim().lowercase()
        val domainHasProxyWord = d.isNotEmpty() && PROXY_KEYWORDS.any { d.contains(it) }
        val isProxyPort = dstPort in PROXY_PORTS
        val isStdPort = dstPort == 80 || dstPort == 443 || dstPort == 53 || dstPort == 123

        if (d.isNotEmpty()) {
            for ((needles, label) in DOMAIN_RULES) {
                if (needles.any { matchesRule(d, it) }) {
                    return Result(label, isProxyPort, if (isProxyPort) "proxy" else "normal")
                }
            }
            if (domainHasProxyWord || isProxyPort) {
                return Result("代理/VPN 隧道", true, "proxy")
            }
            val parts = d.split('.').filter { it.isNotBlank() }
            val rootDom = if (parts.size >= 2) parts.takeLast(2).joinToString(".") else d
            return Result(rootDom, false, "normal")
        }

        // No domain from DNS: try offline CIDR first, then cached IP WHOIS/ASN/PTR
        val cidrLabel = classifyByCidr(dstIp)
        if (cidrLabel != null) {
            return Result(cidrLabel, isProxyPort, if (isProxyPort) "proxy" else "normal")
        }

        if (ipMeta != null) {
            val metaMatch = classifyByIpMeta(ipMeta)
            if (metaMatch != null) {
                val (label, isVps) = metaMatch
                if (isVps || isProxyPort) return Result(label, true, "proxy")
                return if (isStdPort) Result(label, false, "normal")
                else Result(label, false, "high_port")
            }
        }

        if (isProxyPort) return Result("代理/VPN 隧道", true, "proxy")

        if (!isStdPort) {
            return if (ipMeta != null && ipMeta.countryCode.isNotBlank() && ipMeta.countryCode != "CN") {
                Result("海外高端口直连 (疑似代理)", true, "proxy")
            } else {
                Result("高端口直连 (代理/P2P/PCDN)", true, "high_port")
            }
        }

        val appName = when (dstPort) {
            443 -> "未解析 HTTPS/QUIC IP"
            80 -> "未解析 HTTP IP"
            else -> "直连 IP (:$dstPort)"
        }
        return Result(appName, false, "normal")
    }
}
