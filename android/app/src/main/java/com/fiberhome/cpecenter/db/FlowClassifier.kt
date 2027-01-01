package com.fiberhome.cpecenter.db

object FlowClassifier {
    data class Result(val appName: String, val isProxySuspect: Boolean)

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
        listOf("mesu.apple.com", "appldnld.apple.com", "swcdn.apple.com", "updates.cdn-apple.com", "updates-http.cdn-apple.com", "gdmf.apple.com") to "Apple 系统更新 / OTA",
        listOf("icloud-content.com", "icloud.com", "gateway.icloud.com") to "Apple iCloud 同步/备份",
        listOf("mzstatic.com", "itunes.apple.com", "apps.apple.com", "iosapps.itunes.apple.com") to "Apple App Store",
        listOf("cdn-apple.com", "aaplimg.com", "apple.com") to "Apple 系统服务",

        // Social / Messaging / Video / Cloud Drives
        listOf("weixin", "wechat", "wx.qq.com", "qpic.cn", "qlogo.cn") to "微信",
        listOf("v.qq.com", "video.qq.com") to "腾讯视频",
        listOf("qq.com", "gtimg.com", "gtimg.cn", "myqcloud.com", "tencent.com") to "QQ / 腾讯系",
        listOf("douyinvod", "douyin", "iesdouyin", "bytedance", "byteimg", "bytetos", "zjcdn", "snssdk", "toutiao", "amemv", "pstatp") to "抖音 / 字节跳动",
        listOf("bilivideo", "bilibili", "hdslb", "biliapi", "acgvideo") to "哔哩哔哩",
        listOf("xiaohongshu", "xhscdn") to "小红书",
        listOf("kuaishou", "kwimgs", "gifshow", "yximgs") to "快手",
        listOf("weibo", "sinaimg", "sinajs") to "微博",
        listOf("aliyundrive", "alipan") to "阿里云盘",
        listOf("quark.cn") to "夸克网盘/浏览器",
        listOf("youku") to "优酷视频",
        listOf("taobao", "tmall", "alicdn", "alipay", "alibaba") to "淘宝 / 阿里系",
        listOf("baidupcs", "pan.baidu.com") to "百度网盘",
        listOf("baidu.com", "bdstatic", "bcebos") to "百度系",
        listOf("iqiyi", "qy.net", "71.am") to "爱奇艺",
        listOf("music.163.com", "music.126.net", "netease", "163.com") to "网易云 / 网易",
        listOf("jd.com", "360buyimg") to "京东",
        listOf("pinduoduo", "yangkeduo", "pddpic") to "拼多多",
        listOf("meituan", "dpfile") to "美团",
        listOf("zhihu", "zhimg") to "知乎",
        listOf("xunlei", "sandai", "onethingpcs", "xycdn", "pcdn") to "迅雷 / PCDN",

        // International Services
        listOf("googlevideo", "youtube", "ytimg") to "YouTube",
        listOf("googleapis", "google.com", "gstatic", "gvt1.com", "gvt2.com") to "Google 服务",
        listOf("githubusercontent", "github.com", "githubassets") to "GitHub",
        listOf("steamcontent", "steampowered", "steamstatic", "steamcommunity") to "Steam",
        listOf("nflxvideo", "netflix") to "Netflix",
        listOf("telegram", "t.me") to "Telegram",
        listOf("twimg", "twitter", "x.com") to "X / Twitter",
        listOf("cdninstagram", "instagram", "fbcdn", "facebook") to "Meta / Instagram",
        listOf("tiktokcdn", "tiktok") to "TikTok",
        listOf("onedrive", "windowsupdate", "microsoft", "office.com", "live.com", "msedge", "azure") to "Microsoft / OneDrive",
        listOf("cloudflare") to "Cloudflare",
        listOf("amazonaws") to "AWS",
        listOf("akamai") to "Akamai CDN"
    )

    private fun matchesRule(domain: String, needle: String): Boolean {
        return if (needle.contains('.')) {
            domain == needle || domain.endsWith(".$needle")
        } else {
            domain.contains(needle)
        }
    }

    fun classify(domain: String, dstIp: String, dstPort: Int, proto: String): Result {
        val d = domain.trim().lowercase()
        val domainHasProxyWord = d.isNotEmpty() && PROXY_KEYWORDS.any { d.contains(it) }
        val isProxyPort = dstPort in PROXY_PORTS
        val isUnknownNonStandard = d.isEmpty() && dstPort != 80 && dstPort != 443 && dstPort != 53 && dstPort != 123
        val isProxySuspect = domainHasProxyWord || isProxyPort || isUnknownNonStandard

        if (d.isNotEmpty()) {
            for ((needles, label) in DOMAIN_RULES) {
                if (needles.any { matchesRule(d, it) }) {
                    return Result(label, isProxyPort)
                }
            }
        }

        val appName = when {
            isProxySuspect -> "代理/VPN 或直连隧道"
            d.isNotEmpty() -> {
                val parts = d.split('.').filter { it.isNotBlank() }
                if (parts.size >= 2) parts.takeLast(2).joinToString(".") else d
            }
            dstPort == 443 -> "未解析 HTTPS/QUIC IP"
            dstPort == 80 -> "未解析 HTTP IP"
            else -> "直连 IP (:$dstPort)"
        }
        return Result(appName, isProxySuspect)
    }
}
