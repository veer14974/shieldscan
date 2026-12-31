package app.shieldscan.links

import java.net.IDN
import java.net.URLDecoder

enum class Risk { NONE, SUSPICIOUS, DANGEROUS }

/** What is known about one link. [reasons] are in plain language, most important first. */
data class LinkReport(val url: String, val host: String, val risk: Risk, val reasons: List<String>)

/**
 * Judges links on the phone, without contacting them. Known phishing sites come from the threat databases;
 * the rest looks for the tricks phishing uses. Free of Android types, so it can be unit tested.
 * Links are written by attackers: nothing here may throw, whatever they contain.
 */
object LinkCheck {
    private class Brand(val name: String, val key: String, val common: Boolean, val sites: List<String>)
    /** [common] names are also ordinary words, so on their own they prove nothing. */
    private fun b(name: String, key: String, vararg sites: String, common: Boolean = false) = Brand(name, key, common, sites.toList())
    private val BRANDS = listOf(
        b("Google", "google", "google.com", "goo.gl", "g.co", "googleusercontent.com", "googleapis.com", "withgoogle.com", "googleblog.com", "googlevideo.com", "googlesyndication.com", "googletagmanager.com", "google-analytics.com", "googleadservices.com", "googlesource.com", "googlemail.com", "googletagservices.com", "googleusercontent.cn", "googleapis.cn", "googlezip.net"),
        b("Gmail", "gmail", "gmail.com"), b("YouTube", "youtube", "youtube.com", "youtu.be", "youtube-nocookie.com", "youtubekids.com"),
        b("PayPal", "paypal", "paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"),
        b("Amazon", "amazon", "amazon.com", "amzn.to", "amzn.in", "amazonaws.com", "amazon.jobs", "amazon-adsystem.com", "media-amazon.com", "ssl-images-amazon.com", "amazonpay.in", "amazontrust.com", "amazonses.com", "amazonvideo.com", common = true),
        b("Apple", "apple", "apple.com", "apple.co", "apple-cloudkit.com", "cdn-apple.com", "apple-dns.net", common = true), b("iCloud", "icloud", "icloud.com", "icloud-content.com"),
        b("Microsoft", "microsoft", "microsoft.com", "aka.ms", "microsoftonline.com", "microsoftstore.com", "microsoft365.com"), b("Outlook", "outlook", "outlook.com", common = true), b("Office 365", "office365", "office365.com"),
        b("Netflix", "netflix", "netflix.com", "netflix.net", "netflixstudios.com"), b("Spotify", "spotify", "spotify.com", "spotifycdn.com"), b("Steam", "steamcommunity", "steamcommunity.com"),
        b("Facebook", "facebook", "facebook.com", "fb.com", "fb.me", "facebook.net", "facebookmail.com", "facebook-hardware.com"), b("Instagram", "instagram", "instagram.com", "cdninstagram.com"),
        b("WhatsApp", "whatsapp", "whatsapp.com", "wa.me", "whatsapp.net"), b("Telegram", "telegram", "telegram.org", "telegram.me", "t.me", "telegram-cdn.org"), b("LinkedIn", "linkedin", "linkedin.com", "lnkd.in"), b("Snapchat", "snapchat", "snapchat.com"), b("TikTok", "tiktok", "tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokv.com", "tiktokv.us", "tiktokw.us", "tiktokw.com"),
        b("Coinbase", "coinbase", "coinbase.com"), b("Binance", "binance", "binance.com", "binance.org", "binance.us"), b("MetaMask", "metamask", "metamask.io"), b("Trust Wallet", "trustwallet", "trustwallet.com"),
        b("DHL", "dhl", "dhl.com"), b("FedEx", "fedex", "fedex.com"), b("USPS", "usps", "usps.com"), b("Royal Mail", "royalmail", "royalmail.com"), b("Blue Dart", "bluedart", "bluedart.com"), b("India Post", "indiapost", "indiapost.gov.in"),
        b("Chase", "chase", "chase.com", common = true), b("Wells Fargo", "wellsfargo", "wellsfargo.com"), b("Bank of America", "bankofamerica", "bankofamerica.com"), b("HSBC", "hsbc", "hsbc.com"), b("Barclays", "barclays", "barclays.com"), b("Revolut", "revolut", "revolut.com"),
        b("SBI", "sbi", "sbi.co.in", "onlinesbi.com", "onlinesbi.sbi", "sbicard.com", "sbiyono.sbi", "bank.sbi", "sbi.bank.in"), b("SBI", "onlinesbi", "onlinesbi.com", "onlinesbi.sbi"), b("SBI YONO", "yonosbi", "yonobusiness.sbi"),
        b("HDFC Bank", "hdfc", "hdfcbank.com", "hdfcbk.io", "hdfc.com", "hdfclife.com", "hdfcergo.com", "hdfcfund.com", "hdfcsec.com", "hdfc.bank.in"), b("HDFC Bank", "hdfcbank", "hdfcbank.com"),
        b("ICICI Bank", "icici", "icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com", "icici.bank.in"), b("ICICI Bank", "icicibank", "icicibank.com"),
        b("Axis Bank", "axisbank", "axisbank.com", "axbk.io", "axis.bank.in"), b("Kotak", "kotak", "kotak.com", "kotak.bank.in", "kotaksecurities.com"), b("PNB", "pnb", "pnbindia.in", "pnb.bank.in", "pnbhousing.com", "pnbmetlife.com"),
        b("Paytm", "paytm", "paytm.com", "paytm.me", "paytmbank.com", "paytm.in", "paytmmoney.com"), b("PhonePe", "phonepe", "phonepe.com"), b("BHIM UPI", "bhim", "bhimupi.org.in"),
        b("Aadhaar", "aadhaar", "uidai.gov.in"), b("Aadhaar", "aadhar", "uidai.gov.in"), b("UIDAI", "uidai", "uidai.gov.in"), b("Income Tax Department", "incometax", "incometax.gov.in", "incometaxindia.gov.in"), b("IRCTC", "irctc", "irctc.co.in", "irctctourism.com"), b("FASTag", "fastag", "fastag.org"),
        b("Flipkart", "flipkart", "flipkart.com", "fkrt.it", "flixcart.com"), b("Airtel", "airtel", "airtel.in", "airtel.com"), b("Samsung", "samsung", "samsung.com", "samsungcloud.com", "samsungapps.com", "samsungknox.com", "samsungdm.com", "samsungcloudsolution.com", "samsungcloudsolution.net", "samsungads.com", "samsungosp.com", "samsunghealth.com", "samsungelectronics.com"),
    )
    /** Delivery and ad networks whose addresses contain the names of their customers. */
    private val NETWORKS = listOf("doubleclick.net", "fastly.net", "akamaiedge.net", "akamai.net", "akamaized.net", "akadns.net", "edgekey.net", "edgesuite.net")
    private val OFFICIAL = BRANDS.flatMap { it.sites }.toSet() + NETWORKS
    private val SHORT = setOf("bit.ly", "tinyurl.com", "t.co", "is.gd", "v.gd", "cutt.ly", "rb.gy", "ow.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "s.id", "t.ly", "bl.ink", "buff.ly", "short.gy", "shorturl.gg", "urlz.fr", "qr.ae", "linktr.ee")
    private val FREE_HOSTS = listOf("web.app", "firebaseapp.com", "weebly.com", "weeblysite.com", "wixsite.com", "blogspot.com", "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "r2.dev", "glitch.me", "herokuapp.com", "000webhostapp.com", "surge.sh", "godaddysites.com", "square.site", "webflow.io", "framer.app", "myshopify.com", "onrender.com", "repl.co", "duckdns.org", "wordpress.com", "sites.google.com", "forms.gle", "webcindario.com")
    private val TUNNELS = listOf("ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "serveo.net", "localhost.run", "lhr.life")
    private val RISKY_TLD = setOf("tk", "ml", "ga", "cf", "gq", "top", "xyz", "icu", "cyou", "cfd", "sbs", "buzz", "click", "link", "rest", "quest", "bond", "monster", "live", "vip", "win", "loan", "men", "work", "support", "help", "zip", "mov", "country", "kim", "ru", "su", "cc", "ws", "pw", "shop", "online", "site", "store", "fun", "space", "website", "lol", "info")
    private val OTHER_TLD = setOf("com", "net", "org", "edu", "gov", "mil", "int", "app", "dev", "io", "co", "me", "ai", "biz", "in", "uk", "us", "ca", "au", "nz", "de", "fr", "it", "es", "pt", "nl", "be", "ch", "at", "se", "no", "dk", "fi", "pl", "cz", "ro", "gr", "tr", "ua", "br", "mx", "ar", "cl", "pe", "jp", "kr", "cn", "hk", "tw", "sg", "my", "id", "th", "vn", "ph", "pk", "bd", "lk", "np", "ae", "sa", "il", "za", "ng", "ke", "eg", "ie", "ly", "gl", "gd", "gg", "gy", "sh", "to", "tv", "eu", "asia", "tech", "cloud", "page", "bank", "sbi", "pro", "mobi", "news", "blog", "ee", "be", "ms")
    private val SECOND = setOf("co", "com", "net", "org", "gov", "ac", "edu", "gob", "gouv", "nic", "ne", "or", "go", "bank")
    private val BAIT = listOf("login", "logon", "signin", "verify", "verification", "kyc", "secure", "security", "account", "update", "unlock", "wallet", "bonus", "gift", "claim", "refund", "reward", "suspend", "blocked", "confirm", "password", "netbanking", "banking", "support", "helpdesk", "recover", "billing", "invoice", "payment", "delivery", "parcel", "customs", "lottery", "prize", "free", "offer", "airdrop")

    private val URGENT = Regex("(?i)\\b(urgent|immediately|within \\d+ ?(hours?|hrs?|minutes?)|last (chance|warning|notice)|final (notice|warning)|suspend(ed)?|deactivat\\w+|block(ed)?|expir(es?|ed|ing)|disconnect(ed)?|locked|unusual (activity|sign)|unauthori[sz]ed|legal action|arrest)\\b")
    private val SECRET = Regex("(?i)\\b(kyc|otp|pin|cvv|password|pan card|aadh?aar|verify your|confirm your|update your|re-?activate|card details|bank details|account details|log ?in|sign ?in)\\b")
    private val MONEY = Regex("(?i)\\b(won|winner|prize|lottery|gift ?card|cash ?back|reward|refund|free (gift|recharge|iphone|money)|claim|bonus|earn (money|daily|rs|\\$)|work from home|part[- ]time job|double your|crypto|airdrop|unpaid|toll|customs (fee|duty)|redelivery|parcel|loan approved)\\b")

    /** The links in [text], at most [max]. Addresses without "http" count if they end like a real one. */
    fun find(text: String, max: Int = 10): List<String> = text.take(20_000).splitToSequence(' ', '\n', '\t', '\r', '\u00a0', '\u200b', '<', '>', '"', '“', '”').flatMap { w ->
        val i = w.indexOf("://")
        val from = if (i < 0) -1 else if (w.regionMatches(i - 5, "https", 0, 5, true)) i - 5 else if (w.regionMatches(i - 4, "http", 0, 4, true)) i - 4 else -1
        if (from >= 0) sequenceOf(w.substring(from)) else w.splitToSequence(',', ';', '|', '(', ')').map { p -> // "Link:site.com", but not "site.com:8080"
            p.substringAfter(':').let { if (':' in p && it.firstOrNull()?.isDigit() == false) it else p } }.filter(::bare)
    }.map { it.trim('.', ',', ';', ':', '!', '?', '(', ')', '[', ']', '{', '}', '\'', '’', '*', '_', '…') }.filter { host(it) != null }.distinct().take(max).toList()

    private fun bare(w: String): Boolean {
        val h = authority(w).trim('.', '\'', '*', '_', '[', '{').substringBefore(':')
        if ('.' !in h || h.length > 253 || !h.split('.').all { l -> l.length in 1..63 && l.all { it.isLetterOrDigit() || it == '-' } }) return false
        return h.substringAfterLast('.').lowercase().let { it in OTHER_TLD || it in RISKY_TLD || it.startsWith("xn--") }
    }

    /** The part between "//" and the next "/", as browsers read it. */
    private fun authority(url: String) = url.trim().replace('\\', '/').let { if ("://" in it.take(12)) it.substringAfter("://").trimStart('/') else it }.takeWhile { it != '/' && it != '?' && it != '#' }

    /** The real host of [url] in lower-case ASCII, or null if there is none. */
    fun host(url: String): String? {
        val h = authority(url).substringAfterLast('@').let { if (it.startsWith("[")) it.drop(1).substringBefore(']') else it.substringBefore(':') }
        val plain = runCatching { URLDecoder.decode(h.replace("+", "%2B"), "UTF-8") }.getOrDefault(h).replace('。', '.').trim('.').lowercase()
        if (plain.isEmpty() || plain.length > 253 || plain.any { it.isWhitespace() }) return null
        return runCatching { IDN.toASCII(plain, IDN.ALLOW_UNASSIGNED).lowercase() }.getOrDefault(plain).ifEmpty { null }
    }

    /** "a.b.co.in" gives "b.co.in". */
    internal fun site(host: String): String = host.split('.').let { p ->
        val n = if (p.size >= 3 && p.last().length == 2 && p[p.size - 2] in SECOND) 3 else 2
        p.takeLast(n).joinToString(".")
    }
    private fun under(host: String, site: String) = host == site || host.endsWith(".$site")

    private fun official(host: String): Boolean {
        val s = site(host)
        if (s in OFFICIAL || OFFICIAL.any { under(host, it) }) return true
        // National shops and offices, such as amazon.de or google.co.in.
        val label = s.substringBefore('.'); val end = s.substringAfter('.')
        return BRANDS.any { it.key == label } && end !in RISKY_TLD && end.substringAfterLast('.').length == 2 && (end.length == 2 || end.substringBefore('.') in setOf("co", "com"))
    }

    private val LOOKALIKE = mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '8' to 'b', 'а' to 'a', 'е' to 'e', 'о' to 'o', 'р' to 'p', 'с' to 'c', 'у' to 'y', 'х' to 'x', 'і' to 'i', 'ѕ' to 's', 'ј' to 'j', 'ԁ' to 'd', 'ӏ' to 'l', 'һ' to 'h', 'ո' to 'n', 'ɡ' to 'g', 'ı' to 'i', 'α' to 'a', 'ο' to 'o', 'ρ' to 'p', 'ν' to 'v', 'κ' to 'k', 'τ' to 't', 'ι' to 'i')
    /** How a name looks to someone reading quickly. */
    private fun looks(s: String) = java.text.Normalizer.normalize(s, java.text.Normalizer.Form.NFKD).filter { Character.getType(it) != Character.NON_SPACING_MARK.toInt() }
        .map { LOOKALIKE[it] ?: it }.joinToString("").replace("rn", "m").replace("vv", "w")

    /** True if one letter was added, dropped, changed, or two neighbours swapped. */
    internal fun oneSlip(a: String, b: String): Boolean {
        if (a == b || kotlin.math.abs(a.length - b.length) > 1) return false
        val i = a.commonPrefixWith(b).length
        val ra = a.substring(i); val rb = b.substring(i)
        return ra.drop(1) == rb.drop(1) || ra.drop(1) == rb || ra == rb.drop(1) || (ra.length > 1 && rb.length > 1 && ra[0] == rb[1] && ra[1] == rb[0] && ra.drop(2) == rb.drop(2))
    }

    /** Which well-known name [host] pretends to belong to, and how strongly. */
    private fun imitates(host: String): Triple<Brand, Int, Boolean>? {
        val shown = runCatching { IDN.toUnicode(host, IDN.ALLOW_UNASSIGNED) }.getOrDefault(host)
        val free = FREE_HOSTS.firstOrNull { under(host, it) }
        val name = (if (free != null) shown.dropLast(free.length) else shown.dropLast(host.substringAfterLast('.').length)).trim('.')
        val parts = name.split('.', '-', '_').filter { it.isNotEmpty() }
        val bait = parts.any { p -> BAIT.any { it in p } }
        var best: Triple<Brand, Int, Boolean>? = null
        for (b in BRANDS) {
            val disguised = parts.any { it != b.key && looks(it) == looks(b.key) }
            val named = parts.any { it == b.key || b.key.length >= 6 && !b.common && b.key in it || b.key.length < 6 && bait(it, b.key) }
            val s = when {
                disguised -> 60
                named && b.common -> if (bait) 60 else if (under(name, b.key) && site(host).startsWith(b.key + ".")) 40 else 0
                named -> 60
                b.key.length >= 6 && parts.any { oneSlip(looks(it), b.key) } -> 40
                else -> 0
            }
            if (s > (best?.second ?: 0)) best = Triple(b, s, disguised || s == 40)
        }
        return best
    }
    /** "sbikyc" or "loginsbi": a short name glued to a bait word. */
    private fun bait(part: String, key: String) = (part.startsWith(key) && part.removePrefix(key) in BAIT) || (part.endsWith(key) && part.removeSuffix(key) in BAIT)

    /**
     * [known] answers from the threat databases. [message] is the text around the link, if there is any.
     */
    fun check(url: String, message: String = "", known: (String) -> String? = { null }): LinkReport = check(url, message, known, 0)

    private fun check(url: String, message: String, known: (String) -> String?, depth: Int): LinkReport {
        val host = host(url) ?: return LinkReport(url, url.take(60), Risk.NONE, emptyList())
        known(host)?.let { return LinkReport(url, host, Risk.DANGEROUS, listOf("It is on a list of dangerous sites: $it.")) }
        val inner = if (depth < 2) url.substringAfter('?', "").split('&', '#').asSequence().map { runCatching { URLDecoder.decode(it.substringAfter('='), "UTF-8") }.getOrDefault("") }
            .filter { it.startsWith("http://", true) || it.startsWith("https://", true) }.take(3).map { check(it, "", known, depth + 1) }.filter { it.risk != Risk.NONE }.maxByOrNull { it.risk } else null
        val why = ArrayList<Pair<Int, String>>()
        fun add(n: Int, t: String) { why += n to t }
        val official = official(host)
        val v4 = Regex("\\d{1,3}(\\.\\d{1,3}){3}").matches(host)
        val number = v4 || ':' in host || Regex("\\d+|0x[0-9a-f]+(\\.\\S+)?").matches(host)
        val home = v4 && Regex("(10|127|192\\.168|172\\.(1[6-9]|2\\d|3[01])|169\\.254)\\..*").matches(host)
        val path = url.substringAfter("://").let { it.substring(it.indexOfAny(charArrayOf('/', '?', '#')).let { i -> if (i < 0) it.length else i }) }.lowercase()
        val auth = authority(url)
        if ('@' in auth && '.' in auth.substringBeforeLast('@')) add(60, "The address is written to look like ${auth.substringBefore('@').substringBefore(':').take(40)}, but it really leads to $host.")
        if (number) { if (!home) add(50, "It leads to a bare number instead of a named site.") }
        else if (!official) {
            val like = imitates(host)
            like?.let { (b, n, fake) -> add(n, if (n == 40) "The name is very close to ${b.name}, but this is not one of its sites." else if (fake) "The name imitates ${b.name} but does not belong to it." else "It uses the name ${b.name}, but this is not one of its sites.") }
            if ("xn--" in host && like == null && runCatching { mixed(IDN.toUnicode(host)) }.getOrDefault(false)) add(50, "It mixes letters from different alphabets, a common way to fake a name.")
            if (TUNNELS.any { under(host, it) }) add(45, "It leads to someone's private computer through a temporary address.")
            val name = site(host).substringBefore('.')
            if (host.substringAfterLast('.') in RISKY_TLD) add(15, "Its ending, .${host.substringAfterLast('.')}, is often used for scams.")
            if (FREE_HOSTS.any { under(host, it) }) add(20, "It is on a free hosting service, where anyone can put up a page.")
            val words = BAIT.count { it in host }
            if (words > 0) add(minOf(25, 10 + 5 * words), "Its name uses words that phishing likes, such as \"${BAIT.first { it in host }}\".")
            else if (BAIT.any { it in path }) add(10, "It asks for something like a login or a payment.")
            if (host.count { it == '-' } >= 3 || host.split('.').size >= 6) add(15, "The address is unusually long and complicated.")
            if (name.count(Char::isDigit) >= 4) add(10, "Its name contains many digits.")
            if (url.startsWith("http://", true)) add(10, "The connection is not encrypted.")
            if (SHORT.any { under(host, it) }) add(10, "It is a short link that hides where it leads.")
        }
        if (!official && !home) {
            if (path.substringBefore('?').substringBefore('#').endsWith(".apk")) add(45, "It downloads an app from outside the Play Store.")
            var words = 0
            if (URGENT.containsMatchIn(message)) { words++; add(25, "The message puts you under pressure.") }
            if (SECRET.containsMatchIn(message)) { words++; add(25, "The message asks for a login, code or personal details.") }
            if (MONEY.containsMatchIn(message)) { words++; add(20, "The message promises or demands money or a parcel.") }
            if (words > 0) BRANDS.firstOrNull { b -> !b.common && Regex("(?i)\\b${b.key}\\b").containsMatchIn(message) }?.let { add(15, "It mentions ${it.name}, but the link is not one of its sites.") }
        }
        val score = why.sumOf { it.first }
        val risk = if (score >= LIMIT) Risk.SUSPICIOUS else Risk.NONE
        if (inner != null && inner.risk > risk) return LinkReport(url, inner.host, inner.risk, listOf("It passes through $host on its way to ${inner.host}.") + inner.reasons)
        return LinkReport(url, host, risk, why.sortedByDescending { it.first }.map { it.second }.distinct())
    }

    private fun mixed(s: String): Boolean = s.split('.').any { l -> l.filter { it.isLetter() }.map { Character.UnicodeScript.of(it.code) }.distinct().let { u -> Character.UnicodeScript.LATIN in u && (Character.UnicodeScript.CYRILLIC in u || Character.UnicodeScript.GREEK in u) } }
    private const val LIMIT = 50
}
