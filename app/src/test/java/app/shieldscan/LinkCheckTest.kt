package app.shieldscan

import app.shieldscan.links.LinkCheck
import app.shieldscan.links.Risk
import org.junit.Assert.*
import org.junit.Test
import kotlin.random.Random

class LinkCheckTest {
    private fun risk(url: String, msg: String = "") = LinkCheck.check(url, msg).also { println("$url -> ${it.risk} ${it.reasons}") }.risk

    @Test fun phishingIsCaught() {
        for (u in listOf("https://paypal-login.com", "https://secure.paypal.com.account-check.top/login", "http://paypa1.com/verify", "https://sbi-kyc-update.in", "http://sbikyc.xyz",
            "https://hdfcbank-netbanking.web.app/login", "https://www.google.com@evil.example/x", "http://203.0.113.9/login", "https://xn--pypal-4ve.com/", "https://arnazon.com/deal", "https://amazon-gift.shop/claim",
            "https://faceboook-login.net", "https://microsoft-support.online", "https://netflix.billing-update.info", "https://whatsapp-reward.click", "https://incometax-refund.co.in", "https://abc-def.trycloudflare.com/login",
            "https://www.google.com/url?q=https%3A%2F%2Fpaypal-login.com%2F&sa=D", "https://indiapost-delivery.top/pay", "https:\\\\paypal-login.com\\a")) assertEquals(u, Risk.SUSPICIOUS, risk(u))
    }

    @Test fun ordinaryLinksAreLeftAlone() {
        for (u in listOf("https://www.google.com/search?q=login", "https://accounts.google.com/signin?continue=https://mail.google.com/", "https://www.paypal.com/signin", "https://amazon.in/dp/B0", "https://www.amazon.co.uk/gp/help",
            "https://www.onlinesbi.sbi/", "https://sbi.co.in/web/yono", "https://netbanking.hdfcbank.com/netbanking/", "https://hdfcbk.io/x/abc", "https://wa.me/919999999999", "https://t.me/channel", "https://github.com/login", "https://en.wikipedia.org/wiki/Phishing",
            "https://timesofindia.indiatimes.com/india/a-b-c-d/articleshow/1.cms", "https://apple-pie-recipes.com/best", "https://www.purchase.com", "https://bit.ly/3xyz", "http://192.168.1.1/", "https://docs.google.com/forms/d/e/1/viewform",
            "https://www.irctc.co.in/nget/train-search", "https://incometax.gov.in/iec/foportal/", "https://support.apple.com/en-in", "https://zoom.us/j/123", "https://example.blogspot.com/2024/post.html", "https://www.lotteryusa.com", "https://paypay.ne.jp/",
            "https://d1abc.cloudfront.net/x", "https://e1234.a.akamaiedge.net", "https://s3.ap-south-1.amazonaws.com/x", "https://www.flipkart.com/offers", "https://xn--mnchen-3ya.de/", "https://outlook.live.com/mail/", "https://login.live.com", "https://pineapple.com", "https://www.sbilife.co.in", "https://gemini.google/", "https://fonts.gstatic.com/x")) assertEquals(u, Risk.NONE, risk(u))
    }

    @Test fun messagesAddContext() {
        assertEquals(Risk.SUSPICIOUS, risk("https://bit.ly/3xyz", "Dear customer your SBI account will be blocked today. Update your KYC immediately"))
        assertEquals(Risk.SUSPICIOUS, risk("https://bit.ly/3xyz", "Your parcel could not be delivered. Final notice: confirm your address"))
        assertEquals(Risk.NONE, risk("https://bit.ly/3xyz", "Photos from yesterday"))
        assertEquals(Risk.NONE, risk("https://hdfcbk.io/a", "Your KYC expires today, update immediately - HDFC"))
        assertEquals(Risk.NONE, risk("https://zoom.us/j/1", "Join now, sign in to start"))
    }

    @Test fun listedSitesAreDangerous() {
        val r = LinkCheck.check("https://a.bad.example/x") { if (it.endsWith("bad.example")) "Phishing (Test)" else null }
        assertEquals(Risk.DANGEROUS, r.risk)
        val w = LinkCheck.check("https://www.google.com/url?q=https://bad.example/") { if (it == "bad.example") "Phishing (Test)" else null }
        assertEquals(Risk.DANGEROUS, w.risk); assertEquals("bad.example", w.host)
    }

    @Test fun linksAreFoundInText() {
        assertEquals(listOf("https://a.com/x", "sbi-kyc.in/update", "www.b.org"), LinkCheck.find("See https://a.com/x. Or sbi-kyc.in/update, (www.b.org) e.g. me@mail.com hello.How are you v1.2.3 at 10.30"))
        assertEquals(emptyList<String>(), LinkCheck.find("Meet at 5.30pm. ok...bye"))
    }

    @Test fun hostIsReadLikeABrowser() {
        assertEquals("evil.com", LinkCheck.host("https://google.com@evil.com:443/x")); assertEquals("evil.com", LinkCheck.host("https://EVIL.com.")); assertEquals("evil.com", LinkCheck.host("https://%65vil.com/"))
        assertEquals("evil.com", LinkCheck.host("https:/\\evil.com/a@google.com")); assertEquals("2001:db8::1", LinkCheck.host("http://[2001:db8::1]:80/")); assertNull(LinkCheck.host("https:///"))
    }

    @Test fun hostileInputNeverCrashes() {
        val r = Random(1); val bits = listOf("http://", "https://", "@", "%", "%zz", ".", "..", "xn--", "[", "]", ":", "?q=http%3A%2F%2F", "а", "paypal", "-", "/", "\\", "\u202e", "0x", "9".repeat(80), "com", " ")
        repeat(20_000) { val s = (0..r.nextInt(12)).joinToString("") { bits[r.nextInt(bits.size)] }; LinkCheck.find(s); LinkCheck.check(s, s) }
        val t = System.nanoTime(); LinkCheck.find("a.".repeat(10_000)); LinkCheck.find("a-".repeat(10_000)); assertTrue((System.nanoTime() - t) / 1e9 < 3)
    }

    @Test fun addressBarTextIsUnderstood() {
        val c = app.shieldscan.links.BrowserGuard
        assertEquals("paypal-login.com/x", c.clean("\u200epaypal-login.com/x ")); assertNull(c.clean("how to log in to paypal.com")); assertNull(c.clean("Search or type URL"))
        assertNull(c.clean("")); assertNull(c.clean("chrome://settings.x")); assertEquals("https://a.com", c.clean("https://a.com"))
    }

    @Test fun bothBrowserListsAgree() {
        val xml = java.io.File("src/full/res/xml/browser_guard.xml").readText().substringAfter("android:packageNames=\"").substringBefore('"').split(',').toSet()
        assertEquals(app.shieldscan.links.BrowserGuard.supported, xml)
    }
}
