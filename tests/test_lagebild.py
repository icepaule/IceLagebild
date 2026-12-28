"""python3 -m unittest discover tests  (nutzt config/demo, ohne Netz)"""
import os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("LAGEBILD_CONFIG", ROOT + "/config/demo")
sys.path.insert(0, ROOT + "/lagebild")
import common, darkweb, firmen, mailhtml, rss

def msg(text, **k):
    return {"text": text, "topic": "Datenleck/Breach", "source_type": "feed", "noise": False, "channel": "c", "date": "2026-01-01T00:00:00", "link": "https://t.me/x/1", **k}

class Tests(unittest.TestCase):
    def test_passwords_masked(self):
        self.assertNotIn("Geheim1", common.mask("a@example.com:Geheim1"))

    def test_victims(self):
        names = [x[0] for x in firmen.extract(msg("Demo has just published a new victim : Muster GmbH\n"))]
        self.assertEqual(names, ["Muster GmbH"])
        self.assertEqual(firmen.extract(msg("Demo has just published a new victim : AG Insurance, Belgium\n")), [])
        self.assertEqual(firmen.key("A GmbH & Co. KG"), firmen.key("A GmbH AND Co. KG"))

    def test_article_urls_are_not_victims(self):
        self.assertEqual(firmen.extract(msg("database leak https://www.zeitung.de/a", source_type="forum/chat")), [])

    def test_domain_only_if_page_names_company(self):
        self.assertEqual(firmen.verify("Muster Werke GmbH", lambda u: "<h1>Muster Werke</h1>" if ".de" in u else ""), "muster-werke.de")
        self.assertEqual(firmen.verify("Muster Werke GmbH", lambda u: "Domain zu verkaufen"), "")

    def test_no_private_targets(self):
        for url in ("https://127.0.0.1/", "https://169.254.169.254/", "http://example.org/"):
            self.assertEqual(firmen.fetch(url), "")

    def test_csv_no_formulas(self):
        row = {"name": "=1+1", "domain": "", "how": "", "kinds": [], "note": "", "actors": [], "first": "", "last": "", "links": []}
        self.assertIn("'=1+1", firmen.to_csv({"rows": [row]}))

    def test_feed_links_stay_on_feed_host(self):
        xml = b"<rss><channel><item><title>t</title><link>https://evil.example/x</link><pubDate>Thu, 17 Dec 2026 15:07:00</pubDate></item></channel></rss>"
        self.assertEqual(rss.parse(xml, "https://feed.example/rss"), [])
        self.assertRaises(ValueError, rss.parse, b"<!DOCTYPE x><rss/>", "https://feed.example/rss")

    def test_darkweb_domains_and_links(self):
        self.assertEqual(darkweb.domain("https://www.muster.de/kontakt"), "muster.de")
        self.assertEqual(darkweb.domain("Muster GmbH"), "")
        self.assertEqual(darkweb.domain("[unclaimed] x"), "")
        self.assertEqual(darkweb.domain("[x"), "")
        self.assertEqual(darkweb.domain("http://abc.onion/leak"), "")

    def test_own_name_search_is_local(self):
        hit = darkweb.search_own([{"title": "x", "text": "access to beispielbank", "date": "2026-01-01"}], common.load_groups(), ["bank"])
        self.assertEqual(hit[0]["terms"], ["beispielbank"])

    def test_html_escaped(self):
        d = {"nr": 1, "severity": "hoch", "date": "2026-01-01T00:00", "channel": "c", "source_type": "news", "topic": "t",
             "keyword": [], "title": "<script>", "text": "http://x", "link": "https://t.me/x/1"}
        out = mailhtml.item(d)
        self.assertNotIn("<script>", out)
        self.assertIn("hxxp://x", out)

if __name__ == "__main__":
    unittest.main()
