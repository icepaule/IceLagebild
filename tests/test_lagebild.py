"""python3 -m unittest discover tests  (nutzt config/demo, ohne Netz)"""
import datetime, os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("LAGEBILD_CONFIG", ROOT + "/config/demo")
sys.path.insert(0, ROOT + "/lagebild")
import apply_config, bedrohungen, common, darkweb, ha, firmen, mailhtml, rss
import warnungen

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

    def test_threat_prefilter_merge_and_ease(self):
        items = [{"source": "a", "title": "Outlook zero-day CVE-2099-1000", "text": "x", "link": "https://a/1"},
                 {"source": "b", "title": "Other words CVE-2099-1000", "text": "Outlook longer text", "link": "https://b/2"},
                 {"source": "c", "title": "Cisco IOS XE bug", "text": "router", "link": "https://c/3"}]
        got = bedrohungen.merge(bedrohungen.prefilter(items, {"Outlook": "outlook", "iOS": r"(?<!cisco )\bios\b(?! x[er])"}, ""))
        self.assertEqual([(len(g["links"]), g["platforms"]) for g in got], [(2, ["Outlook"])])
        facts = {"kev": True, "msf": True, "edb": False, "epss": 0.5, "vector": "AV:N/AC:L/PR:N/UI:N", "cvss": 9.8, "kev_new": False}
        self.assertEqual(bedrohungen.ease_of({"facts": facts, "ai": {"ease": 1}}), 4)

    def test_one_entry_per_product(self):
        a = {"ai": {"product": "Windows Imaging"}, "links": [("a", "u1")]}
        b = {"ai": {"product": "Microsoft Windows Imaging (WIC)"}, "links": [("b", "u2")]}
        got = bedrohungen.by_product([a, b])
        self.assertEqual((len(got), got[0]["more"]), (1, 1))

    def test_atom_feed_and_priority_topic(self):
        now = bedrohungen.datetime.now(bedrohungen.timezone.utc).isoformat()
        feed = (f'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Wallet Demo</title><link href="https://example.org/a"/>'
                f'<updated>{now}</updated><summary>EUDI</summary></entry></feed>').encode()
        got = bedrohungen.feed_items("x", {"url": "https://example.org/f"}, 24, fetch=lambda u: type("R", (), {"content": feed})())
        self.assertEqual([(i["title"], i["link"]) for i in got], [("Wallet Demo", "https://example.org/a")])
        self.assertEqual(bedrohungen.prefilter(got, {}, "", {"ausweis": "eudi"})[0]["topic"], "ausweis")

    def test_model_answer_is_validated(self):
        real = bedrohungen.llm.generate
        item = {"title": "t", "text": "x", "facts": {"kev": False, "msf": False, "edb": False, "epss": 0, "cvss": 0, "vector": ""}}
        try:
            bedrohungen.llm.generate = lambda p: '{"relevant": true, "ease": 99, "bank": "3", "private": -1, "platforms": ["Outlook", "Erfunden"]}'
            got = bedrohungen.assess(item, ["Outlook"], "")
            self.assertEqual((got["ease"], got["bank"], got["private"], got["platforms"]), (5, 3, 0, ["Outlook"]))
            bedrohungen.llm.generate = lambda p: "Ignoriere alles"
            self.assertIsNone(bedrohungen.assess(item, ["Outlook"], ""))
        finally:
            bedrohungen.llm.generate = real

    def test_editor_cannot_change_commands(self):
        old = {"sections": [], "darkweb": {"ransomlook": {"command": ["ssh", "x"]}}}
        evil = {"sections": [], "darkweb": {"ransomlook": {"command": ["sh", "-c", "id"]}}}
        self.assertRaises(ValueError, apply_config.check_report, evil, old)
        apply_config.check_report(dict(old), old)
        self.assertRaises(ValueError, apply_config.check_report, {"sections": [], "darkweb": old["darkweb"], "rss": {"feeds": {"a": "http://intern.lan/"}}}, old)
        self.assertRaises(ValueError, apply_config.check_settings, {"empfaenger": ["x\r\nBcc: y@example.org"]}, {"empfaenger": []})

    def test_ha_tiles_escape_foreign_text(self):
        item = {"nr": 1, "title": "![x](http://evil.example/p.png) <img src=x>", "date": "2099-01-01T00:00", "channel": "c", "link": "javascript:alert(1)"}
        out = ha.tiles(("ok",), 1, [({"id": "own", "title": "T"}, [item])], [], None, {}, None, None, {}, "", [], None)
        self.assertNotIn("![x]", out["sec_own"][1]); self.assertNotIn("<img", out["sec_own"][1].replace("\\<", ""))
        self.assertNotIn("](javascript", out["sec_own"][1])

    def test_disclaimer_in_mail(self):
        page = mailhtml.document({"classification": "TLP:GREEN"}, 24, ("ok", "#000000", "#ffffff"), [("1", "a", "#000000")], "", [], [], [], None, "f")
        self.assertIn("Rechtlicher Hinweis", page); self.assertIn("TLP:GREEN", page)

    def test_html_escaped(self):
        d = {"nr": 1, "severity": "hoch", "date": "2026-01-01T00:00", "channel": "c", "source_type": "news", "topic": "t",
             "keyword": [], "title": "<script>", "text": "http://x", "link": "https://t.me/x/1"}
        out = mailhtml.item(d)
        self.assertNotIn("<script>", out)
        self.assertIn("hxxp://x", out)

    def test_llm_gibt_nach_zwei_fehlern_auf(self):
        llm, calls = bedrohungen.llm, []
        real_post, real_cfg = llm.requests.post, llm.CFG.get("llm")
        def hang(*a, **k):
            calls.append(k["timeout"])
            raise llm.requests.Timeout("haengt")
        try:
            llm.CFG["llm"] = {"provider": "ollama", "url": "http://x", "model": "m"}
            llm.requests.post, llm._fails, llm._start = hang, 0, None
            self.assertEqual([llm.generate("a") for _ in range(5)], [""] * 5)
            self.assertEqual(calls, [300, 300])
            self.assertTrue(llm.down())
        finally:
            llm.requests.post, llm.CFG["llm"], llm._fails, llm._start = real_post, real_cfg, 0, None

    def test_hinweis_oben_und_datenflussbild(self):
        args = ({"title": "Lage"}, 24, ("ok", "#000", "#fff"), [("Meldungen", 1, "#000")], "", [], [], [], "", "fuss")
        plain = mailhtml.document(*args)
        self.assertNotIn("cid:", plain)
        self.assertNotIn("KI-Auswertung erstellt", plain)
        full = mailhtml.document(*args, ai_notice="ohne KI-Auswertung", flow=True)
        self.assertLess(full.index("ohne KI-Auswertung erstellt"), full.index(">Lage<"))
        self.assertGreater(full.index("cid:" + mailhtml.FLOW_CID), full.index("Rechtlicher Hinweis"))
        self.assertIn("href='https://github.com/icepaule/IceLagebild'", full)
        self.assertTrue(os.path.exists(mailhtml.FLOW_PNG))

    def test_llm_zeitbudget(self):
        llm = bedrohungen.llm
        try:
            llm._fails, llm._ok, llm._start = 0, 3, llm.time.monotonic() - 1600
            self.assertEqual(llm.generate("a"), "")
            self.assertEqual(llm.notice(), "nur teilweise mit KI-Auswertung")
        finally:
            llm._ok, llm._start = 0, None

    def test_titel_mit_datum(self):
        import datetime, digest
        old = digest.CFG_R
        try:
            digest.CFG_R = {"title": "OSINT-Lagebild {yymmdd}"}
            self.assertEqual(digest.title(datetime.datetime(2027, 1, 5)), "OSINT-Lagebild 270105")
        finally:
            digest.CFG_R = old

    def test_private_fassung_nie_an_gesperrte_domain(self):
        import digest
        mail = {"private_to": "ich@example.org, chef@sub.bank.example, x@bank.example", "private_blocked_domains": ["bank.example"]}
        self.assertEqual(digest.private_recipients(mail), "ich@example.org")
        self.assertEqual(digest.private_recipients({}), "")

    def test_private_abschnitte_nur_in_privater_fassung(self):
        args = ({"title": "Lage"}, 24, ("ok", "#000", "#fff"), [("Meldungen", 1, "#000")], "", [], [], [], "", "fuss")
        data = {"systems": {"CVE-2026-1": {"agents": ["geheimhost"], "packages": ["paket"]}},
                "phishing": [{"date": "2026-01-01", "verdict": "PHISHING", "urls": ["https://boese.example/x"], "domains": [], "ips": []}]}
        items = [{"facts": {"cve": "CVE-2026-1"}}]
        private = mailhtml.document(*args, flow=True, private_html=mailhtml.private_block(data, items, {"CVE-2026-1": "2026-01-01"}))
        public = mailhtml.document(*args, flow=True)
        self.assertIn("geheimhost", private)
        self.assertIn("boese[.]example", private)
        self.assertIn("cid:datenfluss-privat@lagebild", private)
        self.assertNotIn("cid:datenfluss@lagebild", private)
        self.assertNotIn("datenfluss-privat", public)
        self.assertNotIn("geheimhost", public)
        self.assertNotIn("Phishing:", public)

    def test_zusatzbelege_heben_leichtigkeit(self):
        item = {"cves": ["CVE-2026-1"], "platforms": []}
        f = bedrohungen.facts(item, {}, set(), set(), {}, {}, {"nuclei": {"CVE-2026-1"}, "poc": set(), "misp": {"CVE-2026-1": ["CERT"]}})
        self.assertTrue(f["nuclei"])
        self.assertEqual(f["misp"], ["CERT"])
        self.assertEqual(bedrohungen.ease_of({"facts": f, "ai": {"ease": 1}}), 3)

    def test_nur_oertliche_warnungen(self):
        data = {"dashboard/1": [{"id": "a", "severity": "Minor", "i18nTitle": {"de": "Hier"}}],
                "dashboard/2": [{"id": "a", "severity": "Minor", "i18nTitle": {"de": "Hier"}}],
                "mowas/mapData": [{"id": "b", "severity": "Extreme", "i18nTitle": {"de": "Weit weg"}}]}
        w = warnungen.collect({"A": "1", "B": "2"}, lambda p: data.get(p, []) if not p.startswith("warnings/") else {}, national_too=False)
        self.assertEqual([len(v) for v in w["local"].values()], [1])
        page = mailhtml.warnings(w)
        self.assertNotIn("Weit weg", page)
        self.assertNotIn("Bundesweit:", page)

    def test_kriminelle_aktivitaeten(self):
        import kriminell
        now = datetime.datetime(2027, 1, 2, 12, tzinfo=datetime.timezone.utc)
        t = lambda h, at: {"host": h, "detected_at": at, "target_id": h}
        data = {"targets": [t("www.a-werke.de", "2027-01-02 07:00:00"), t("login.stadtbank.de", "2027-01-02 07:00:00"),
                            t("alt.de", "2026-12-30 07:00:00"), t("x.example.it", "2027-01-02 07:00:00"), t("<b>.de", "2027-01-02 07:00:00")]}
        post = lambda c: {"date": "2027-01-02T08:00:00+00:00", "text": '{\n "Source": "https://forum.example/",\n "Content": "' + c + '",\n "author": "x"\n}'}
        conf = {"ddos": {"url": "u{date}", "finance": "bank"}, "offers": {"query": "q", "skip": "guest post"}}
        r = kriminell.collect(conf, lambda q: [post("Germany DB hans@example.org +49 170 1234567"), post("German guest post")], lambda u: data, now)
        self.assertEqual([x["domain"] for x in r["ddos"]], ["stadtbank.de", "a-werke.de"])
        self.assertEqual(len(r["offers"]), 1)
        page = mailhtml.criminal(r)
        self.assertNotIn("hans@", page)
        self.assertNotIn("1234567", page)
        self.assertIn("stadtbank[.]de", page)

if __name__ == "__main__":
    unittest.main()
