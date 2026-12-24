"""Sprint 03 E2 — pipeline com rede SIMULADA (tests/pipeline_fakes.py). Nenhum teste acessa a rede.

Cobre: coleta, falhas de coleta, autenticação, limites (429/Retry-After), timeout, estados de fonte
(LIVE/EMPTY/DEGRADED/STALE/UNAVAILABLE/SUSPENDED), reaproveitamento por frequência, estado anterior
inválido, mudança de schema, execução interrompida, publicação incompleta, divergência de geração,
concorrência, recuperação (rollback), expiração, histórico e política nos campos enriquecidos.
"""
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)

from pipeline_fakes import NOW, FakeNet, Resp, http_error, kev_doc  # noqa: E402

from pipeline import package as pk  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher, FetchError, redact  # noqa: E402
from pipeline.history import History  # noqa: E402
from pipeline.state import LockBusy, StateStore  # noqa: E402

from pipeline_fakes import cfg_base  # noqa: E402
CFG = cfg_base()
DOCS = os.path.join(ROOT, "docs")


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state, self.out, self.hist = (os.path.join(self.d, x) for x in ("state", "out", "hist"))
        self.sleeps = []

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def gen(self, net=None, now=NOW, cfg=CFG, force=False, run_id="1"):
        self.net = net or FakeNet()
        self.fetcher = Fetcher(opener=self.net, sleep=self.sleeps.append)
        return R.generate(cfg, DOCS, self.state, self.out, self.hist, now=now, fetcher=self.fetcher,
                          trigger="schedule", run_id=run_id, force=force)

    def data(self):
        return json.load(open(os.path.join(self.out, "data.json"), encoding="utf-8"))

    def status(self):
        return json.load(open(os.path.join(self.out, "status.json"), encoding="utf-8"))

    def src(self, name):
        return self.data()["sources"][name]

    def runs(self):
        return [json.loads(x) for x in open(os.path.join(self.state, "runs.jsonl"), encoding="utf-8")]

    def audit(self):
        p = os.path.join(self.state, "audit.jsonl")
        return [json.loads(x) for x in open(p, encoding="utf-8")] if os.path.exists(p) else []


class Success(Base):
    def test_full_generation_is_valid_and_consistent(self):
        m = self.gen()
        self.assertEqual(pk.verify_package(self.out, CFG), [])
        st, data = self.status(), self.data()
        self.assertEqual(st["generation_id"], m["generation_id"])
        self.assertEqual(data["run"]["generation_id"], m["generation_id"])
        self.assertEqual(st["counts_by_state"], {"LIVE": 4, "SUSPENDED": 17})
        # suspensas não rebaixam a cobertura operacional; aparecem na abrangência
        self.assertEqual(st["coverage"]["state"], "completa")
        self.assertEqual(st["coverage"]["operational"]["state"], "completa")
        self.assertEqual(st["coverage"]["scope"]["state"], "limitada")
        self.assertEqual(st["coverage"]["scope"]["suspended"], 17)
        self.assertEqual(st["run"]["trigger"], "schedule")
        self.assertIsNone(st["last_verified_publication"])        # nada verificado ainda; sem dependência circular
        self.assertEqual(len(data["vulns"]), 7)
        self.assertEqual(self.runs()[-1]["result"], "ok")

    def test_suspended_sources_are_never_requested(self):
        self.gen()
        hosts = {c.split("/")[2] for c in self.net.calls}
        self.assertEqual(hosts, {"www.cisa.gov", "services.nvd.nist.gov", "api.first.org"})
        for n, s in self.data()["sources"].items():
            if s["mode"] == "suspended":
                self.assertEqual((s["status"], s["auth"]), ("SUSPENDED", "suspended"), n)
                self.assertNotIn("received", s)

    def test_authorization_is_separate_from_health(self):
        self.gen()
        s = self.src("CISA Advisories")
        self.assertEqual((s["status"], s["auth"]), ("LIVE", "links_only"))
        self.assertIn("só título e link", s["auth_label"])

    def test_dedup_with_provenance(self):
        self.gen()
        data = self.data()
        self.assertEqual(len(data["news"]), 1)                      # republicação do mesmo aviso
        kev = [v for v in data["vulns"] if v["_src"] == "CISA KEV"][0]
        self.assertEqual(kev["prov"], ["CISA KEV", "FIRST EPSS"])
        self.assertIn("1", str(self.runs()[-1]["duplicates_removed"]["news"]))

    def test_history_day_recorded(self):
        self.gen()
        h = History(self.hist)
        self.assertEqual(h.index()["started_at"], NOW.date().isoformat())
        self.assertEqual(h.verify(), [])


class Frequency(Base):
    def test_not_due_sources_are_reused_not_fetched(self):
        self.gen()
        self.gen(now=NOW + timedelta(minutes=15), run_id="2")      # KEV: 30 min, vence aos 20 (frescor das fontes); ainda não venceu
        urls = " ".join(self.net.calls)
        self.assertNotIn("known_exploited", urls)
        self.assertNotIn("api.first.org", urls)                     # EPSS diário
        s = self.src("CISA KEV")
        self.assertTrue(s.get("reused"))
        self.assertEqual(s["status"], "LIVE")
        self.assertEqual(s["count"], 5)

    def test_kev_every_30_min_and_nvd_every_60_min(self):
        """E3C: frequências aprovadas. No disparo seguinte (30 min) o KEV é consultado e o NVD é reaproveitado,
        com tolerância de agenda (a coleta anterior termina alguns segundos depois do horário)."""
        self.gen()
        self.net.calls.clear()
        self.gen(now=NOW + timedelta(minutes=29, seconds=30), run_id="2")
        urls = " ".join(self.net.calls)
        self.assertIn("known_exploited", urls)
        self.assertNotIn("services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate", urls)
        self.assertTrue(self.src("NIST NVD").get("reused"))
        self.net.calls.clear()
        self.gen(now=NOW + timedelta(minutes=59, seconds=30), run_id="3")
        self.assertIn("pubStartDate", " ".join(self.net.calls))

    def test_due_sources_are_fetched_again(self):
        self.gen()
        self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        self.assertIn("known_exploited", " ".join(self.net.calls))


class Failures(Base):
    def test_collection_failure_uses_previous_as_stale(self):
        self.gen()
        net = FakeNet({"https://www.cisa.gov/sites": lambda r: http_error(r.full_url, 503)})
        self.gen(net, now=NOW + timedelta(minutes=61), run_id="2")
        s = self.src("CISA KEV")
        self.assertEqual((s["status"], s["fails"], s["kind"]), ("STALE", 1, "http"))
        self.assertEqual(s["count"], 5)
        self.assertEqual(len([c for c in net.calls if "known_exploited" in c]), 3)   # 1 + 2 tentativas
        backoff = [x for x in self.sleeps if x not in (0.8, 6.5)]                       # pausas de cortesia do NVD
        self.assertEqual(backoff, [2.0, 4.0])                                         # espera progressiva

    def test_consecutive_failures_until_expiry_become_unavailable(self):
        self.gen()
        bad = {"https://www.cisa.gov/sites": lambda r: http_error(r.full_url, 500)}
        self.gen(FakeNet(bad), now=NOW + timedelta(hours=2), run_id="2")
        self.assertEqual(self.src("CISA KEV")["fails"], 1)
        self.gen(FakeNet(bad), now=NOW + timedelta(hours=49), run_id="3")
        s = self.src("CISA KEV")
        self.assertEqual((s["status"], s["fails"]), ("UNAVAILABLE", 2))
        self.assertIn("expirado", s["reason"])

    def test_no_usable_vulnerability_source_aborts_without_publishing(self):
        bad = {"https://www.cisa.gov/sites": lambda r: http_error(r.full_url, 500),
               "https://services.nvd.nist.gov": lambda r: http_error(r.full_url, 500)}
        with self.assertRaises(R.PipelineAbort) as cm:
            self.gen(FakeNet(bad))
        self.assertEqual(cm.exception.code, R.EXIT_NO_DATA)
        self.assertFalse(os.path.exists(os.path.join(self.out, "manifest.json")))
        self.assertFalse(os.path.exists(os.path.join(self.state, "current.json")))
        self.assertEqual(self.runs()[-1]["result"], "aborted")

    def test_authentication_failure_is_classified_and_redacted(self):
        net = FakeNet({"https://services.nvd.nist.gov": lambda r: http_error(r.full_url + "&apiKey=SEGREDO123", 403)})
        self.gen(net)
        s = self.src("NIST NVD")
        self.assertEqual((s["status"], s["kind"], s["http"]), ("UNAVAILABLE", "auth", 403))
        self.assertNotIn("SEGREDO123", json.dumps(self.data()))
        self.assertEqual(len([c for c in net.calls if "cvssV3Severity" in c]), 1)   # auth não é repetida

    def test_rate_limit_respects_retry_after(self):
        seq = iter([http_error("u", 429, {"Retry-After": "7"}), None])

        def h(req):
            e = next(seq)
            if e:
                return e
            return Resp(kev_doc())
        self.gen(FakeNet({"https://www.cisa.gov/sites": h}))
        self.assertEqual(self.src("CISA KEV")["status"], "LIVE")
        self.assertIn(7, self.sleeps)

    def test_retry_after_is_capped(self):
        f = Fetcher(opener=lambda r, t: (_ for _ in ()).throw(http_error("u", 429, {"Retry-After": "99999"})),
                    sleep=self.sleeps.append)
        with self.assertRaises(FetchError) as cm:
            f.get("https://x.example/", retries=1)
        self.assertEqual(cm.exception.kind, "rate_limit")
        self.assertEqual(self.sleeps, [120])

    def test_timeout_is_finite(self):
        def boom(req, t):
            raise TimeoutError()
        f = Fetcher(opener=boom, sleep=self.sleeps.append)
        with self.assertRaises(FetchError) as cm:
            f.get("https://x.example/", retries=2)
        self.assertEqual(cm.exception.kind, "timeout")
        self.assertEqual(len(f.attempts), 3)

    def test_invalid_structure_is_a_failure_not_health(self):
        self.gen(FakeNet({"https://www.cisa.gov/sites": Resp(b"<html>manutencao</html>")}))
        s = self.src("CISA KEV")
        self.assertEqual((s["status"], s["kind"]), ("UNAVAILABLE", "parse"))


class Quality(Base):
    def test_empty_is_not_absence_of_threats(self):
        doc = kev_doc()
        for v in doc["vulnerabilities"]:
            v["dateAdded"] = "2020-01-01"
        self.gen(FakeNet(kev=doc))
        s = self.src("CISA KEV")
        self.assertEqual((s["status"], s["received"]), ("EMPTY", 0))
        self.assertIn("não é ausência de ameaças", s["reason"])

    def test_degraded_when_required_fields_missing(self):
        self.gen(FakeNet(kev=kev_doc(n=5, broken=3)))
        s = self.src("CISA KEV")
        self.assertEqual((s["status"], s["received"], s["valid"], s["discarded"]), ("DEGRADED", 5, 2, 3))
        self.assertEqual(s["count"], 2)                    # descartados não seguem adiante

    def test_coverage_and_newest_reported(self):
        self.gen()
        s = self.src("CISA KEV")
        self.assertEqual(s["coverage"]["window_days"], 30)
        self.assertEqual(s["newest"][:10], NOW.date().isoformat())
        self.assertEqual(s["in_window"], 5)


class StateIntegrity(Base):
    def test_tampered_previous_state_is_rejected(self):
        self.gen()
        p = os.path.join(self.state, "current.json")
        st = json.load(open(p))
        st["public"]["vulns"] = []
        json.dump(st, open(p, "w"))
        self.gen(now=NOW + timedelta(minutes=30), run_id="2")
        self.assertTrue(any(a["event"] == "state_rejected" and "SHA-256" in a["reason"] for a in self.audit()))
        self.assertIn("known_exploited", " ".join(self.net.calls))   # sem estado válido, tudo é coletado

    def test_schema_change_is_rejected(self):
        self.gen()
        p = os.path.join(self.state, "current.json")
        st = json.load(open(p))
        st["state_schema"] = 99
        json.dump(st, open(p, "w"))
        store = StateStore(self.state, NOW)
        cur, why = store.load_current()
        self.assertIsNone(cur)
        self.assertIn("schema", why)

    def test_previous_state_with_forbidden_content_is_rejected(self):
        self.gen()
        p = os.path.join(self.state, "current.json")
        st = json.load(open(p))
        st["public"]["ransomware"] = [{"victim": "ZZMARKER"}]
        from pipeline.state import sha256_json
        st["public_sha256"] = sha256_json(st["public"])
        json.dump(st, open(p, "w"))
        import public_policy as pp
        cur, why = StateStore(self.state, NOW, public_check=pp.assert_public_safe).load_current()
        self.assertIsNone(cur)
        self.assertIn("política", why)

    def test_interrupted_run_keeps_previous_state(self):
        self.gen()
        before = open(os.path.join(self.state, "current.json")).read()
        orig = pk.build

        def crash(*a, **k):
            raise KeyboardInterrupt("interrompido")
        pk.build = crash
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        finally:
            pk.build = orig
        self.assertEqual(open(os.path.join(self.state, "current.json")).read(), before)
        self.assertFalse(os.path.exists(os.path.join(self.state, "lock")))

    def test_invalid_package_is_not_persisted(self):
        self.gen()
        before = open(os.path.join(self.state, "current.json")).read()
        orig = pk.verify_package
        pk.verify_package = lambda *a, **k: ["falha simulada de validação"]
        try:
            with self.assertRaises(R.PipelineAbort) as cm:
                self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        finally:
            pk.verify_package = orig
        self.assertEqual(cm.exception.code, R.EXIT_INVALID)
        self.assertEqual(open(os.path.join(self.state, "current.json")).read(), before)

    def test_snapshot_expiry_and_ring(self):
        store = StateStore(self.state, NOW)
        from pipeline import state as S
        for i in range(S.MAX_SNAPSHOTS + 5):
            store.save({"generation_id": f"20261220T{i:06d}Z-t", "generated_at": NOW.isoformat(), "sources": {}, "public": {"x": i}})
        self.assertEqual(len(store.snapshots()), S.MAX_SNAPSHOTS)
        old = os.path.join(self.state, "snapshots", store.snapshots()[0] + ".json")
        t = (NOW - timedelta(days=S.RETENTION_DAYS + 1)).timestamp()
        os.utime(old, (t, t))
        store.rotate()
        self.assertEqual(len(store.snapshots()), S.MAX_SNAPSHOTS - 1)


class Concurrency(Base):
    def test_second_run_is_refused_while_locked(self):
        a = StateStore(self.state, NOW)
        a.acquire("A")
        with self.assertRaises(LockBusy):
            StateStore(self.state, NOW + timedelta(minutes=5)).acquire("B")
        with self.assertRaises(LockBusy):
            self.gen(now=NOW + timedelta(minutes=5))
        a.release()

    def test_stale_lock_is_taken_over_and_audited(self):
        StateStore(self.state, NOW).acquire("travada")
        self.gen(now=NOW + timedelta(minutes=50))
        self.assertTrue(any(a["event"] == "lock_takeover" for a in self.audit()))


class Publication(Base):
    def test_incomplete_package_and_generation_divergence_are_caught(self):
        self.gen()
        os.remove(os.path.join(self.out, "status.json"))
        self.assertTrue(any("ilegível" in p for p in pk.verify_manifest(self.out)))
        self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        st = self.status()
        st["generation_id"] = "OUTRA"
        json.dump(st, open(os.path.join(self.out, "status.json"), "w"))
        probs = " | ".join(pk.verify_manifest(self.out))
        self.assertIn("divergência de geração", probs)
        self.assertIn("status.json: SHA-256 diverge", probs)

    def test_tampered_data_and_extra_file_are_caught(self):
        self.gen()
        with open(os.path.join(self.out, "data.json"), "a") as fh:
            fh.write(" ")
        open(os.path.join(self.out, "extra.json"), "w").write("{}")
        probs = " | ".join(pk.verify_manifest(self.out))
        self.assertIn("data.json: SHA-256 diverge", probs)
        self.assertIn("extra.json: fora do manifesto", probs)

    def test_last_verified_publication_comes_from_previous_verification(self):
        m = self.gen()
        StateStore(self.state, NOW).mark_published(m["generation_id"], "https://exemplo.invalid/")
        self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        self.assertEqual(self.status()["last_verified_publication"]["generation_id"], m["generation_id"])


class Recovery(Base):
    def test_rollback_from_valid_snapshot(self):
        m1 = self.gen()
        self.gen(now=NOW + timedelta(minutes=61), run_id="2")
        out2 = os.path.join(self.d, "rb")
        m = R.rollback(CFG, DOCS, self.state, out2, m1["generation_id"], now=NOW + timedelta(hours=2))
        self.assertEqual(m["generation_id"], m1["generation_id"])
        st = json.load(open(os.path.join(out2, "status.json")))
        self.assertEqual(st["run"]["restored_generation"], m1["generation_id"])
        self.assertEqual(pk.verify_package(out2, CFG), [])

    def test_rollback_refuses_tampered_or_other_policy_snapshot(self):
        m1 = self.gen()
        p = os.path.join(self.state, "snapshots", m1["generation_id"] + ".json")
        st = json.load(open(p))
        st["public"]["vulns"].append({"cve": "CVE-0000-0000"})
        json.dump(st, open(p, "w"))
        with self.assertRaises(R.PipelineAbort):
            R.rollback(CFG, DOCS, self.state, os.path.join(self.d, "rb"), m1["generation_id"])
        with self.assertRaises(R.PipelineAbort):
            R.rollback(CFG, DOCS, self.state, os.path.join(self.d, "rb"), "geracao-inexistente")


class EnrichmentPolicy(Base):
    def test_suspended_enrichment_is_not_fetched_nor_published(self):
        cfg = copy.deepcopy(CFG)
        cfg["publication"]["sources"]["FIRST EPSS"]["mode"] = "suspended"
        self.gen(cfg=cfg)
        self.assertNotIn("api.first.org", " ".join(self.net.calls))
        for v in self.data()["vulns"]:
            self.assertNotIn("epss", v)
            self.assertNotIn("FIRST EPSS", v.get("prov", []))


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.pub = {"vulns": [{"cve": "CVE-2026-1", "cvss": 9.8, "kev": "2026-12-20", "pub": "2026-12-19", "epss": 0.7,
                               "prio": "P1", "vendor": "X"}], "sources": {"CISA KEV": {"status": "LIVE"}}, "news": []}

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_chain_gaps_and_no_retroactive(self):
        h = History(self.d)
        d0 = NOW.date()
        h.record(self.pub, d0, "g1")
        h.record(self.pub, d0, "g2")
        h.record(self.pub, d0 + timedelta(days=3), "g3")
        idx = h.index()
        self.assertEqual(idx["started_at"], d0.isoformat())
        self.assertEqual(idx["gaps"], [{"after": d0.isoformat(), "missing_days": 2}])
        self.assertEqual(json.load(open(os.path.join(self.d, d0.isoformat() + ".json")))["generations"], 2)
        self.assertEqual(h.verify(), [])
        with self.assertRaises(ValueError):
            h.record(self.pub, d0 + timedelta(days=1), "g4")         # não fabrica dia passado
        p = os.path.join(self.d, d0.isoformat() + ".json")
        rec = json.load(open(p))
        rec["aggregates"]["vulns_total"] = 999
        json.dump(rec, open(p, "w"))
        self.assertTrue(any("cadeia quebrada" in x for x in h.verify()))

    def test_retention_90_days(self):
        h = History(self.d)
        d0 = NOW.date()
        h.record(self.pub, d0, "g1")
        h.record(self.pub, d0 + timedelta(days=95), "g2")
        self.assertEqual(h.index()["days"], [(d0 + timedelta(days=95)).isoformat()])
        self.assertFalse(os.path.exists(os.path.join(self.d, d0.isoformat() + ".json")))

    def test_aggregates_have_no_restricted_fields(self):
        h = History(self.d)
        rec = h.record(dict(self.pub, iocs=[{"v": "198.51.100.1"}], news=[{"title": "x", "summary": "y", "br": True}]),
                       NOW.date(), "g1")
        txt = json.dumps(rec)
        self.assertNotIn("198.51.100.1", txt)
        self.assertNotIn("summary", txt)
        self.assertEqual(rec["aggregates"]["noticias_brasil"], 1)


class FetcherUnit(unittest.TestCase):
    def test_conditional_get_and_304(self):
        calls = []

        def op(req, t):
            calls.append(dict(req.headers))
            if len(calls) == 1:
                return Resp({"a": 1}, headers={"ETag": '"v1"', "Last-Modified": "Sun, 20 Dec 2026 10:00:00 GMT"})
            raise http_error(req.full_url, 304)
        f = Fetcher(opener=op, sleep=lambda s: None)
        self.assertEqual(f.get("https://x.example/k.json", conditional=True), {"a": 1})
        self.assertIsNone(f.get("https://x.example/k.json", conditional=True))
        self.assertEqual(calls[1].get("If-none-match"), '"v1"')

    def test_redaction(self):
        t = redact("GET https://api.example/x?apiKey=ABC123&q=1 Auth-Key: XYZ token=QQQ")
        for s in ("ABC123", "XYZ", "QQQ"):
            self.assertNotIn(s, t)


if __name__ == "__main__":
    unittest.main()
