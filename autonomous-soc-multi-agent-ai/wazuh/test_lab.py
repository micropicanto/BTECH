import json
import runpy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from http.client import HTTPConnection
from threading import Thread

from lab_relay import Local, HTTPServer, normalize, MESSAGE


class Lab(TestCase):
    def test_adapter_and_boundaries(self):
        lib = runpy.run_path(str(Path(__file__).with_name("custom-soc")))
        run = "0123456789abcdef"
        event = dict(id="1798110100.1354", timestamp="2026-12-24T01:04:33.100+0000",
                     rule={"id":"110771","level":10}, location=lib["LOG"],
                     agent={"id":"000","name":"private"}, manager={"name":"private"},
                     full_log=MESSAGE+run, data={"other":"private"})
        select = lib["select_event"]
        for change in ({"full_log":"private"}, {"location":"/var/log/auth.log"},
                       {"rule":{"id":"5710"}},{"agent":{"id":"001"}}):
            self.assertIsNone(select(dict(event, **change),run))
        self.assertIsNone(select(event,"other"))
        safe = select(event,run)
        self.assertNotIn("private",json.dumps(safe))
        self.assertEqual(normalize(safe,run)["id"],event["id"])
        for invalid in (dict(safe,run="other"),dict(safe,log="private"),dict(safe,id="bad")):
            with self.assertRaises(ValueError):
                normalize(invalid,run)
        with TemporaryDirectory() as folder, HTTPServer(("127.0.0.1",0),Local) as srv:
            srv.run, srv.key, srv.bundle = run, "test-only", None
            srv.record = Path(folder)/"receipt"
            for key,expected in (("",403),("test-only",202)):
                worker=Thread(target=srv.handle_request)
                worker.start()
                client=HTTPConnection(*srv.server_address,timeout=4)
                client.request("POST","/event",json.dumps(safe),{"X-Lab-Key":key})
                self.assertEqual(client.getresponse().status,expected)
                client.close()
                worker.join(4)
            self.assertEqual(json.loads(srv.record.read_text()),safe)
