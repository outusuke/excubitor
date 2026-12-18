# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture engine tests. Stand-in pkexec, nft, ss, dumpcap and wireshark scripts: no root needed.

    python3 -m unittest discover tests
"""
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import excapture  # noqa: E402

# the wireshark stand-in outlives its input, like the real one
STUBS = {
    "pkexec": 'exec "$@"\n',
    "nft": 'case "$*" in "-f -") cat >/dev/null;; esac\n',
    "ss": "exit 0\n",
    "wireshark": 'if [ -n "$FAKE_WS_SECONDS" ]; then sleep "$FAKE_WS_SECONDS"; else cat >/dev/null; sleep 2; fi\n',
    "dumpcap": 'echo $$ > "$FAKE_PIDFILE"\n'
               'if [ "$FAKE_DUMPCAP" = exit ]; then\n'
               '  echo pkt; sleep 1; echo "Packets received/dropped on interface x: 1/0" >&2; exit 0\n'
               'fi\n'
               'while :; do echo pkt; sleep 0.2; done\n',
}
GROUP = {"name": "app", "pids": [os.getpid()], "conns": 1, "sandbox": False,
         "cg": "user.slice/app.scope", "kind": "cg"}


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for name, body in STUBS.items():
            path = os.path.join(self.dir, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(path, 0o755)
        self.saved = dict(os.environ)
        os.environ["PATH"] = self.dir + os.pathsep + os.environ["PATH"]
        os.environ["FAKE_PIDFILE"] = os.path.join(self.dir, "dumpcap.pid")
        os.environ.pop("FAKE_DUMPCAP", None)
        os.environ.pop("FAKE_WS_SECONDS", None)
        self.out = os.path.join(self.dir, "rec.pcapng")
        self.errors = []
        self.caps = []

    def tearDown(self):
        for c in self.caps:
            c.stop()
            c.done.wait(5)
        os.environ.clear()
        os.environ.update(self.saved)
        shutil.rmtree(self.dir, ignore_errors=True)

    def start(self, to_file=True):
        c = excapture.launch(GROUP, self.errors.append, out=self.out if to_file else None)
        self.caps.append(c)
        return c

    def wait_for(self, cond, secs=5):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if cond():
                return True
            time.sleep(0.05)
        return False

    def kill_dumpcap(self):
        self.assertTrue(self.wait_for(lambda: os.path.exists(os.environ["FAKE_PIDFILE"])))
        os.kill(int(open(os.environ["FAKE_PIDFILE"]).read()), signal.SIGKILL)

    def test_stop_is_quiet(self):
        c = self.start()
        self.assertTrue(self.wait_for(lambda: c.size() > 0))
        c.stop()
        self.assertTrue(c.done.wait(5))
        self.assertEqual(self.errors, [])
        self.assertFalse(c.early)

    def test_dumpcap_dying_is_noticed(self):
        c = self.start()
        self.assertTrue(self.wait_for(lambda: c.size() > 0))
        self.kill_dumpcap()
        self.assertTrue(c.done.wait(5), "capture ended but done was never set")
        self.assertTrue(c.early)
        self.assertTrue(self.errors)

    def test_clean_exit_on_its_own_is_reported(self):
        os.environ["FAKE_DUMPCAP"] = "exit"
        c = self.start()
        self.assertTrue(c.done.wait(8))
        self.assertTrue(c.early)
        self.assertEqual(len(self.errors), 1)
        self.assertTrue(self.errors[0].startswith("Recording stopped on its own (exit 0)"), self.errors)

    def test_wireshark_closing_is_quiet(self):
        os.environ["FAKE_WS_SECONDS"] = "1"
        c = self.start(to_file=False)
        self.assertTrue(c.done.wait(8))
        self.assertEqual(self.errors, [])
        self.assertFalse(c.early)

    def test_wireshark_mode_reports_dumpcap_dying(self):
        c = self.start(to_file=False)
        self.kill_dumpcap()
        self.assertTrue(c.done.wait(5))
        self.assertTrue(c.early)
        self.assertTrue(self.errors)


if __name__ == "__main__":
    unittest.main()
