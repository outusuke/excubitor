# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture engine tests. Stand-in pkexec, nft, ss, dumpcap and wireshark scripts: no root needed.

    python3 -m unittest discover tests
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import excapture  # noqa: E402

# the wireshark stand-in outlives its input, like the real one
STUBS = {
    "pkexec": 'exec "$@"\n',
    "nft": 'case "$*" in\n'
           '  "-f -") cat > "${FAKE_NFT_RULES:-/dev/null}";;\n'
           '  "list ruleset") printf "%s\\n" "$FAKE_NFT_LISTING";;\n'
           'esac\n',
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
        os.environ["EXCEPTOR_LOCK"] = os.path.join(self.dir, "lock")
        os.environ["FAKE_NFT_RULES"] = os.path.join(self.dir, "rules.nft")
        os.environ["FAKE_NFT_LISTING"] = ""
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

    def loaded_rules(self):
        self.assertTrue(self.wait_for(lambda: os.path.exists(os.environ["FAKE_NFT_RULES"])
                                      and os.path.getsize(os.environ["FAKE_NFT_RULES"]) > 0))
        return open(os.environ["FAKE_NFT_RULES"]).read()

    def test_first_capture_takes_the_lowest_mark_bit(self):
        self.start()
        rules = self.loaded_rules()
        self.assertIn("0x14e43", rules)
        self.assertNotIn("@MARK@", rules)

    def test_a_capture_skips_mark_bits_already_in_use(self):
        os.environ["FAKE_NFT_LISTING"] = "ct mark set ct mark | 0x00014e43\nct mark set ct mark | 0x00034e43"
        self.start()
        rules = self.loaded_rules()
        self.assertIn("0x44e43", rules)
        self.assertNotIn("0x14e43", rules)
        self.assertNotIn("0x24e43", rules)

    def test_all_mark_bits_taken_is_reported(self):
        os.environ["FAKE_NFT_LISTING"] = "ct mark set ct mark | 0xffff4e43"
        c = self.start()
        self.assertTrue(c.done.wait(5))
        self.assertTrue(any("too many captures" in e for e in self.errors), self.errors)

    def hide(self, *names):
        real = shutil.which
        return mock.patch.object(shutil, "which", lambda n, *a, **k: None if n in names else real(n, *a, **k))

    def test_recording_does_not_need_wireshark(self):
        with self.hide("wireshark"):
            c = self.start()
        self.assertTrue(self.wait_for(lambda: c.size() > 0))
        c.stop()
        self.assertTrue(c.done.wait(5))
        self.assertEqual(self.errors, [])

    def test_opening_wireshark_needs_it(self):
        with self.hide("wireshark"), self.assertRaises(excapture.Missing):
            self.start(to_file=False)

    def test_missing_pkexec_is_explained(self):
        with self.hide("pkexec"), self.assertRaisesRegex(excapture.Missing, "pkexec not found"):
            self.start()
        self.assertFalse(os.path.exists(self.out))


class ScopeTest(unittest.TestCase):
    def test_scope_is_found_past_sub_cgroups(self):
        scope = "user.slice/user-1000.slice/user@1000.service/user.slice/libpod-0123456789abcdef.scope"
        self.assertEqual(excapture.scope_of(scope + "/container"), scope)
        self.assertEqual(excapture.scope_of(scope), scope)

    def test_app_scope_and_service_are_their_own(self):
        self.assertEqual(excapture.scope_of("user.slice/app-gnome-foo-123.scope"), "user.slice/app-gnome-foo-123.scope")
        self.assertEqual(excapture.scope_of("system.slice/foo.service"), "system.slice/foo.service")

    def test_shared_scopes_and_plain_cgroups_are_not_an_app(self):
        for path in ("user.slice/session-3.scope", "user.slice/session-3.scope/x", "init.scope",
                     "user.slice/user-1000.slice/user@1000.service/app.slice/x/y",
                     "system.slice/foo.service/sub", "", None):
            self.assertIsNone(excapture.scope_of(path), path)


class RefreshTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.bwrap = os.path.join(self.dir, "bwrap")
        shutil.copy("/bin/sh", self.bwrap)
        self.proc = subprocess.Popen([self.bwrap, "-c", "sleep 30 & while read x; do sleep 30 & done; wait"],
                                     stdin=subprocess.PIPE)

    def tearDown(self):
        self.proc.stdin.close()
        self.proc.kill()
        self.proc.wait()
        subprocess.run(["pkill", "-P", str(self.proc.pid)], check=False)
        shutil.rmtree(self.dir, ignore_errors=True)

    def children(self):
        out = subprocess.run(["pgrep", "-P", str(self.proc.pid)], capture_output=True, text=True).stdout
        return {int(p) for p in out.split()}

    def test_refresh_includes_processes_forked_since_the_scan(self):
        deadline = time.monotonic() + 5
        while not self.children() and time.monotonic() < deadline:
            time.sleep(0.05)
        g = excapture.group_for_pids({self.proc.pid})[0]
        self.assertEqual(g["kind"], "bwrap")
        self.proc.stdin.write(b"\n")
        self.proc.stdin.flush()
        deadline = time.monotonic() + 5
        while len(self.children()) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        new = self.children() - set(g["pids"])
        self.assertTrue(new, "no new process appeared")
        fresh = excapture.refresh(g)
        self.assertTrue(new <= set(fresh["pids"]))
        self.assertTrue(set(g["pids"]) <= set(fresh["pids"]))

    def test_refresh_keeps_the_group_when_everything_is_gone(self):
        g = {"name": "gone", "pids": [2 ** 22 + 1], "conns": 0, "sandbox": False, "cg": None, "kind": "name"}
        self.assertIs(excapture.refresh(g), g)


if __name__ == "__main__":
    unittest.main()
