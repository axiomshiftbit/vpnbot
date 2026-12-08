"""ocserv worker signal stack: since 1.6.1 upstream allocates at least 64 KiB
(996bc83e). With musl's constant 8 KiB SIGSTKSZ the kernel rejects sigaltstack
on CPUs with a large signal frame (AMX; seen on GitHub runners as
"sigaltstack: Out of memory"), the worker exits and clients get a TLS EOF.
Up to 1.6.0 the image applied a backport; it is gone, so an older pin would
bring the failure back."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OcservSigaltstackPatchTest(unittest.TestCase):
    def test_pinned_release_carries_the_signal_stack_fix(self):
        pins = {(ROOT / '.env').read_text(), (ROOT / 'dockerfile/ocserv.dockerfile').read_text()}
        for text in pins:
            version = re.search(r'^(?:ARG )?OCSERV_VERSION=(\S+)$', text, re.M).group(1)
            self.assertGreaterEqual(tuple(map(int, version.split('.'))), (1, 6, 1))

    def test_the_old_backport_is_not_applied(self):
        dockerfile = (ROOT / 'dockerfile/ocserv.dockerfile').read_text()
        self.assertNotIn('ocserv-sigaltstack.patch', dockerfile)
        self.assertFalse((ROOT / 'dockerfile/ocserv-sigaltstack.patch').exists())


if __name__ == '__main__':
    unittest.main()
