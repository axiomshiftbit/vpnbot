import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import ci_public_output as gate
import ci_publish_bundle as bundle
import ci_diagnostics as diag


class PublicOutputTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.marker = 'fixture-only.invalid'
        self.file = self.root/'dictionary'
        self.file.write_text(self.marker+'\nhome-build\nhomewin\n')
        self.out = self.root/'outputs'
        self.env = dict(PATH=os.environ['PATH'], RUNNER_TEMP=str(self.root), GITHUB_OUTPUT=str(self.out),
                        VPNBOT_PRIVATE_MARKERS=str(self.file), GITHUB_STEP_SUMMARY=str(self.root/'summary'),
                        GITHUB_ENV=str(self.root/'environment'), ARTIFACT_NAME='fixture')

    def invoke(self,*args):
        p = subprocess.run([sys.executable,'-I','-B',str(gate.__file__),*args],env=self.env,capture_output=True)
        self.assertNotIn(self.marker.encode(),p.stderr+p.stdout)
        return p

    def shell(self,code):
        script=self.root/'step'
        script.write_text(code)
        return self.invoke('run',str(script))

    def test_failed_units_report_only_indices_from_the_checked_tree(self):
        tests = sorted(p.name for p in (ROOT/'tests').glob('*_test.*') if p.suffix in {'.php', '.py'})
        py = 'ci_public_output_test.py'
        php = 'backup_roundtrip_test.php'
        method = 'test_failed_units_report_only_indices_from_the_checked_tree'
        code = (f'echo "FAIL: {method} ({py[:-3]}.Case.{method})"\n'
                f'echo "BLOCK timeout {php}"\n'
                'echo "BLOCK unknown_test.php"\necho "raw diagnostic"\nexit 1')
        result = self.shell(code)
        self.assertEqual(result.returncode, 1)
        line = next(n for n,s in enumerate(Path(__file__).read_text().splitlines(),1) if 'def '+method+'(' in s)
        self.assertIn(f'Unit index {tests.index(py)+1} line {line}'.encode(), result.stdout)
        self.assertIn(f'Unit index {tests.index(php)+1} line 0'.encode(), result.stdout)
        for private in (b'_test.', method.encode(), b'raw diagnostic'):
            self.assertNotIn(private, result.stdout)
        self.assertNotIn(b'Unit index', self.shell(code.replace('raw diagnostic', self.marker)).stdout)

    def test_console_and_summary_are_private(self):
        p=self.shell('echo '+self.marker+' >&2\necho "raw diagnostic"\necho '+self.marker+' >> "$GITHUB_STEP_SUMMARY"\nexit 7')
        self.assertEqual(p.returncode,7)
        self.assertNotIn(b'raw diagnostic',p.stdout)
        self.assertIn(b'blocked log or summary: 2',p.stdout)
        self.assertFalse((self.root/'summary').exists())

    def test_safe_commands_survive(self):
        p=self.shell('echo "job=ok" >> "$GITHUB_OUTPUT"\necho "home-build homewin" >> "$GITHUB_STEP_SUMMARY"')
        self.assertEqual(p.returncode,0)
        self.assertEqual(self.out.read_text(),'job=ok\n')
        self.assertEqual((self.root/'summary').read_text(),'home-build homewin\n')

    def test_unsafe_commands_block_all_exports(self):
        p=self.shell('echo "job=ok" >> "$GITHUB_OUTPUT"\necho "NAME='+self.marker+'" >> "$GITHUB_ENV"')
        self.assertEqual(p.returncode,2)
        self.assertFalse(self.out.exists())
        self.assertFalse((self.root/'environment').exists())

    def test_cron_message_never_hides_an_assignment(self):
        line = b"error_log('ensureHtpasswd: " + b"fake-page password file created');"
        scan = lambda data: gate.layers.scan_bytes('',data,'output',set())
        self.assertFalse(scan(line))
        self.assertTrue(scan(line.replace(b'fake-page',b'unexpected')))
        self.assertTrue(scan(line + b' db_password' + b'=unexpected'))

    def test_no_policy_no_execution(self):
        self.file.unlink()
        self.assertEqual(self.shell('touch "$RUNNER_TEMP/executed"').returncode,2)
        self.assertFalse((self.root/'executed').exists())

    def stage(self,path):
        self.env['ARTIFACT_PATH']=str(path)
        return self.invoke('stage').returncode

    def test_only_checked_snapshot_uploaded(self):
        files=self.root/'result'
        files.mkdir()
        (files/'ok.json').write_text('{}')
        (files/'other.log').write_text(self.marker)
        self.assertEqual(self.stage(files/'*.json'),0)
        checked=Path(self.out.read_text().strip().split('=',1)[1])
        (files/'ok.json').write_text(self.marker)
        self.assertEqual((checked/'ok.json').read_text(),'{}')
        self.assertFalse((checked/'other.log').exists())

    def test_unsafe_files_and_names(self):
        f=self.root/'report.log'
        for data in [self.marker,'---'+'--BEGIN OPENSSH '+'PRIVATE KEY-----\n'+'A'*96,
                     'ghp_'+'A'*36,'password'+'=test123456']:
            f.write_text(data)
            self.assertEqual(self.stage(f),2)
        f.write_text('ok')
        link=self.root/'link'
        link.symlink_to(f)
        self.assertEqual(self.stage(link),2)
        self.assertEqual(self.stage(f.rename(self.root/self.marker)),2)
        self.assertFalse(self.out.exists())

    def test_archived_log_and_missing_layer(self):
        path=self.root/'report.zip'
        with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr('log',self.marker)
        self.assertEqual(self.stage(path),2)
        pack=self.root/'client-image.tar'
        with tarfile.open(pack,'w') as archive:
            data=b'[{"Layers":["absent.tar"]}]'
            info=tarfile.TarInfo('manifest.json')
            info.size=len(data)
            archive.addfile(info,io.BytesIO(data))
        self.assertEqual(self.stage(pack),2)
        self.assertFalse(self.out.exists())

    def test_diagnostics_checked_before_encryption(self):
        with patch.object(diag,'collect',return_value=({'report':self.marker.encode()},{})), \
             patch.object(gate,'policy',return_value=(set(),gate.layers.markers(self.file))), patch.object(diag,'encrypt') as encrypt:
            mask=os.umask(0o077)
            try:
                diag.main(['--certificate','unused','--output',str(self.out)])
            finally:
                os.umask(mask)
            encrypt.assert_not_called()

    def test_envelope_blocked_before_push(self):
        with patch.object(bundle.layers,'scan_archive',return_value=([('finding',)],1)), \
             patch.object(bundle,'policy',return_value=(set(),None)),patch.object(bundle.subprocess,'run') as push:
            with self.assertRaises(ValueError):bundle.publish_envelope(self.out,'invalid')
            push.assert_not_called()

    def test_envelope_passes_exact_receipt_to_uploader(self):
        digest = 'sha256:' + '0'*64
        def checked(path,allowed,private,receipt):
            receipt.update(digest=digest,sha256='1'*64)
            return [],1
        with patch.object(bundle.layers,'scan_archive',checked),patch.object(bundle,'policy',return_value=(set(),None)), \
             patch.dict(os.environ,{'GH_TOKEN':'','GITHUB_ACTOR':'fixture'},clear=True),patch.object(bundle.subprocess,'run') as push:
            bundle.publish_envelope(self.out,'example.invalid/fixture')
            self.assertEqual(push.call_args.kwargs['env']['OCI_BUILD_DIGEST'],digest)
            self.assertIn(digest,push.call_args.kwargs['env']['OCI_SCAN_RECEIPT'])

    def test_workflow_guards(self):
        for p in (ROOT/'.github/workflows').glob('*.yml'):
            w=yaml.safe_load(p.read_text())
            self.assertIn('ci_public_output.py run {0}',w['defaults']['run']['shell'])
            for job in w['jobs'].values():
                for step in job.get('steps',[]):
                    self.assertNotIn('shell',step)
                    self.assertFalse(step.get('uses','').startswith(('actions/upload-artifact@','docker/bake-action@')))
        uploads=yaml.safe_load((ROOT/'.github/actions/upload-artifact/action.yml').read_text())['runs']['steps']
        checked=next(i for i,s in enumerate(uploads) if s.get('id')=='checked')
        sends=[(i,s) for i,s in enumerate(uploads) if s.get('uses','').startswith('actions/upload-artifact@')]
        self.assertEqual(len(sends),4)
        for i,s in sends:
            self.assertGreater(i,checked)
            self.assertEqual(s['with']['path'],'${{ steps.checked.outputs.path }}')
