"""Исполнение обоих реальных JS-шаблонов PAC: все границы DNS-меток."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'app/updatepac.php'


@unittest.skipUnless(shutil.which('node') and shutil.which('php'), 'нужны PHP и Node для исполнения PAC')
class PacSuffixTests(unittest.TestCase):
    def evaluate(self, domains, hosts):
        generate = """
require 'bot.php';
require 'updatepac.php';
$bot = (new ReflectionClass(Bot::class))->newInstanceWithoutConstructor();
$rules = [];
foreach (json_decode(stream_get_contents(STDIN)) as $entry) pacAddRule($bot, $rules, $entry);
echo json_encode([pacScript($rules, false), pacScript($rules, true)], JSON_THROW_ON_ERROR);
"""
        result = subprocess.run(['php', '-r', generate], cwd=SOURCE.parent, input=json.dumps(domains),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        scripts = json.loads(result.stdout)
        program = '''const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const result=input.scripts.map(source=>{const ctx=vm.createContext({});vm.runInContext(source,ctx,{timeout:1000});
return input.hosts.map(host=>{ctx.host=host;return String(vm.runInContext('FindProxyForURL("https://"+host+"/",host)',ctx,{timeout:1000}));});});
process.stdout.write(JSON.stringify(result));'''
        result = subprocess.run(['node', '-e', program], input=json.dumps({'scripts': scripts, 'hosts': hosts}),
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_every_suffix_boundary_in_both_modes(self):
        for suffix in ('example.com', 'b.example.com', 'c.b.example.com', 'custom.example.net'):
            hosts = [suffix, 'x.' + suffix, 'y.x.' + suffix, 'z.y.x.' + suffix,
                     'not' + suffix, suffix + '.other.test', 'x.' + suffix.split('.', 1)[1]]
            direct, reverse = self.evaluate([suffix], hosts)
            for index, host in enumerate(hosts):
                with self.subTest(suffix=suffix, host=host):
                    matched = index < 4
                    self.assertEqual(direct[index].startswith('SOCKS5'), matched)
                    self.assertEqual(reverse[index] == 'DIRECT', matched)

    def test_unrelated_custom_domains_keep_their_routes(self):
        hosts = ['x.b.example.com', 'a.private.example.net', 'other.example.com', 'private.example.net.other.test']
        direct, reverse = self.evaluate(['b.example.com', 'private.example.net'], hosts)
        self.assertEqual([x.startswith('SOCKS5') for x in direct], [True, True, False, False])
        self.assertEqual([x == 'DIRECT' for x in reverse], [True, True, False, False])


    def check_routes(self, rules, good, bad):
        direct, reverse = self.evaluate(rules, good + bad)
        expected = [True] * len(good) + [False] * len(bad)
        self.assertEqual([x == 'SOCKS5 ~address~:~port~; DIRECT' for x in direct], expected)
        self.assertEqual([x == 'DIRECT' for x in reverse], expected)

    def test_prefixes_and_literal_data(self):
        self.check_routes(
            ['full:example.com', 'domain:vk.com', 'keyword:Reddit', r'regexp:^ads[0-9]{1,3}\.ru$',
             'regexp:^two  spaces,ok$', r'regexp:(?i)^XYZ\.org$', 'regexp:^[', "regexp:^a'bc$",
             'regexp:^~address~$', 'full:constructor', 'domain:__proto__'],
            ['example.com.', 'VK.COM.', 'sub.vk.com', 'a.reddit.test', 'ads24.ru', 'two  spaces,ok',
             'xyz.org', "a'bc", '~address~', 'constructor', 'sub.__proto__'],
            ['www.example.com', 'notvk.com', 'vk.com.other.test', 'ads1234.ru', 'two spaces,ok', 'somewhere.test'])

    def test_ip_boundaries(self):
        self.check_routes(
            ['192.0.2.4', '198.51.100.129/25', '2001:db8::8/127', '2001:db8:1::8', '::ffff:192.0.2.11'],
            ['192.0.2.4', '198.51.100.128', '198.51.100.255', '[2001:db8::9]', '2001:db8:1:0:0:0:0:8',
             '::ffff:c000:20b', '::ffff:192.0.2.11'],
            ['192.0.2.40', '198.51.100.127', '2001:db8::a', '2001:db8:1::7', '::ffff:192.0.2.12'])
        self.check_routes(['0.0.0.0/0'], ['203.0.113.1'], ['::1', 'domain.test', '999.1.1.1'])
        self.check_routes(['::/0'], ['::1', '::'], ['203.0.113.1', 'domain.test', '12::34::56'])


if __name__ == '__main__':
    unittest.main()
