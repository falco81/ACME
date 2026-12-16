#!/usr/bin/env python3
"""The pages' looks (1.0.195, docs/ui.md): Classic as before, and Spectro - the spectro-ui fork's -
with its own copy of every stylesheet, chosen for everybody (ui_look, ui_theme) or by a person.

    python3 test/test_ui_looks.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402  (what the tests make taken away at exit, also when stopped)
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix='acme-looks-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP)
sys.path.insert(0, ROOT)
import acmelib.engine as E  # noqa: E402

ASSETS = os.path.join(ROOT, 'web', 'assets')
SPECTRO = os.path.join(ASSETS, 'looks', 'spectro')


def read(*p):
    with open(os.path.join(ROOT, *p), encoding='utf-8') as f:
        return f.read()


class Sheets(unittest.TestCase):
    def test_every_classic_sheet_has_a_spectro_copy(self):
        for f in os.listdir(ASSETS):
            if f.endswith('.css'):
                self.assertTrue(os.path.isfile(os.path.join(SPECTRO, f)), f)

    def test_the_copies_are_in_step(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'look_sync.py'), '--check'],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_no_conflict_left(self):
        for f in os.listdir(SPECTRO):
            with open(os.path.join(SPECTRO, f), encoding='utf-8') as fh:
                text = fh.read()
            self.assertNotRegex(text, r'(?m)^(<<<<<<<|>>>>>>>) ', f)

    def test_spectro_names_no_colour_of_its_own(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'ui_lint.py')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:])

    def test_every_spectro_colour_has_a_light_and_a_dark_value(self):
        theme = read('web', 'assets', 'looks', 'spectro', 'theme.css')
        for name, value in re.findall(r'(--(?:surface|text|brand|status|cat|border)[\w-]*)\s*:\s*([^;]+);', theme):
            self.assertTrue(value.strip().startswith('light-dark('), name)

    def test_the_faces_are_here_and_found(self):
        theme = read('web', 'assets', 'looks', 'spectro', 'theme.css')
        for face in re.findall(r'url\("([^"]+\.woff2)"\)', theme):
            self.assertTrue(os.path.isfile(os.path.normpath(os.path.join(SPECTRO, face))), face)

    def test_the_classic_palette_is_kept(self):
        """Classic is as before: its own colours, no theme.css in front."""
        self.assertIn('--bg:#0d1117', read('web', 'assets', 'acme.css'))


class Sync(unittest.TestCase):
    def test_a_classic_change_reaches_the_copy(self):
        work = tempfile.mkdtemp(prefix='acme-looksync-')
        try:
            for d in ('web/assets/looks/spectro', 'tools/looks/spectro/base', 'tools'):
                os.makedirs(os.path.join(work, d), exist_ok=True)
            shutil.copy(os.path.join(ROOT, 'tools', 'look_sync.py'), os.path.join(work, 'tools'))
            base = '.a{color:var(--tx)}\n\n.b{padding:4px}\n\n.c{margin:0}\n'
            spectro = '.a{color:var(--text-primary)}\n\n.b{padding:4px}\n\n.c{margin:0}\n'
            for path, text in (('tools/looks/spectro/base/x.css', base),
                               ('web/assets/looks/spectro/x.css', spectro),
                               ('web/assets/x.css', base + '\n.d{gap:2px}\n'),
                               ('web/assets/y.css', '.y{top:0}\n')):
                with open(os.path.join(work, path), 'w') as f:
                    f.write(text)
            subprocess.run(['git', 'init', '-q'], cwd=work, check=True)
            tool = os.path.join(work, 'tools', 'look_sync.py')
            self.assertEqual(subprocess.run([sys.executable, tool, '--check'], cwd=work,
                                            capture_output=True).returncode, 1)
            r = subprocess.run([sys.executable, tool], cwd=work, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(work, 'web/assets/looks/spectro/x.css')) as f:
                got = f.read()
            self.assertIn('var(--text-primary)', got)      # the look's own change kept
            self.assertIn('.d{gap:2px}', got)               # the classic change taken
            self.assertTrue(os.path.isfile(os.path.join(work, 'web/assets/looks/spectro/y.css')))
            self.assertEqual(subprocess.run([sys.executable, tool, '--check'], cwd=work,
                                            capture_output=True).returncode, 0)
        finally:
            shutil.rmtree(work, ignore_errors=True)


class Choice(unittest.TestCase):
    def test_defaults_are_classic_dark(self):
        self.assertEqual(E.DEFAULTS['ui_look'], 'classic')
        self.assertEqual(E.DEFAULTS['ui_theme'], 'dark')

    def test_kept_with_the_account_and_only_known_ones(self):
        st = E.Storage(E.open_db())
        self.assertEqual(st.clean_prefs({'look': 'spectro', 'theme': 'light'}),
                         {'look': 'spectro', 'theme': 'light'})
        self.assertEqual(st.clean_prefs({'look': '', 'theme': ''}), {'look': '', 'theme': ''})
        for bad in ({'look': 'pink'}, {'theme': 'sepia'}):
            with self.assertRaises(ValueError):
                st.clean_prefs(bad)


class Pages(unittest.TestCase):
    def test_head_and_links_follow_the_look(self):
        page = read('web', 'acme-page.php')
        self.assertIn("acme_css('theme.css', 'spectro', $base)", page)
        self.assertLess(page.index("acme_css('theme.css'"), page.index("acme_css('acme.css'"))
        admin = read('web', 'admin', 'index.php')
        self.assertNotIn('href="/assets/', admin)
        self.assertIn("acme_head($title, $lang, $load, $nonce, '/', $look)", admin)
        self.assertIn('data-look="<?= h($look[\'look\']) ?>"', read('web', 'index.php'))

    @unittest.skipUnless(shutil.which('php'), 'no php')
    def test_acme_css_paths(self):
        code = ("define('ACME_VERSION','t'); function acme_https(){return false;} "
                "$s = file_get_contents('%s'); preg_match('/function acme_css.*?\\n}\\n/s', $s, $m); eval($m[0]); "
                "echo acme_css('certs.css', 'classic'), ' ', acme_css('certs.css', 'spectro'), ' ', "
                "acme_css('nope.css', 'spectro');" % os.path.join(ROOT, 'web', 'acme-page.php').replace("'", "\\'"))
        r = subprocess.run(['php', '-r', code], capture_output=True, text=True,
                           cwd=os.path.join(ROOT, 'web'))
        a, b, c = r.stdout.split()
        self.assertTrue(a.startswith('/assets/certs.css?v='), a)
        self.assertTrue(b.startswith('/assets/looks/spectro/certs.css?v='), b)
        self.assertTrue(c.startswith('/assets/nope.css?v='), c)

    @unittest.skipUnless(shutil.which('php'), 'no php')
    def test_own_look_from_any_prefs(self):
        """An account's empty prefs come as an object: read as nothing, never as an array (a
        page that read it as one stopped with a fatal error)."""
        code = ("$s = file_get_contents('%s'); preg_match('/function acme_look_own.*?\\n}\\n/s', $s, $m); eval($m[0]); "
                "echo json_encode([acme_look_own(null), acme_look_own(['prefs' => new stdClass()]), "
                "acme_look_own(['prefs' => ['look' => 'spectro', 'theme' => 'light']]), "
                "acme_look_own(['prefs' => ['look' => 'pink']])]);"
                % os.path.join(ROOT, 'web', 'acme-page.php').replace("'", "\\'"))
        r = subprocess.run(['php', '-r', code], capture_output=True, text=True)
        import json
        got = json.loads(r.stdout)
        self.assertEqual(got[0], {'look': '', 'theme': ''})
        self.assertEqual(got[1], {'look': '', 'theme': ''})
        self.assertEqual(got[2], {'look': 'spectro', 'theme': 'light'})
        self.assertEqual(got[3], {'look': '', 'theme': ''})


if __name__ == '__main__':
    unittest.main(verbosity=2)
