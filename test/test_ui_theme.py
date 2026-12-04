#!/usr/bin/env python3
"""The pages' look (docs/ui.md): one set of tokens in theme.css, loaded first, a colour scheme
a person chooses, and no stylesheet with a colour, size or radius of its own.

    python3 test/test_ui_theme.py
"""
import os
import re
import subprocess
import sys
import tempfile
try:
    import tmpclean  # noqa: F401,E402  (what the tests make taken away at exit, also when stopped)
except ImportError:
    from test import tmpclean  # noqa: F401,E402
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix='acme-theme-')
with open(os.path.join(TMP, 'config.json'), 'w') as f:
    f.write('{}')
os.environ.update(ACME_CONFIG=os.path.join(TMP, 'config.json'), ACME_STATE=TMP, ACME_RUN=TMP,
                  ACME_LOGDIR=TMP)
sys.path.insert(0, ROOT)
import acmelib.engine as E  # noqa: E402


def read(*p: str) -> str:
    with open(os.path.join(ROOT, *p), encoding='utf-8') as f:
        return f.read()


class Tokens(unittest.TestCase):
    def test_every_colour_has_a_light_and_a_dark_value(self) -> None:
        theme = read('web', 'assets', 'theme.css')
        for name, value in re.findall(r'(--(?:surface|text|brand|status|cat|border)[\w-]*)\s*:\s*([^;]+);',
                                      theme):
            self.assertTrue(value.strip().startswith('light-dark('), name)

    def test_the_old_palette_is_gone_from_acme_css(self) -> None:
        css = read('web', 'assets', 'acme.css')
        self.assertNotIn('--bg:#0d1117', css)
        self.assertNotIn('--panel:#161b22', css)

    def test_the_faces_are_served_from_here(self) -> None:
        for face in ('zalando-sans.woff2', 'roboto-mono.woff2'):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, 'web', 'assets', 'fonts', face)), face)

    def test_no_stylesheet_says_a_colour_of_its_own(self) -> None:
        got = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'ui_lint.py')],
                             capture_output=True, text=True)
        self.assertEqual(got.returncode, 0, got.stdout[-2000:])


class Pages(unittest.TestCase):
    def test_theme_css_comes_before_acme_css(self) -> None:
        head = read('web', 'acme-page.php')
        self.assertLess(head.index("assets/theme.css?v="), head.index("assets/acme.css?v="))

    def test_both_pages_carry_the_scheme(self) -> None:
        for page in (('web', 'admin', 'index.php'), ('web', 'index.php')):
            src = read(*page)
            self.assertIn('data-theme="<?= h($theme) ?>"', src, page)
            self.assertIn("acme_head($title, $lang, $load, $nonce, '/', $theme)", src, page)

    def test_the_switch_is_in_the_account_dialog(self) -> None:
        js = read('web', 'assets', 'admin.js')
        self.assertIn("api('prefs', {theme: want})", js)
        self.assertIn("[['dark', 'Dark'], ['light', 'Light'], ['system', 'As the device']]", js)


class Choice(unittest.TestCase):
    def test_kept_with_the_account_and_only_known_ones(self) -> None:
        st = E.Storage(E.open_db())
        for theme in ('dark', 'light', 'system'):
            self.assertEqual(st.clean_prefs({'theme': theme}), {'theme': theme})
        with self.assertRaises(ValueError):
            st.clean_prefs({'theme': 'pink'})
        self.assertIn("('hload', 'hpanel', 'theme')",
                      read('acmelib', 'engine', '355_editing_the_columns_switched.py'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
