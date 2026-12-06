"""Check navigation and release hooks in the published HTML files."""
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

DOCS = Path(__file__).resolve().parents[1] / 'docs'
OVERVIEW = 'https://frank.cloud/projects/keymelier'


class Document(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.links = set()
        self.ids = set()
        self.attributes = set()
        self.scripts = set()
        self.feed(path.read_text(encoding='utf8'))
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.attributes.update(attrs)
        if 'id' in attrs:
            self.ids.add(attrs['id'])
        if tag == 'a' and attrs.get('href'):
            self.links.add(attrs['href'])
        if tag == 'script' and attrs.get('src'):
            self.scripts.add(attrs['src'])


class NavigationTests(unittest.TestCase):
    def test_overview_and_download_navigation(self):
        home = Document(DOCS / 'index.html')
        self.assertTrue({'privacy', 'signing'} <= home.ids)
        self.assertIn('latest.js', home.scripts)
        self.assertTrue((DOCS / 'latest.js').is_file())
        self.assertTrue({'data-latest-version', 'data-latest-downloads'} <= home.attributes)
        self.assertTrue({OVERVIEW, 'guide.html', 'hardware.html',
                         'https://github.com/FiraSenax/KeyMelier/releases/latest'} <= home.links)
        for name in ('guide.html', 'hardware.html'):
            self.assertTrue({OVERVIEW, 'index.html'} <= Document(DOCS / name).links, name)

    def test_local_links_and_fragments(self):
        docs = {p.resolve(): Document(p) for p in DOCS.glob('*.html')}
        for page, doc in docs.items():
            for href in sorted(doc.links):
                parts = urlsplit(href)
                if parts.netloc or parts.scheme:
                    continue
                with self.subTest(page=page.name, href=href):
                    target = (page.parent / unquote(parts.path)).resolve() if parts.path else page
                    if target.is_dir():
                        target = target / 'index.html'
                    self.assertIn(DOCS, target.parents)
                    self.assertTrue(target.is_file())
                    if parts.fragment and target.suffix == '.html':
                        table = docs[target] if target in docs else Document(target)
                        self.assertIn(unquote(parts.fragment), table.ids)
