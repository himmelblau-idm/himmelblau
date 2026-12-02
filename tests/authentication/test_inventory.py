import tempfile
import unittest
from pathlib import Path
from inventory import MODULES, inventory

class InventoryTests(unittest.TestCase):
    def scan(self, text):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory)
            (package / "Cargo.toml").write_text('[package]\nversion = "0.0.0"\n')
            root = package / "src"
            root.mkdir()
            for module in MODULES:
                (root / f'{module}.rs').write_text(text if module == 'auth' else '')
            return inventory(root)['requests']

    def test_content_type_semicolon_does_not_hide_a_request(self):
        rows = self.scan('fn sign_in() { client.post(url).header("Content-Type", "application/json; charset=utf-8").send().await; }')
        self.assertEqual([row['id'] for row in rows], ['auth::sign_in:POST:1'])

    def test_quote_character_literal_does_not_mask_following_code(self):
        rows = self.scan('fn sign_in() { let quote = \'"\'; client.post("https://example.test").send().await; }')
        self.assertEqual(len(rows), 1)

    def test_comments_and_string_examples_are_not_http_requests(self):
        self.assertEqual(self.scan('fn f() { /* client.post(url).send(); */ let x = r#"client.get(url).send();"#; }'), [])

    def test_non_http_map_lookup_and_test_module_are_not_inventory(self):
        rows = self.scan('fn f() { map.get(key); client.get(url).send(); }\n#[cfg(test)]\nmod tests { fn t(){client.post(url).send();} }')
        self.assertEqual([row['id'] for row in rows], ['auth::f:GET:1'])

if __name__ == '__main__':
    unittest.main()
