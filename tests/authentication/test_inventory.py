import json
import tempfile
import unittest
from pathlib import Path
from inventory import MODULES, inventory, witness_matches

class InventoryTests(unittest.TestCase):
    def scan(self, text):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory)
            (package / "Cargo.toml").write_text('[package]\nversion = "0.0.0"\n')
            root = package / "src"
            root.mkdir()
            for module in MODULES:
                (root / f'{module}.rs').write_text(text if module == 'auth' else '')
            result = inventory(root)
            self.assertEqual(result['version'], '0.0.0')
            return result['requests']

    def test_broker_shapes_cannot_share_one_rejection(self):
        plan = json.loads(Path(__file__).with_name('coverage-plan.json').read_text())
        ssh = plan['auth::exchange_prt_for_refresh_token_jwt_bearer:POST:1']
        pop = plan['auth::exchange_prt_for_access_token_jwt_bearer:POST:1']
        row = dict(scenario='broker', method='POST', path='/tenant/oauth2/token', driver='libhimmelblau', status=400, **ssh['fields'])
        self.assertTrue(witness_matches(row, ssh))
        self.assertFalse(witness_matches(row, pop))
        probe = dict(row, scenario='rejections', driver='probe', **pop['fields'])
        self.assertTrue(witness_matches(probe, pop))
        self.assertFalse(witness_matches(dict(probe, token_type='ssh-cert'), pop))
        self.assertFalse(witness_matches(dict(row, signed_grant='device_auth'), ssh))

    def test_remote_ngc_witness_requires_standalone_sdk_origin(self):
        plan = json.loads(Path(__file__).with_name('coverage-plan.json').read_text())
        for key in ('auth::get_one_time_code:POST:1', 'auth::request_authorization_passwordless_internal:POST:1', 'auth::acquire_token_by_mfa_flow:POST:2'):
            case = plan[key]
            row = dict(scenario=case['scenario'],method=case['method'],path=case['path'],status=case['statuses'][0],driver=case['driver'],origin='sdk')
            self.assertTrue(witness_matches(row,case))
            self.assertFalse(witness_matches(dict(row,origin='installed'),case))
            row.pop('origin')
            self.assertFalse(witness_matches(row,case))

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

    def test_split_request_builder_is_counted_once_at_its_http_method(self):
        rows = self.scan('''fn authorize() {
            let mut req = self.client().get(url).header("User-Agent", "");
            if signed { req = req.header("credential", value); }
            let response = req.send().await?;
        }''')
        self.assertEqual([row['id'] for row in rows], ['auth::authorize:GET:1'])

    def test_unrelated_or_other_function_send_does_not_turn_lookup_into_http(self):
        self.assertEqual(self.scan('''fn f() {
            let req = map.get(key); other.send().await;
        }
        fn g() { req.send().await; }'''), [])

if __name__ == '__main__':
    unittest.main()
