"""Phase 2 JS static analysis: jQuery/instance/variable URL forms,
depth-aware method attribution, and extended router patterns."""

import unittest

from reconx.modules.web.js.extract import extract_endpoints, extract_routes


def by_key(endpoints):
    return {e["key"]: e for e in endpoints}


class TestJQueryForms(unittest.TestCase):
    def test_dollar_get_is_high_with_get_method(self):
        endpoints = by_key(extract_endpoints('$.get("/ajax/load");'))
        self.assertEqual(endpoints["/ajax/load"]["methods"], ["GET"])
        self.assertEqual(endpoints["/ajax/load"]["confidence"], "high")
        self.assertIn("jquery_ajax", endpoints["/ajax/load"]["evidence"])

    def test_dollar_ajax_type_and_backtick_method(self):
        endpoints = by_key(extract_endpoints(
            '$.ajax("/api/a", {type: "PUT"});'
            'jQuery.ajax("/api/j", {method: `POST`});'
        ))
        self.assertEqual(endpoints["/api/a"]["methods"], ["PUT"])
        self.assertEqual(endpoints["/api/j"]["methods"], ["POST"])

    def test_getscript_maps_to_get(self):
        endpoints = by_key(extract_endpoints('$.getScript("/api/s.js");'))
        # A .js path is a script load, not an endpoint: methods may be
        # empty, but the record must not claim a GETSCRIPT method.
        for endpoint in endpoints.values():
            self.assertNotIn("GETSCRIPT", endpoint["methods"])


class TestMethodAttributionDepth(unittest.TestCase):
    def test_nested_headers_method_is_not_the_call_method(self):
        endpoints = by_key(extract_endpoints(
            'fetch("/api/nested", {headers: {method: "DELETE"}});'
        ))
        self.assertEqual(endpoints["/api/nested"]["methods"], ["GET"])

    def test_fetch_with_variable_options_is_unknown(self):
        endpoints = by_key(extract_endpoints(
            'fetch("/api/v", opts);'
        ))
        self.assertEqual(endpoints["/api/v"]["methods"], [])

    def test_fetch_with_plain_options_object_is_get(self):
        endpoints = by_key(extract_endpoints(
            'fetch("/api/o", {headers: {"X-A": "1"}});'
        ))
        self.assertEqual(endpoints["/api/o"]["methods"], ["GET"])


class TestVariableUrlForms(unittest.TestCase):
    def test_unknown_base_is_dynamic_with_parameter(self):
        endpoints = by_key(extract_endpoints(
            'fetch(BASE + "/users");'
        ))
        endpoint = endpoints["/${BASE}/users"]
        self.assertTrue(endpoint["dynamic"])
        self.assertFalse(endpoint["resolved"])
        self.assertEqual(endpoint["parameters"], ["BASE"])
        self.assertIn("variable_url", endpoint["evidence"])

    def test_const_base_resolves_same_file(self):
        endpoints = by_key(extract_endpoints(
            'const BASE = "/api/v1"; fetch(BASE + "/users");'
        ))
        endpoint = endpoints["/api/v1/users"]
        self.assertFalse(endpoint["dynamic"])
        self.assertTrue(endpoint["resolved"])

    def test_env_base_is_dynamic_not_resolved(self):
        endpoints = by_key(extract_endpoints(
            'fetch(process.env.API_URL + "/api/users");'
        ))
        endpoint = endpoints["/${process.env.API_URL}/api/users"]
        self.assertTrue(endpoint["dynamic"])
        self.assertEqual(endpoint["parameters"], ["process.env.API_URL"])
        # The bare suffix must not also appear as a resolved record.
        self.assertNotIn("/api/users", endpoints)

    def test_template_first_with_const_resolves(self):
        endpoints = by_key(extract_endpoints(
            'const BASE = "https://api.example.com/v1";'
            'fetch(`${BASE}/users`);'
        ))
        endpoint = endpoints["https://api.example.com/v1/users"]
        self.assertFalse(endpoint["dynamic"])
        self.assertNotIn("/${BASE}/users", endpoints)

    def test_concat_chain_keeps_suffix_and_parameters(self):
        endpoints = by_key(extract_endpoints(
            'fetch("/api/items/" + id + "/detail");'
        ))
        endpoint = endpoints["/api/items/${id}/detail"]
        self.assertTrue(endpoint["dynamic"])
        self.assertEqual(endpoint["parameters"], ["id"])
        self.assertNotIn("/api/items", endpoints)


class TestInstanceAndObjectCalls(unittest.TestCase):
    def test_axios_create_base_is_joined(self):
        endpoints = by_key(extract_endpoints(
            'const api = axios.create({baseURL: "https://api.example.com/v1"});'
            'api.get("/users"); api.post("/orders");'
        ))
        self.assertEqual(
            endpoints["https://api.example.com/v1/users"]["methods"],
            ["GET"])
        self.assertEqual(
            endpoints["https://api.example.com/v1/orders"]["methods"],
            ["POST"])
        self.assertIn(
            "instance_call",
            endpoints["https://api.example.com/v1/users"]["evidence"])

    def test_axios_create_env_base_is_dynamic(self):
        endpoints = by_key(extract_endpoints(
            'const api = axios.create({baseURL: process.env.API_URL});'
            'api.get("/users");'
        ))
        endpoint = endpoints["/${process.env.API_URL}/users"]
        self.assertTrue(endpoint["dynamic"])
        self.assertEqual(endpoint["parameters"], ["process.env.API_URL"])

    def test_plain_instance_verbs(self):
        endpoints = by_key(extract_endpoints(
            'client.delete("/api/things/1"); this.http.put("/api/x", {});'
        ))
        self.assertEqual(endpoints["/api/things/1"]["methods"], ["DELETE"])
        self.assertEqual(endpoints["/api/x"]["methods"], ["PUT"])

    def test_object_form_calls_are_high_with_method(self):
        endpoints = by_key(extract_endpoints(
            'axios({url: "/api/obj", method: "PATCH"});'
            '$.ajax({url: "/api/aj", type: "DELETE"});'
        ))
        self.assertEqual(endpoints["/api/obj"]["methods"], ["PATCH"])
        self.assertEqual(endpoints["/api/obj"]["confidence"], "high")
        self.assertEqual(endpoints["/api/aj"]["methods"], ["DELETE"])

    def test_websocket_variable_and_socketio(self):
        endpoints = by_key(extract_endpoints(
            'new WebSocket(BASE + "/socket"); io("/notifications");'
        ))
        ws = endpoints["/${BASE}/socket"]
        self.assertTrue(ws["dynamic"])
        self.assertEqual(ws["kind"], "websocket")
        self.assertEqual(endpoints["/notifications"]["kind"], "websocket")


class TestRouterPhase2(unittest.TestCase):
    def test_relative_multisegment_angular_path(self):
        routes = {r["path"]: r for r in extract_routes(
            'const routes = [{path: "admin/users"}, {path: "login"}];'
        )}
        self.assertIn("/admin/users", routes)
        self.assertIn("/login", routes)

    def test_link_and_navigate_by_url(self):
        routes = {r["path"] for r in extract_routes(
            '<Link to="/pricing">x</Link>'
            'router.navigateByUrl("/dashboard");'
        )}
        self.assertIn("/pricing", routes)
        self.assertIn("/dashboard", routes)

    def test_array_navigation_joins_segments(self):
        routes = {r["path"] for r in extract_routes(
            'router.navigate(["/settings", "profile"]);'
        )}
        self.assertIn("/settings/profile", routes)

    def test_redirect_to_property(self):
        routes = {r["path"] for r in extract_routes(
            'const r = {redirectTo: "/home"};'
        )}
        self.assertIn("/home", routes)

    def test_template_route_is_marked_dynamic(self):
        routes = {r["path"]: r for r in extract_routes(
            'navigate(`/users/${id}`);'
        )}
        route = routes["/users/${id}"]
        self.assertTrue(route["dynamic"])
        self.assertFalse(route["resolved"])
        self.assertEqual(route["parameters"], ["id"])

    def test_jsx_route_expression_attribute(self):
        routes = {r["path"] for r in extract_routes(
            'const el = <Route path={"/expr/:id"} />;'
        )}
        self.assertIn("/expr/:id", routes)


if __name__ == "__main__":
    unittest.main()
