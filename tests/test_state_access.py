import unittest

from server import AdminOnlyOrderError, state_for_role, state_for_save


class StateAccessTests(unittest.TestCase):
    def setUp(self):
        self.stored = {
            "b": [{"n": "Rent", "p": 500, "a": 100}],
            "m": [{"n": "Press", "c": 1000}],
            "s": [{"n": "Ink", "q": 4}],
            "cur": "$",
            "o": [{"c": "Customer"}],
        }

    def test_non_admin_cannot_read_admin_only_state(self):
        public = {"cur": "$", "o": self.stored["o"]}
        self.assertEqual(state_for_role(self.stored, "staff"), public)
        self.assertEqual(state_for_role(self.stored, "viewer"), public)
        self.assertEqual(state_for_role(self.stored, "admin"), self.stored)

    def test_non_admin_changes_preserve_admin_only_state(self):
        submitted = {
            "b": [{"n": "Forged budget", "p": 0, "a": 0}],
            "m": [],
            "s": [],
            "cur": "X",
            "o": [{"c": "Updated customer"}],
        }
        saved = state_for_save(submitted, self.stored, "staff")
        for key in ("b", "m", "s", "cur"):
            self.assertEqual(saved[key], self.stored[key])
        self.assertEqual(saved["o"], submitted["o"])

    def test_missing_private_state_is_not_added_from_client_defaults(self):
        saved = state_for_save({"b": [], "s": [], "o": []}, {}, "staff")
        self.assertNotIn("b", saved)
        self.assertNotIn("m", saved)
        self.assertNotIn("s", saved)
        self.assertNotIn("cur", saved)

    def test_admin_can_update_admin_only_state(self):
        submitted = {"b": [{"n": "New budget", "p": 200, "a": 50}]}
        self.assertEqual(state_for_save(submitted, self.stored, "admin"), submitted)

    def test_non_admin_sees_only_that_stock_is_admin_tracked(self):
        stored = {"o": [{"id": "job1", "c": "Customer", "matId": "mat1", "use": 20, "unit": "sq ft"}]}
        self.assertEqual(
            state_for_role(stored, "staff")["o"],
            [{"id": "job1", "c": "Customer", "stockTracked": True}],
        )

    def test_non_admin_saves_preserve_tracked_order_material_usage(self):
        stored = {
            "s": [{"id": "mat1", "n": "Banner", "q": 80, "u": "sq ft"}],
            "o": [{"id": "job1", "c": "Customer", "matId": "mat1", "use": 120, "unit": "sq ft"}],
        }
        submitted = {"o": [{"id": "job1", "c": "Updated", "stockTracked": True}]}
        saved = state_for_save(submitted, stored, "staff")
        self.assertEqual(saved["o"][0]["matId"], "mat1")
        self.assertEqual(saved["o"][0]["use"], 120)
        self.assertEqual(saved["o"][0]["unit"], "sq ft")
        self.assertEqual(saved["s"], stored["s"])

    def test_non_admin_cannot_delete_stock_tracked_order(self):
        stored = {"o": [{"id": "job1", "matId": "mat1", "use": 20, "unit": "sq ft"}]}
        with self.assertRaises(AdminOnlyOrderError):
            state_for_save({"o": []}, stored, "staff")


if __name__ == "__main__":
    unittest.main()
