import unittest
from unittest.mock import patch

from server import (
    ProfileRequestError,
    check_password,
    create_profile_request,
    hash_password,
    profile_changes,
    public_profile_request,
)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.user = {
            "id": "user-1",
            "username": "staff",
            "password_hash": hash_password("CurrentPass#1"),
        }

    def test_profile_changes_trim_username_and_hash_password(self):
        changes = profile_changes(self.user, {
            "username": "  new-staff  ",
            "newPassword": "BetterPass#2",
            "confirmPassword": "BetterPass#2",
        })

        self.assertEqual(changes["username"], "new-staff")
        self.assertNotEqual(changes["password_hash"], "BetterPass#2")
        self.assertTrue(check_password("BetterPass#2", changes["password_hash"]))

    def test_profile_changes_reject_mismatched_passwords(self):
        with self.assertRaises(ProfileRequestError) as error:
            profile_changes(self.user, {
                "newPassword": "BetterPass#2",
                "confirmPassword": "DifferentPass#3",
            })

        self.assertEqual(error.exception.code, "password_mismatch")

    @patch("server.audit")
    @patch("server.db")
    def test_request_persists_only_password_hash_and_public_view_hides_it(self, db, _audit):
        db.side_effect = lambda method, table, query=None, body=None: (
            [] if method == "GET" else [dict(body, id="request-1")]
        )
        changes = profile_changes(self.user, {
            "newPassword": "BetterPass#2",
            "confirmPassword": "BetterPass#2",
        })

        request = create_profile_request(self.user, changes)
        stored = db.call_args_list[1].kwargs["body"]

        self.assertTrue(check_password("BetterPass#2", stored["password_hash"]))
        self.assertNotIn("BetterPass#2", repr(stored))
        self.assertNotIn("password_hash", request)
        self.assertTrue(request["password_change_requested"])
        self.assertNotIn("password_hash", public_profile_request(stored))

    @patch("server.db")
    def test_cannot_create_another_request_while_one_is_pending(self, db):
        db.return_value = [{"id": "pending-request"}]

        with self.assertRaises(ProfileRequestError) as error:
            create_profile_request(self.user, {"username": "other"})

        self.assertEqual(error.exception.code, "profile_request_pending")
        db.assert_called_once()


if __name__ == "__main__":
    unittest.main()
