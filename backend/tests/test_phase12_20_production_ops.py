import unittest

from fastapi.testclient import TestClient

from app.core.config import ConfigurationError, Settings
from main import app


class Phase1220ProductionOpsTests(unittest.TestCase):
    def test_production_config_fails_closed_on_weak_secret_or_wildcard_cors(self):
        with self.assertRaises(ConfigurationError):
            Settings(
                VERISHADE_ENV="production",
                VERISHADE_SECRET_KEY="short",
                CORS_ORIGINS=["https://verishade.example.com"],
            ).validate_runtime_settings()

        with self.assertRaises(ConfigurationError):
            Settings(
                VERISHADE_ENV="production",
                VERISHADE_SECRET_KEY="a" * 40,
                CORS_ORIGINS=["*"],
            ).validate_runtime_settings()

        # Valid production config passes
        Settings(
            VERISHADE_ENV="production",
            VERISHADE_SECRET_KEY="a" * 40,
            CORS_ORIGINS=["https://verishade.example.com"],
            VERISHADE_COOKIE_SECURE=True,
        ).validate_runtime_settings()

    def test_health_live_does_not_disclose_secrets(self):
        client = TestClient(app)
        res = client.get("/health/live")
        self.assertEqual(res.status_code, 200)
        body = res.text.lower()
        self.assertNotIn("secret", body)
        self.assertNotIn("private_key", body)
        self.assertNotIn("password", body)


if __name__ == "__main__":
    unittest.main()
