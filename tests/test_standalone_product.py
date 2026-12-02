import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest

from chosenbbh.standalone_bootstrap import bootstrap
from chosenbbh.standalone_entrypoint import (
    database_url, read_secret, StandaloneConfigurationError,
)
from chosenbbh.standalone_migrate import migrate
from chosenbbh.database import make_engine, mfa_login_limits, schema_revisions
from sqlalchemy import inspect, select


ROOT = Path(__file__).resolve().parents[1]


class StandaloneProductTests(unittest.TestCase):
    def _secret(self, directory: str, value: str = "safe password:/?#[]@") -> Path:
        path = Path(directory) / "secret"
        path.write_text(value + "\n")
        path.chmod(0o600)
        return path

    def test_database_url_is_built_from_file_without_leaking_raw_secret(self):
        with TemporaryDirectory() as directory:
            secret = self._secret(directory)
            value = database_url({
                "CHOSENBBH_DATABASE_HOST": "database",
                "CHOSENBBH_DATABASE_PORT": "5432",
                "CHOSENBBH_DATABASE_USER": "chosenbbh",
                "CHOSENBBH_DATABASE_NAME": "chosenbbh",
                "CHOSENBBH_DATABASE_PASSWORD_FILE": str(secret),
            })
            self.assertEqual(value,
                "postgresql+psycopg://chosenbbh:safe%20password%3A%2F%3F%23%5B%5D%40@database:5432/chosenbbh")
            self.assertNotIn("safe password", value)

    def test_secret_reader_rejects_symlink(self):
        with TemporaryDirectory() as directory:
            secret = self._secret(directory)
            link = Path(directory) / "link"
            link.symlink_to(secret)
            with self.assertRaises(StandaloneConfigurationError):
                read_secret(str(link))

    def test_bootstrap_creates_one_owner_and_is_idempotent(self):
        with TemporaryDirectory() as directory:
            password = self._secret(directory, "long-standalone-owner-password")
            url = "sqlite:///" + str(Path(directory) / "app.db")
            created = bootstrap(url, "Owner@Example.test", password,
                                allow_sqlite_test=True)
            repeated = bootstrap(url, "owner@example.test", password,
                                 allow_sqlite_test=True)
            self.assertEqual(created["state"], "owner_created")
            self.assertEqual(repeated["state"], "already_configured")

    def test_standalone_migration_is_idempotent_and_current(self):
        with TemporaryDirectory() as directory:
            url = "sqlite:///" + str(Path(directory) / "upgrade.db")
            self.assertEqual(migrate(url, allow_sqlite_test=True),
                             {"schema": "current"})
            self.assertEqual(migrate(url, allow_sqlite_test=True),
                             {"schema": "current"})
            engine = make_engine(url)
            try:
                self.assertTrue(inspect(engine).has_table(mfa_login_limits.name))
                with engine.connect() as conn:
                    self.assertIn(80, set(conn.execute(select(
                        schema_revisions.c.version)).scalars()))
            finally:
                engine.dispose()

    def test_existing_install_migrates_before_services_start(self):
        installer = (ROOT / "install.sh").read_text()
        migration = "compose run --rm api python -m chosenbbh.standalone_migrate"
        services = ("compose up -d --build database api research-worker "
                    "owned-web-probe-worker")
        self.assertIn(migration, installer)
        self.assertIn(services, installer)
        self.assertLess(installer.index(migration), installer.index(services))

    def test_compose_is_self_contained_and_uses_only_pinned_images(self):
        text = (ROOT / "deployment/compose.standalone.yml").read_text()
        self.assertIn("database:", text)
        self.assertIn("api:", text)
        self.assertIn("research-worker:", text)
        self.assertIn("owned-web-probe-worker:", text)
        self.assertIn("owned-web-recheck-worker:", text)
        self.assertIn("source-security-worker:", text)
        self.assertIn("source-security-recheck-worker:", text)
        self.assertIn("scheduler:", text)
        self.assertIn("caddy:", text)
        installer = (ROOT / "install.sh").read_text()
        image_lines = [line for line in installer.splitlines()
                       if re.fullmatch(r"[A-Z_]+_IMAGE='[^']+@sha256:[0-9a-f]{64}'", line)]
        self.assertEqual(len(image_lines), 3)
        self.assertNotIn("version 0", installer.lower())
        self.assertIn("CHOSENBBH_HTTP_PORT=$http_port", installer)
        self.assertIn("CHOSENBBH_HTTPS_PORT=$https_port", installer)
        self.assertIn("CHOSENBBH_REQUIRE_MFA=true", installer)
        self.assertIn("CHOSENBBH_MFA_ENCRYPTION_KEY=$mfa_key", installer)
        self.assertIn("CHOSENBBH_SOURCE_MANIFEST_KEY=$source_manifest_key",
                      installer)
        self.assertIn('chmod 755 "$research"', installer)
        self.assertIn("CHOSENBBH_VERIFIED_RELEASE_COMMIT", installer)

    def test_bootstrap_is_a_syntax_checked_one_command_entrypoint(self):
        bootstrap = ROOT / "bootstrap.sh"
        result = subprocess.run(["bash", "-n", str(bootstrap)], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        help_result = subprocess.run(["bash", str(bootstrap), "--help"], text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--domain", help_result.stdout)
        self.assertIn("--email", help_result.stdout)
        text = bootstrap.read_text()
        self.assertIn("https://github.com/Chosenbrain-BBH/chosenbbh.git", text)
        self.assertIn('"$release/install.sh"', text)
        self.assertIn('CHOSENBBH_VERIFIED_RELEASE_COMMIT="$commit"', text)
        self.assertIn('^[0-9a-f]{40}$', text)
        self.assertNotIn("CHOSENBBH_REPOSITORY_REF:-main", text)
        self.assertNotIn("version 0", text.lower())

    def test_documented_bootstrap_uses_a_private_random_directory(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("umask 077", readme)
        self.assertIn("mktemp -d /tmp/chosenbbh-install.XXXXXXXX", readme)
        self.assertIn('bootstrap_path="$install_dir/bootstrap.sh"', readme)
        self.assertNotIn("/tmp/chosenbbh-bootstrap.sh", readme)

    def test_readme_is_current_product_guidance_not_historical_release_state(self):
        text = (ROOT / "README.md").read_text()
        self.assertIn("curl -fsSLo", text)
        self.assertIn("sha256sum -c -", text)
        self.assertIn("What works now", text)
        self.assertIn("Not yet supported or not yet product-verified", text)
        self.assertNotIn("For a manual checkout", text)
        self.assertIn("refuses direct execution from an unverified checkout", text)
        self.assertNotIn("Svaultai", text)
        self.assertNotRegex(text.lower(), r"app \*\*0\.")

    def test_compose_renders_with_generated_style_inputs(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / "private"
            private.mkdir()
            app_env = private / "application.env"
            app_env.write_text("CHOSENBBH_ENV=production\n")
            password = self._secret(directory, "database-password")
            owner_password = root / "owner-password"
            owner_password.write_text("owner-password-long-enough\n")
            owner_password.chmod(0o600)
            environment = dict(os.environ,
                CHOSENBBH_BASE_IMAGE="python@example",
                CHOSENBBH_POSTGRES_IMAGE="postgres@example",
                CHOSENBBH_CADDY_IMAGE="caddy@example",
                CHOSENBBH_PRIVATE_ENV_FILE=str(app_env),
                CHOSENBBH_POSTGRES_PASSWORD_FILE=str(password),
                CHOSENBBH_OWNER_PASSWORD_FILE=str(owner_password),
                CHOSENBBH_OWNER_EMAIL="owner@example.test",
                CHOSENBBH_RESEARCH_ROOT=str(root),
                CHOSENBBH_HTTP_PORT="18080",
                CHOSENBBH_HTTPS_PORT="18443",
                CHOSENBBH_DOMAIN="chosenbbh.example.test")
            result = subprocess.run([
                "docker", "compose", "-f",
                str(ROOT / "deployment/compose.standalone.yml"),
                "--profile", "setup", "config", "--format", "json"],
                cwd=ROOT, env=environment, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            rendered = json.loads(result.stdout)
            self.assertEqual(set(rendered["services"]), {
                "api", "bootstrap", "caddy", "database",
                "owned-web-probe-worker", "owned-web-recheck-worker",
                "research-worker", "source-security-worker",
                "source-security-recheck-worker", "scheduler"})
            self.assertTrue(rendered["networks"]["core"]["internal"])
            self.assertTrue(rendered["networks"]["app-data"]["internal"])
            self.assertTrue(rendered["networks"]["scanner-data"]["internal"])
            self.assertFalse(rendered["networks"]["scanner-egress"].get("internal", False))
            database = rendered["services"]["database"]
            self.assertEqual(set(database["networks"]),
                             {"app-data", "scanner-data"})
            self.assertTrue(database["read_only"])
            self.assertEqual(database["cap_drop"], ["ALL"])
            self.assertEqual(set(database["cap_add"]), {
                "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"})
            caddy_ports = rendered["services"]["caddy"]["ports"]
            self.assertEqual({port["published"] for port in caddy_ports}, {
                "18080", "18443"})
            for name in ("source-security-worker",
                         "source-security-recheck-worker"):
                service = rendered["services"][name]
                self.assertEqual(service["networks"], {"app-data": None})
                source_mount = next(item for item in service["volumes"]
                                    if item["target"] == "/research")
                self.assertTrue(source_mount["read_only"])
            api_networks = set(rendered["services"]["api"]["networks"])
            for name in ("owned-web-probe-worker",
                         "owned-web-recheck-worker"):
                service_networks = set(rendered["services"][name]["networks"])
                self.assertEqual(service_networks,
                                 {"scanner-data", "scanner-egress"})
                self.assertTrue(api_networks.isdisjoint(service_networks))

    def test_direct_installer_execution_requires_verified_bootstrap_binding(self):
        with TemporaryDirectory() as directory:
            result = subprocess.run([
                "bash", str(ROOT / "install.sh"),
                "--domain", "chosenbbh.example.test",
                "--email", "owner@example.test", "--home", directory,
            ], text=True, capture_output=True, timeout=10,
                env={key: value for key, value in os.environ.items()
                     if key != "CHOSENBBH_VERIFIED_RELEASE_COMMIT"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("verified bootstrap command", result.stderr)


if __name__ == "__main__":
    unittest.main()
