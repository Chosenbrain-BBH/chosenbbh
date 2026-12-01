import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import FastAPI
from fastapi.testclient import TestClient

from chosenbbh.api import create_api
from chosenbbh.database import initialize_database, make_engine
from chosenbbh.web_dashboard import install_routes


class WebDashboardTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        install_routes(app)
        self.client = TestClient(app)

    def test_root_opens_product_dashboard(self):
        response = self.client.get("/", follow_redirects=False)
        self.assertEqual(response.status_code, 307)
        self.assertEqual(response.headers["location"], "/app")

    def test_dashboard_is_a_real_authenticated_control_room(self):
        response = self.client.get("/app")
        self.assertEqual(response.status_code, 200)
        self.assertIn("ChosenBBH", response.text)
        self.assertIn("Run private test", response.text)
        self.assertIn("Save authorized target", response.text)
        self.assertIn("Public targets need imported program scope", response.text)
        self.assertIn("Setup never starts a hunt", response.text)
        self.assertIn("Testing remains disabled", response.text)
        self.assertIn('id="finding-list"', response.text)
        self.assertIn('id="report-list"', response.text)
        self.assertIn("Neither is silently promoted to a verified vulnerability",
                      response.text)
        self.assertIn("Tool capability status", response.text)
        self.assertIn("Sign in to ChosenBBH", response.text)
        self.assertIn("I have an invitation", response.text)
        self.assertIn("Invite a teammate", response.text)
        self.assertIn("Team notifications", response.text)
        self.assertIn("Add a server source folder", response.text)
        self.assertIn('id="source-project-list"', response.text)
        self.assertIn('id="source-finding-list"', response.text)
        self.assertIn('id="source-report-list"', response.text)
        self.assertNotIn("version", response.text.lower())
        policy = response.headers["content-security-policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("connect-src 'self'", policy)

    def test_assets_are_same_origin_and_not_cached(self):
        styles = self.client.get("/app/assets/app.css")
        script = self.client.get("/app/assets/app.js")
        self.assertEqual(styles.headers["content-type"], "text/css; charset=utf-8")
        self.assertIn("application/javascript", script.headers["content-type"])
        self.assertEqual(styles.headers["cache-control"], "no-store")
        self.assertEqual(script.headers["cache-control"], "no-store")
        self.assertIn("/owned-web-probe-jobs", script.text)
        self.assertIn("/authorized-targets/private", script.text)
        self.assertIn("target_id", script.text)
        self.assertIn("/platform-connections", script.text)
        self.assertIn("/owned-web-schedules", script.text)
        self.assertIn("/team-workspace", script.text)
        self.assertIn("/team-notifications", script.text)
        self.assertIn("/auth/register", script.text)
        self.assertIn("owner controls execution", script.text)
        self.assertIn("Start monitoring", script.text)
        self.assertIn("Stop monitoring", script.text)
        self.assertIn("renderFindings(scans)", script.text)
        self.assertIn("renderReports(scans)", script.text)
        self.assertIn("renderSourceProjects()", script.text)
        self.assertIn("renderSourceFindings()", script.text)
        self.assertIn("renderSourceReports()", script.text)
        self.assertIn("/source-projects", script.text)
        self.assertIn("/source-security-jobs", script.text)
        self.assertIn("sourceReportJob", script.text)
        self.assertIn("/report.md", script.text)
        self.assertEqual(script.text.count("const body = byId('scan-rows')"), 1)
        self.assertIn("sessionStorage", script.text)
        self.assertIn("probeWorkerOnline", script.text)
        self.assertIn("ownedWebSchedules", script.text)
        self.assertNotIn("localStorage", script.text)

    def test_real_api_mounts_the_browser_product(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "app.db"))
            try:
                initialize_database(engine)
                client = TestClient(create_api(engine, require_tls=False))
                response = client.get("/app")
                self.assertEqual(response.status_code, 200)
                self.assertIn("Live security workspace", response.text)
                self.assertEqual(client.get("/auth/mfa/status").status_code, 401)
            finally:
                engine.dispose()


if __name__ == "__main__":
    unittest.main()
