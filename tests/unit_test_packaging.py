import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from tools.build_standalone import build_standalone

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
HCLI_SCHEMA = "https://hcli.docs.hex-rays.com/schemas/ida-plugin.json"
HCLI_VERSION = "0.26.3"
REPOSITORY_URL = "https://github.com/mahmoudimus/ida-sigmaker"
SUPPORTED_IDA_VERSIONS = [
    "9.0",
    "9.0sp1",
    "9.1",
    "9.2",
    "9.3",
    "9.4",
    "9.5",
    "10.0",
]


class TestWorkflowConfiguration(unittest.TestCase):
    def test_only_publish_jobs_have_write_permissions(self):
        expected = {
            ("release.yml", "release"): "contents",
            ("deploy.yml", "upload_to_pypi"): "id-token",
            ("python.yml", "coverage-upload"): "id-token",
        }
        actual = {}
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            header, jobs = workflow.read_text().split("\njobs:\n", 1)
            self.assertIn("permissions:\n    contents: read\n", header)
            self.assertNotIn("write", header)
            for name, body in re.findall(r"^    ([\w-]+):\n(.*?)(?=^    [\w-]+:|\Z)", jobs, re.M | re.S):
                with self.subTest(workflow=workflow.name, job=name):
                    self.assertEqual(body.count("actions/checkout@"), body.count("persist-credentials: false"))
                    self.assertNotIn("write-all", body)
                    grants = re.findall(r"^ +([\w-]+): write$", body, re.M)
                    if grants:
                        self.assertEqual(len(grants), 1)
                        actual[workflow.name, name] = grants[0]
                        if grants[0] == "id-token":
                            self.assertNotIn("actions/checkout@", body)
                            self.assertIn("actions/download-artifact@", body)
        self.assertEqual(actual, expected)

    def test_external_actions_are_pinned_to_commit_shas(self):
        workflows = ROOT / ".github" / "workflows"
        for workflow in (*workflows.glob("*.yml"), *workflows.glob("*.yaml")):
            for number, line in enumerate(workflow.read_text().splitlines(), 1):
                match = re.match(r"\s*(?:-\s+)?uses:\s*(\S+)", line)
                if not match:
                    continue
                action = match.group(1).strip("\"'")
                if action.startswith("./"):
                    continue
                with self.subTest(workflow=workflow.name, line=number):
                    self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")


class TestWheelBuildConfiguration(unittest.TestCase):
    def test_release_workflow_builds_supported_cpython_wheels(self):
        workflow = (ROOT / ".github" / "workflows" / "deploy.yml").read_text()
        self.assertIn("pypa/cibuildwheel@8d2b08b68458a16aeb24b64e68a09ab1c8e82084 # v3.4.1", workflow)
        selection = re.search(r'CIBW_BUILD: "([^"]+)"', workflow)
        self.assertIsNotNone(selection)
        self.assertEqual(
            selection.group(1).split(),
            ["cp310-*", "cp311-*", "cp312-*", "cp313-*", "cp314-*"],
        )

    def test_project_advertises_python_314(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        self.assertIn("Programming Language :: Python :: 3.14", project["classifiers"])


class TestStandaloneBuild(unittest.TestCase):
    def test_default_and_release_outputs_match(self):
        command = [sys.executable, str(ROOT / "tools/build_standalone.py")]
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(command, cwd=tmp, check=True)
            subprocess.run([*command, "sigmaker.py"], cwd=tmp, check=True)
            expected = build_standalone().encode("utf-8")
            for name in ("dist/sigmaker.py", "sigmaker.py"):
                self.assertEqual((pathlib.Path(tmp) / name).read_bytes(), expected)


class TestHCLIPackaging(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((ROOT / "ida-plugin.json").read_text())
        self.plugin = self.manifest["plugin"]

    def test_manifest_has_hcli_metadata(self):
        self.assertEqual(self.manifest["$schema"], HCLI_SCHEMA)
        self.assertEqual(self.plugin["entryPoint"], "plugin.py")
        self.assertTrue((ROOT / self.plugin["entryPoint"]).is_file())
        self.assertEqual(self.plugin["urls"]["repository"], REPOSITORY_URL)
        self.assertTrue(self.plugin["authors"])
        self.assertTrue(self.plugin["authors"][0]["email"])
        self.assertEqual(self.plugin["license"], "MIT")
        self.assertTrue(self.plugin["keywords"])
        self.assertEqual(self.plugin["idaVersions"], SUPPORTED_IDA_VERSIONS)

    def test_hcli_loads_local_package_from_a_nonpackage_entry_point(self):
        spec = importlib.util.spec_from_file_location("ida_plugin_test", ROOT / self.plugin["entryPoint"])
        entry = importlib.util.module_from_spec(spec)
        installed = types.ModuleType("sigmaker")
        modules = {
            "sigmaker": installed,
            "sigmaker._speedups": None,
            "idaapi": MagicMock(Form=object, plugin_t=object, UI_Hooks=object),
        }
        original_path = sys.path.copy()
        with patch.dict(sys.modules, modules):
            # Fail the last UI import to exercise partial initialization.
            class MissingWindow:
                @staticmethod
                def find_spec(fullname, path, target=None):
                    if fullname == "_sigmaker_hcli._window":
                        raise ImportError("missing window")

            with patch.object(sys, "meta_path", [MissingWindow, *sys.meta_path]):
                with self.assertRaisesRegex(ImportError, "missing window"):
                    spec.loader.exec_module(entry)
            self.assertFalse(any(name.startswith("_sigmaker_hcli") for name in sys.modules))
            for _ in range(2):
                spec.loader.exec_module(entry)
                plugin = entry.PLUGIN_ENTRY()
                package = sys.modules[type(plugin).__module__]
                self.assertEqual(pathlib.Path(package.__file__), ROOT / "src/sigmaker/__init__.py")
                self.assertIs(package.SigMakerContent, package._window.SigMakerContent)
                self.assertIs(package._window.idaapi, modules["idaapi"])
            self.assertIs(sys.modules["sigmaker"], installed)
            self.assertEqual(sys.path, original_path)

    def test_idapython_runs_entry_code_in_the_loader_namespace(self):
        spec = importlib.util.spec_from_file_location("ida_plugin_test", ROOT / self.plugin["entryPoint"])
        entry = importlib.util.module_from_spec(spec)
        idaapi = MagicMock(Form=object, plugin_t=object, UI_Hooks=object)
        with patch.dict(sys.modules, {"idaapi": idaapi, "sigmaker._speedups": None}):
            spec.loader.exec_module(entry)
            # IDAPython's _extlang_call_func evaluates the code with the loader's globals.
            plugin = eval(entry.PLUGIN_ENTRY.__code__, vars(entry))
            self.assertIs(type(plugin), sys.modules["_sigmaker_hcli"].SigMakerPlugin)

    def test_hcli_installs_the_matching_speedup_wheel(self):
        self.assertEqual(
            self.plugin["pythonDependencies"],
            [f"sigmaker=={self.plugin['version']}"],
        )

    def test_direct_install_remains_dependency_free(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        self.assertEqual(project["dependencies"], [])

    def test_release_dispatches_pypi_publish_after_successful_tagged_release(self):
        release_workflow = (ROOT / ".github/workflows/release.yml").read_text()
        deploy_workflow = (ROOT / ".github/workflows/deploy.yml").read_text()

        self.assertNotIn("publish-to-pypi:", release_workflow)
        self.assertIn("workflow_run:", deploy_workflow)
        self.assertIn("workflows:\n            - Release", deploy_workflow)
        self.assertIn("types:\n            - completed", deploy_workflow)
        self.assertIn(
            "github.event.workflow_run.id || github.ref || github.run_id",
            deploy_workflow,
        )
        self.assertEqual(deploy_workflow.count("github.event.workflow_run.head_sha || github.sha"), 2)
        self.assertEqual(deploy_workflow.count("needs: authorize"), 2)
        self.assertIn("needs: [build_wheels, build_sdist]", deploy_workflow)
        gate = deploy_workflow.split("    authorize:", 1)[1].split("    build_wheels:", 1)[0]
        self.assertIn("github.repository == 'mahmoudimus/ida-sigmaker'", gate)
        self.assertIn("github.event.workflow_run.head_repository.full_name == github.repository", gate)
        self.assertIn("github.event.workflow_run.path == '.github/workflows/release.yml'", gate)
        self.assertEqual(
            re.findall(r"github.event.workflow_run.event == '([^']+)'", gate),
            ["push", "workflow_dispatch"],
        )
        self.assertIn('test "$actual_sha" = "$EXPECTED_SHA"', gate)
        self.assertIn("github.event.workflow_run.conclusion == 'success'", deploy_workflow)
        self.assertIn("startsWith(github.event.workflow_run.head_branch, 'v')", deploy_workflow)

    def test_manual_pypi_publish_requires_explicit_confirmation(self):
        deploy_workflow = (ROOT / ".github/workflows/deploy.yml").read_text()

        self.assertRegex(
            deploy_workflow,
            r"workflow_dispatch:\s+inputs:\s+publish:\s+"
            r"description:.*\s+required: true\s+type: boolean\s+default: false",
        )
        self.assertIn("inputs.publish == true", deploy_workflow)

    def test_ci_lints_the_plugin_with_pinned_hcli_inputs(self):
        workflow = (ROOT / ".github/workflows/python.yml").read_text()
        self.assertIn(
            f"HexRaysSA/ida-hcli/releases/download/v{HCLI_VERSION}/"
            f"hcli-linux-x86_64-{HCLI_VERSION}",
            workflow,
        )
        self.assertIn(
            "a2065fed59c734dfdcd42a6a9c0e1299d9da6ff447da4d6c081f65e0d2dec48e",
            workflow,
        )
        self.assertIn(
            "3cee9691f72459c5ac75b028c827016e93e58923/plugin-repository.json",
            workflow,
        )
        self.assertIn(
            "plugin --repo /tmp/plugin-repository-v1.json lint .", workflow
        )
        self.assertIn("2>&1 | tee /tmp/hcli-lint.log", workflow)
        self.assertIn("grep -Fx 'no recommendations' /tmp/hcli-lint.log", workflow)

    def test_version_sync_updates_the_hcli_dependency(self):
        script = ROOT / "tools" / "sync_plugin_version.py"
        spec = importlib.util.spec_from_file_location("sync_plugin_version", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        sync_plugin_version = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sync_plugin_version)

        manifest = json.dumps(
            {
                "plugin": {
                    "version": "1.0.0",
                    "pythonDependencies": ["sigmaker==1.0.0"],
                }
            }
        )
        updated = json.loads(sync_plugin_version.sync_manifest(manifest, "2.0.0"))

        self.assertEqual(updated["plugin"]["version"], "2.0.0")
        self.assertEqual(
            updated["plugin"]["pythonDependencies"], ["sigmaker==2.0.0"]
        )


class TestCoverageConfiguration(unittest.TestCase):
    def test_unit_tests_use_one_process_level_collector(self):
        unit_tests = (ROOT / "tests" / "unit_test_sigmaker.py").read_text()

        self.assertIn("class CoveredUnitTest(unittest.TestCase):", unit_tests)
        self.assertNotIn("class CoveredUnitTest(CoverageTestCase):", unit_tests)

    def test_integration_collectors_write_unique_data_files(self):
        coverage_base = (ROOT / "tests" / "coveredtestcase.py").read_text()

        self.assertIn("data_suffix=True", coverage_base)

    def test_ci_combines_unit_and_integration_coverage(self):
        workflow = (ROOT / ".github" / "workflows" / "python.yml").read_text()

        self.assertIn(
            "coverage run --branch --source=src --data-file=.coverage.unit",
            workflow,
        )
        self.assertIn(
            "-m unittest tests.unit_test_sigmaker tests.unit_test_packaging "
            "tests.unit_test_project tests.unit_test_project_storage "
            "tests.unit_test_embedder tests.unit_test_selection -v",
            workflow,
        )
        self.assertIn(
            "python -m unittest tests.integration_test_sigmaker -v",
            workflow,
        )
        self.assertIn("python -m unittest tests.integration_test_project -v", workflow)
        self.assertIn("tests.unit_test_project_qt", workflow)
        self.assertIn(
            "coverage combine .coverage.unit .coverage.integration.*",
            workflow,
        )
        self.assertIn("coverage report -m --fail-under=90", workflow)

    def test_ci_collects_pure_python_coverage_without_building_speedups(self):
        workflow = (ROOT / ".github" / "workflows" / "python.yml").read_text()
        coverage_config = (ROOT / ".coveragerc").read_text()
        compose = (ROOT / "docker-compose.yml").read_text()

        self.assertIn("pip install coverage tomli", workflow)
        self.assertNotIn("pip install -e .[ci]", workflow)
        self.assertNotIn("plugins = Cython.Coverage", coverage_config)
        self.assertIn(
            "PYTHONPATH=/work/src:/app/ida/python:/work",
            compose,
        )
