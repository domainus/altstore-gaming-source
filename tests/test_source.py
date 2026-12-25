import json
import plistlib
import struct
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import update_source as s


def fake_macho(entitlements):
    xml = plistlib.dumps(entitlements)
    blob = struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml
    superblob = (struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(blob), 1)
                 + struct.pack(">II", 5, 20) + blob)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    load = struct.pack("<IIII", 0x1D, 16, len(header) + 16, len(superblob))
    return header + load + superblob


class TestUpdater(unittest.TestCase):
    def test_signature_entitlements(self):
        macho = fake_macho({
            "get-task-allow": True, "application-identifier": "ABC.example",
            "com.example.entitlement": True
        })
        self.assertEqual(s.signature_entitlements(macho),
                         {"get-task-allow", "com.example.entitlement"})

    def test_inspect_ipa(self):
        info = {
            "CFBundleIdentifier": "com.example.test", "CFBundleVersion": "123",
            "CFBundleShortVersionString": "0.1.123", "CFBundleExecutable": "Game",
            "MinimumOSVersion": "18.0",
            "NSLocalNetworkUsageDescription": "Used to pair for JIT"
        }
        child = {"CFBundleExecutable": "Helper", "NSCameraUsageDescription": "Camera access"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.ipa"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Payload/Game.app/Info.plist", plistlib.dumps(info))
                archive.writestr("Payload/Game.app/Game", fake_macho({"get-task-allow": True}))
                archive.writestr("Payload/Game.app/PlugIns/Helper.appex/Info.plist", plistlib.dumps(child))
                archive.writestr("Payload/Game.app/PlugIns/Helper.appex/Helper",
                                 fake_macho({"com.example.permission": True}))
            result = s.inspect_ipa(path)
        self.assertEqual(result["bundleIdentifier"], "com.example.test")
        self.assertEqual(result["version"], "0.1.123")
        self.assertEqual(result["buildVersion"], "123")
        self.assertEqual(result["minOSVersion"], "18.0")
        self.assertEqual(result["appPermissions"]["privacy"], {
            "NSLocalNetworkUsageDescription": "Used to pair for JIT",
            "NSCameraUsageDescription": "Camera access",
        })
        self.assertEqual(result["appPermissions"]["entitlements"],
                         ["com.example.permission", "get-task-allow"])

    def test_missing_upstream_keeps_last_entry(self):
        config = {"repository": "gone/app"}
        old = {"versions": [{"version": "1"}]}

        def failing(code):
            error = urllib.error.HTTPError("https://api.github.com", code, "", None, None)
            return patch.object(s, "github_releases", side_effect=error)

        with failing(404):
            self.assertIs(s.update_or_keep(config, old), old)
            with self.assertRaises(urllib.error.HTTPError):
                s.update_or_keep(config, None)
        with failing(503), self.assertRaises(urllib.error.HTTPError):
            s.update_or_keep(config, old)

    def test_config_and_source(self):
        source = json.loads(s.SOURCE_FILE.read_text())
        apps = json.loads(s.CONFIG_FILE.read_text())
        self.assertEqual(len(apps), 3)
        self.assertEqual({a["bundleIdentifier"] for a in apps},
                         {"com.willfaust.madeora", "com.thebcd69.bcd", "com.mak5er.aircard"})
        self.assertIn(len(source["apps"]), (0, 2, 3))

    def test_nightly_source(self):
        source = json.loads((s.ROOT / "source-nightly.json").read_text())
        config = json.loads((s.ROOT / "apps-nightly.json").read_text())
        self.assertEqual(config[0]["repository"], "domainus/Madeira")
        self.assertEqual(len(source["apps"]), 1)
        app = source["apps"][0]
        self.assertEqual(app["name"], "Madeira Nightly")
        self.assertEqual(app["bundleIdentifier"], "com.willfaust.madeora")
        self.assertTrue(app["versions"])
        allowed_prefixes = (
            "https://github.com/domainus/Madeira/releases/download/",
            "https://github.com/camhoc/Madeira/releases/download/",
        )
        for version in app["versions"]:
            self.assertTrue(version["downloadURL"].startswith(allowed_prefixes))
        main = json.loads(s.SOURCE_FILE.read_text())
        self.assertNotEqual(source["identifier"], main["identifier"])
        self.assertNotEqual(source["sourceURL"], main["sourceURL"])
        self.assertEqual(main["apps"][0]["name"], "Madeira")


if __name__ == "__main__":
    unittest.main()
