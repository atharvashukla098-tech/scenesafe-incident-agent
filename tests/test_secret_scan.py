import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location("secret_scan", pathlib.Path(__file__).resolve().parent.parent / "scripts/secret_scan.py")
ss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ss)


def test_detects_realistic_secrets_and_ignores_placeholders(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "ROOT", tmp_path)
    # built at runtime so this test file itself never looks like a leaked secret
    fake_token = "Qm9n" + "Z2VkVGVzdFRva2Vu" + "VmFsdWUxMjM0NTY3OA"
    fake_google = "AI" + "za" + "SyA1234567890abcdefghijklmnopqrstuv"
    pem = "-----BEGIN " + "PRIVATE KEY-----"
    bad = tmp_path / "a.env"
    bad.write_text(f"SCENESAFE_ACT_TOKEN={fake_token}\nGEMINI_API_KEY={fake_google}\n{pem}\n")
    ok = tmp_path / "b.env"
    ok.write_text("SCENESAFE_ACT_TOKEN=\nGEMINI_API_KEY=${GEMINI_API_KEY}\nTOKEN=<PLACEHOLDER>\n")
    lines = {f.split(":")[1] for f in ss.scan([bad])}
    assert lines == {"1", "2", "3"}
    assert ss.scan([ok]) == []
