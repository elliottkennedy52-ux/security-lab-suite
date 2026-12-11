import security_lab_launcher


def test_all_ten_labs_registered():
    assert len(security_lab_launcher.LABS) == 11
    names = [item[0] for item in security_lab_launcher.LABS]
    assert len(set(names)) == 11


def test_find_script_returns_none_for_missing_dir(tmp_path):
    assert security_lab_launcher.find_script(tmp_path / "nonexistent", "") is None
