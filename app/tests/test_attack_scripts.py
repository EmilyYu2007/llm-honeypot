"""攻击脚本库单元测试。"""
from engines.attack_scripts import get_all_scripts, get_script, import_user_script


def test_get_all_scripts_non_empty():
    scripts = get_all_scripts()
    assert len(scripts) > 0


def test_get_script_by_id():
    scripts = get_all_scripts()
    first = scripts[0]
    script = get_script(first["id"])
    assert script is not None
    assert script.id == first["id"]


def test_import_user_script():
    script = import_user_script("测试脚本", "reconnaissance", "test", ["whoami", "id"])
    assert script.name == "测试脚本"
    assert "T1082" in script.mitre_techniques
