from config import app_settings

app_settings["DEBUG"] = True


def test_debug_is_on_for_tests():
    assert app_settings["DEBUG"]
