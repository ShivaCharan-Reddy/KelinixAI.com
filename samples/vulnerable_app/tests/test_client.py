from client import fetch_status


def test_fetch_status_is_callable():
    assert callable(fetch_status)


def test_fetch_status_name():
    assert fetch_status.__name__ == "fetch_status"
