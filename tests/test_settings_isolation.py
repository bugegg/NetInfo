"""The tests mustn't touch the settings of the app as installed here."""

from test_main_window import qapp, window  # noqa: F401

from NetInfoView.settings import APPLICATION, ORGANISATION, Settings


def test_the_store_is_a_temporary_file():
    from PyQt6.QtCore import QSettings
    assert "netinfoview-tests-" in QSettings(ORGANISATION, APPLICATION).fileName()
    assert Settings.load() == Settings()


def test_closing_a_main_window_saves_there(window):  # noqa: F811
    window.settings.snmp_community = "only-in-the-test"
    window.close()
    assert Settings.load().snmp_community == "only-in-the-test"


def test_and_the_next_test_starts_afresh():
    assert Settings.load().snmp_community == "public"
