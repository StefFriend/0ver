"""Interface and log translations (languages.json)."""
import json
import os
import sys

DEFAULT_LANGUAGE = "en"
_language = DEFAULT_LANGUAGE


def _resource(name):
    base = getattr(sys, "_MEIPASS", None)
    folder = os.path.join(base, "zerover") if base else os.path.dirname(os.path.abspath(__file__))
    return os.path.join(folder, name)


with open(_resource("languages.json"), encoding="utf-8") as _f:
    TRANSLATIONS = json.load(_f)


def get_language():
    return _language


def set_language(language):
    global _language
    _language = language


def T(key, *args):
    """Translated string for `key` in the current language, formatted with `args`."""
    entry = TRANSLATIONS[key]
    text = entry.get(_language) or entry[DEFAULT_LANGUAGE]
    return text.format(*args) if args else text
