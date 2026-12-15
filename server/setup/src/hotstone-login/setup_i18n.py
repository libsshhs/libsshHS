"""Small, explicit translation boundary for the HotStone setup.

Both supported strings stay together at their call site.  Server configuration,
protocol names and machine-readable output are deliberately not translated.
Importing this module neither reads a terminal nor changes the process locale.
"""

LANGUAGES = ("de", "en")
_language = "en"


def set_language(language):
    """Select a supported interface language, rejecting ambiguous values."""
    global _language
    if language not in LANGUAGES:
        raise ValueError("Unsupported setup language: " + str(language))
    _language = language
    return language


def get_language():
    return _language


def tr(de, en):
    """Return the German or English text without formatting or other effects."""
    return de if _language == "de" else en
