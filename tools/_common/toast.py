"""Show a normal Windows message in the corner of the screen."""

from __future__ import annotations

import os

from tools._common.logging import get_logger
from tools._common.security_rules import CannotCheck, run_text

log = get_logger("toast")

APP_NAME = "Automations Toolbox"  # Windows shows it above the message

# The words travel in variables and become plain text nodes. So nothing in them,
# such as a quote or a "<", can turn into a command or into markup.
_SCRIPT = """
$ErrorActionPreference = 'Stop'
$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$manager = [Windows.UI.Notifications.ToastNotificationManager]
$xml = $manager::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$lines = $xml.GetElementsByTagName('text')
$null = $lines.Item(0).AppendChild($xml.CreateTextNode($env:TOAST_TITLE))
$null = $lines.Item(1).AppendChild($xml.CreateTextNode($env:TOAST_TEXT))
$sound = $xml.CreateElement('audio')
$sound.SetAttribute('silent', 'true')
$null = $xml.DocumentElement.AppendChild($sound)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$toast.Tag = $env:TOAST_KIND
$toast.Group = 'toolbox'
$toast.SuppressPopup = $env:TOAST_QUIET -eq '1'
$manager::CreateToastNotifier($env:TOAST_APP).Show($toast)
'shown'
"""


def show_toast(kind: str, title: str, text: str, app: str = APP_NAME) -> bool:
    """Show a silent message. It takes no focus and also stays in the message list.

    Args:
        kind: A new message replaces the older one of the same kind.
        title: The first line, in bold.
        text: The rest.
        app: The name above the message.

    Returns:
        True when Windows took the message. It can still hide it, for example in
        "Do not disturb" or during a full-screen game.
    """
    if os.name != "nt":
        return False
    try:
        _code, out, errors = run_text(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT], timeout=20,
            env={"TOAST_KIND": kind, "TOAST_TITLE": title, "TOAST_TEXT": text, "TOAST_APP": app,
                 "TOAST_QUIET": os.environ.get("TOOLBOX_QUIET_TOASTS", "")})
    except CannotCheck as exc:
        log.warning("message not shown: %s", exc)
        return False
    if "shown" not in out:
        log.warning("message not shown: %s", " ".join(errors.split())[:300])
        return False
    return True


__all__ = ["APP_NAME", "show_toast"]
