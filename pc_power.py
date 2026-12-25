#!/usr/bin/python3
"""One remote Linux PC, using Wake-on-LAN and the system OpenSSH client."""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading

ASKPASS = Path(__file__).resolve()
CONFIG = ASKPASS.with_name("config.json")
DEFAULTS = dict(mac="", host="", user="", password="", sudo_password="",
                broadcast="255.255.255.255", wol_port="9", ssh_port="22")


def validate(values):
    data = {}
    for name, default in DEFAULTS.items():
        value = values.get(name, default)
        if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
            raise ValueError("Проверьте значения полей. Переносы строк недопустимы.")
        data[name] = value if "password" in name else value.strip()

    mac = re.sub("[:-]", "", data["mac"])
    if not re.fullmatch("[0-9a-fA-F]{12}", mac) or int(mac[:2], 16) & 1 or int(mac, 16) == 0:
        raise ValueError("Укажите MAC сетевой карты, например 00:11:22:33:44:55.")
    data["mac"] = bytes.fromhex(mac).hex(":").upper()
    host = data["host"]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", host) or re.fullmatch(r"[0-9.]+", host):
            raise ValueError("Укажите IP или имя компьютера без логина и порта.")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", data["user"]):
        raise ValueError("Укажите логин SSH на удалённом компьютере.")
    try:
        ipaddress.IPv4Address(data["broadcast"])
    except ValueError:
        raise ValueError("Проверьте IPv4-адрес рассылки Wake-on-LAN.") from None
    for name in ("ssh_port", "wol_port"):
        if not re.fullmatch("[0-9]{1,5}", data[name]) or not 1 <= int(data[name]) <= 65535:
            raise ValueError("Номер порта должен быть от 1 до 65535.")
    return data


def load():
    with CONFIG.open(encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError("Неверный формат настроек.")
    return validate(data)


def save_config(data):
    data = validate(data)
    fd, tmp = tempfile.mkstemp(dir=CONFIG.parent, prefix=".config.json.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return data


def wake(data):
    packet = b"\xff" * 6 + bytes.fromhex(data["mac"].replace(":", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (data["broadcast"], int(data["wol_port"])))
    return "Пакет Wake-on-LAN отправлен."


def target(data):
    return f"{data['user']}@{data['host']}:{data['ssh_port']}"


def ssh(data, *, shutdown=False):
    password = data["sudo_password"] or data["password"]
    command = "true"
    stdin = b""
    if shutdown:
        if password:
            command = "sudo -S -p '' poweroff"
            stdin = (password + "\n").encode()
        else:
            command = "sudo -n poweroff"

    auth = "password,keyboard-interactive" if data["password"] else "publickey"
    args = ["/usr/bin/ssh", "-F", "none", "-T", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=ask", "-o", "NumberOfPasswordPrompts=1",
            "-o", "PreferredAuthentications=" + auth,
            "-p", data["ssh_port"], "-l", data["user"], "--", data["host"], command]
    env = dict(os.environ, SSH_ASKPASS=str(ASKPASS), SSH_ASKPASS_REQUIRE="force",
               PC_POWER_TARGET=target(data), LC_ALL="C")
    try:
        result = subprocess.run(args, input=stdin, env=env, timeout=90,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except subprocess.TimeoutExpired:
        raise RuntimeError("Время ожидания SSH истекло. Проверьте состояние ПК.") from None
    if result.returncode:
        error = result.stderr.decode(errors="replace").strip()
        if "REMOTE HOST IDENTIFICATION HAS CHANGED" in error:
            raise RuntimeError("Изменился ключ компьютера. Проверьте его перед подключением.")
        if "Host key verification failed" in error:
            raise RuntimeError("Ключ SSH не подтверждён.")
        if "Permission denied (publickey)" in error and data["password"]:
            raise RuntimeError("Сервер принимает только SSH-ключ. Для входа по ключу очистите поле пароля SSH.")
        if "Permission denied" in error and result.returncode == 255:
            raise RuntimeError("SSH отклонил вход. Проверьте логин и пароль или ключ.")
        if "Connection timed out" in error or "No route to host" in error:
            raise RuntimeError("Компьютер не отвечает. Проверьте адрес и сеть.")
        if "Connection refused" in error:
            raise RuntimeError("Соединение отклонено. Проверьте порт и службу SSH.")
        if "Could not resolve hostname" in error:
            raise RuntimeError("Не удалось найти компьютер по имени.")
        if shutdown and result.returncode == 255 and "closed" in error.lower():
            raise RuntimeError("Связь прервалась. Проверьте, выключился ли ПК.")
        if shutdown and "sudo:" in error:
            raise RuntimeError("sudo не выполнил poweroff. Проверьте пароль и права.")
        detail = error.splitlines()[-1][:160] if error else f"код {result.returncode}"
        raise RuntimeError("Ошибка SSH — " + detail)
    if shutdown:
        return "Компьютер принял команду выключения."
    return "Вход по SSH выполнен. Питание не менялось."


def send_password():
    # Only use a saved password if this is still the same SSH target.
    data = load()
    if data["password"] and target(data) == os.environ["PC_POWER_TARGET"]:
        sys.stdout.buffer.write(data["password"].encode() + b"\n")
        return 0
    return 1


def is_password_prompt(prompt):
    # OpenSSH prefixes keyboard-interactive prompts with "(user@host) ".
    text = re.sub(r"^\([^()\n]+@[^()\n]+\)\s*", "", prompt.strip())
    return bool(re.fullmatch(
        r"(?:\S+@\S+'s password|password(?: for [^:\n]+)?|пароль)\s*:",
        text, re.IGNORECASE))


ASKING = __name__ == "__main__" and "PC_POWER_TARGET" in os.environ and len(sys.argv) == 2
if ASKING:
    if is_password_prompt(sys.argv[1]):
        sys.exit(send_password())
    if "Are you sure you want to continue connecting" not in sys.argv[1]:
        sys.exit(1)

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk, Pango

CSS = b"""
.heading { font-size: 15pt; font-weight: bold; }
.hint { opacity: 0.75; }
.action { background-image: none; border: 0; border-radius: 10px;
          box-shadow: none; text-shadow: none; color: white; padding: 18px 10px; }
.action label, .action image { color: white; text-shadow: none; }
.action .name { font-size: 13pt; font-weight: bold; }
.action .protocol { font-size: 10pt; opacity: 0.9; }
.action:disabled { opacity: 0.6; }
.wake { background-color: #087762; }
.wake:hover { background-color: #098971; }
.wake:active { background-color: #075d4f; }
.off { background-color: #b13848; }
.off:hover { background-color: #c64052; }
.off:active { background-color: #8f2837; }
.error { color: #da5361; font-weight: bold; }
"""


def box(vertical=False, spacing=12):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
                   spacing=spacing)


def label(text, style=None):
    item = Gtk.Label(label=text, xalign=0)
    if style:
        item.get_style_context().add_class(style)
    return item


def icon(name, size):
    item = Gtk.Image.new_from_icon_name(name, Gtk.IconSize.BUTTON)
    item.set_pixel_size(size)
    return item


def action(title, subtitle, image, style, callback):
    button = Gtk.Button()
    content = box(True, 4)
    content.add(icon(image, 28))
    content.add(label(title, "name"))
    content.add(label(subtitle, "protocol"))
    for child in content.get_children():
        child.set_halign(Gtk.Align.CENTER)
    button.add(content)
    button.get_style_context().add_class("action")
    button.get_style_context().add_class(style)
    button.connect("clicked", callback)
    return button


def message(text=""):
    item = label(text)
    item.set_line_wrap(True)
    item.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    item.set_max_width_chars(42)
    item.set_justify(Gtk.Justification.CENTER)
    item.set_xalign(0.5)
    return item


class RemoteWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="Пульт ПК", resizable=False)
        self.set_icon_name("computer")
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_border_width(22)
        self.connect("destroy", Gtk.main_quit)
        self.busy = False
        self.connect("delete-event", lambda *_: self.busy)
        try:
            self.data = load()
        except FileNotFoundError:
            self.data = None
            self.settings()
        except (ValueError, OSError):
            self.data = None
            self.settings("Не удалось прочитать настройки. Заполните их заново.")
        else:
            self.panel()

    def page(self):
        if self.get_child():
            self.get_child().destroy()
        page = box(True, 16)
        page.set_size_request(398, -1)
        self.add(page)
        return page

    def panel(self):
        page = self.page()
        header = box()
        header.add(icon("computer-symbolic", 38))
        device = box(True, 2)
        host = label(self.data["host"], "heading")
        host.set_max_width_chars(19)
        host.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        host.set_tooltip_text(target(self.data))
        device.add(host)
        device.add(label(self.data["mac"], "hint"))
        header.pack_start(device, True, True, 0)
        edit = Gtk.Button.new_from_icon_name("preferences-system-symbolic", Gtk.IconSize.LARGE_TOOLBAR)
        edit.set_relief(Gtk.ReliefStyle.NONE)
        edit.set_tooltip_text("Настройки подключения")
        edit.connect("clicked", lambda *_: self.settings())
        header.add(edit)
        page.add(header)

        buttons = box()
        buttons.set_homogeneous(True)
        self.wake = action("Включить", "Wake-on-LAN", "media-playback-start-symbolic",
                           "wake", lambda *_: self.run("wake"))
        self.off = action("Выключить", "SSH · sudo poweroff", "system-shutdown-symbolic",
                          "off", lambda *_: self.run("off"))
        buttons.add(self.wake)
        buttons.add(self.off)
        page.add(buttons)
        self.status = message("Готов к работе")
        page.add(self.status)
        self.test = Gtk.Button(label="Проверить SSH")
        self.test.set_tooltip_text("Проверить вход без выключения компьютера")
        self.test.connect("clicked", lambda *_: self.run("test"))
        page.add(self.test)
        self.controls = [edit, buttons, self.test]
        self.show_all()
        self.test.grab_focus()

    def settings(self, warning=""):
        page = self.page()
        page.add(label("Подключение к ПК", "heading"))
        values = self.data or DEFAULTS
        self.fields = {}

        def form(rows):
            grid = Gtk.Grid(row_spacing=9, column_spacing=14)
            for i, (name, title, example) in enumerate(rows):
                caption = label(title)
                caption.set_size_request(136, -1)
                grid.attach(caption, 0, i, 1, 1)
                entry = Gtk.Entry(hexpand=True)
                entry.set_placeholder_text(example)
                entry.set_text(values[name])
                if "password" in name:
                    entry.set_visibility(False)
                    entry.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "view-reveal-symbolic")
                    entry.set_icon_tooltip_text(Gtk.EntryIconPosition.SECONDARY, "Показать или скрыть пароль")
                    entry.connect("icon-release", lambda e, *_: e.set_visibility(not e.get_visibility()))
                grid.attach(entry, 1, i, 1, 1)
                self.fields[name] = entry
            return grid

        page.add(form([
            ("mac", "MAC-адрес", "00:11:22:33:44:55"),
            ("host", "IP или имя ПК", "192.168.1.50"),
            ("user", "Логин SSH", "pavel"),
            ("password", "Пароль SSH", "Пусто для входа по ключу"),
        ]))
        more = Gtk.Expander(label="Порты, адрес рассылки и пароль sudo")
        advanced = form([
            ("sudo_password", "Пароль sudo", "Если отличается от SSH"),
            ("ssh_port", "Порт SSH", "22"),
            ("broadcast", "Рассылка WoL", "255.255.255.255"),
            ("wol_port", "Порт WoL", "9"),
        ])
        advanced.set_margin_top(10)
        more.add(advanced)
        page.add(more)
        page.add(label("Логин и пароли сохраняются без шифрования\nв config.json рядом с pc_power.py (права 600).", "hint"))
        self.warning = message(warning)
        self.warning.get_style_context().add_class("error")
        page.add(self.warning)
        footer = box()
        cancel = Gtk.Button(label="Отмена")
        cancel.connect("clicked", lambda *_: self.panel() if self.data else self.destroy())
        footer.add(cancel)
        self.save_button = Gtk.Button(label="Сохранить")
        self.save_button.get_style_context().add_class("suggested-action")
        self.save_button.connect("clicked", self.save)
        footer.pack_end(self.save_button, False, False, 0)
        page.add(footer)
        self.show_all()
        self.warning.set_visible(bool(warning))
        self.fields["mac"].grab_focus()

    def save(self, *_):
        try:
            self.data = save_config({name: field.get_text() for name, field in self.fields.items()})
        except (ValueError, OSError) as exc:
            self.warning.set_text(str(exc))
            self.warning.show()
            return
        self.panel()

    def run(self, operation):
        if self.busy:
            return
        self.busy = True
        for widget in self.controls:
            widget.set_sensitive(False)
        self.status.get_style_context().remove_class("error")
        self.status.set_text({"wake": "Отправляю пакет…", "off": "Отправляю команду…",
                              "test": "Проверяю вход по SSH…"}[operation])

        def work():
            try:
                if operation == "wake":
                    result = wake(self.data)
                else:
                    result = ssh(self.data, shutdown=operation == "off")
            except (OSError, RuntimeError) as exc:
                GLib.idle_add(self.finish, str(exc), True)
            else:
                GLib.idle_add(self.finish, result, False)

        threading.Thread(target=work, daemon=True).start()

    def finish(self, text, failed):
        self.busy = False
        self.status.set_text(text)
        if failed:
            self.status.get_style_context().add_class("error")
        for widget in self.controls:
            widget.set_sensitive(True)
        self.test.grab_focus()


def main():
    GLib.set_application_name("Пульт ПК")
    css = Gtk.CssProvider()
    css.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    window = RemoteWindow()
    Gtk.main()


if __name__ == "__main__":
    if ASKING:
        prompt = sys.argv[1]
        dialog = Gtk.MessageDialog(
            message_type=Gtk.MessageType.QUESTION, buttons=Gtk.ButtonsType.YES_NO,
            text="Доверять ключу этого компьютера?")
        dialog.format_secondary_text("Сверьте отпечаток ключа на удалённом ПК.\n\n" + prompt)
        dialog.set_default_response(Gtk.ResponseType.NO)
        trusted = dialog.run() == Gtk.ResponseType.YES
        dialog.destroy()
        print("yes" if trusted else "no")
    else:
        main()
