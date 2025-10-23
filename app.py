"""Graphical interface for generating proxy configuration files."""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

AUTOSTART_ENTRY_NAME = "V2RayProxyHub"
_AUTOSTART_REG_PATH = r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"

TABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
FALLBACK_HOSTS = {"0.0.0.0", "::", "[::]", "*"}

from PyQt5 import QtCore, QtGui, QtWidgets

from proxy_generator import (
    HubBuildResult,
    HubSettings,
    ShareLink,
    build_proxy_entry,
    build_v2ray_config,
    read_document,
)

from hub_server import HubServerWorker


@dataclass
class _DatabaseJob:
    """Snapshot of database work that should happen after the server starts."""

    rows: List[Tuple[str, str, str]]
    host: str
    port: int
    user: str
    password: str
    database: str
    table: str
    proxy_host: str


def _is_windows() -> bool:
    return sys.platform.startswith("win")


def _build_windows_autostart_command() -> str:
    executable_str = sys.executable or ""
    if not executable_str:
        raise RuntimeError("Не удалось определить путь до интерпретатора Python.")

    executable = Path(executable_str).resolve()
    script_path = Path(__file__).resolve()

    if getattr(sys, "frozen", False):
        return f'"{executable}"'

    if not executable.exists():
        raise RuntimeError("Исполняемый файл Python недоступен или удалён.")

    return f'"{executable}" "{script_path}"'


def _windows_autostart_enabled() -> bool:
    if not _is_windows():
        return False

    try:
        import winreg  # type: ignore

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _AUTOSTART_REG_PATH) as key:
            winreg.QueryValueEx(key, AUTOSTART_ENTRY_NAME)
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _enable_windows_autostart() -> None:
    if not _is_windows():
        raise RuntimeError("Автозагрузка доступна только в Windows.")

    import winreg  # type: ignore

    command = _build_windows_autostart_command()
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, _AUTOSTART_REG_PATH) as key:
        winreg.SetValueEx(key, AUTOSTART_ENTRY_NAME, 0, winreg.REG_SZ, command)


def _disable_windows_autostart() -> None:
    if not _is_windows():
        return

    import winreg  # type: ignore

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _AUTOSTART_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, AUTOSTART_ENTRY_NAME)
    except FileNotFoundError:
        return


class ProxyGeneratorApp(QtWidgets.QMainWindow):
    """Main application window."""

    log_from_thread = QtCore.pyqtSignal(str)
    status_from_thread = QtCore.pyqtSignal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("V2Ray Proxy Hub")
        self.resize(980, 720)

        self.log_from_thread.connect(self.append_log)
        self.status_from_thread.connect(self._show_status_message)

        self.ip_addresses: List[str] = []
        self.share_links: List[ShareLink] = []
        self.document_line_count: int = 0
        self.last_result: Optional[HubBuildResult] = None
        self.last_settings: Optional[HubSettings] = None
        self.current_config_path: Optional[Path] = None
        self.server_thread: Optional[QtCore.QThread] = None
        self.server_worker: Optional[HubServerWorker] = None

        central_widget = QtWidgets.QWidget()
        self.setCentralWidget(central_widget)

        layout = QtWidgets.QVBoxLayout(central_widget)
        layout.setSpacing(16)

        layout.addWidget(self._build_file_group())
        layout.addWidget(self._build_settings_group())
        layout.addWidget(self._build_database_group())
        layout.addWidget(self._build_output_group())

        self.preview = QtWidgets.QTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setPlaceholderText(
            "После генерации здесь появится список портов и итоговая конфигурация."
        )
        layout.addWidget(self.preview)

        layout.addWidget(QtWidgets.QLabel("Журнал сервера:"))
        self.log_view = QtWidgets.QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setPlaceholderText("Вывод процесса Xray/V2Ray будет отображаться здесь.")
        layout.addWidget(self.log_view)

        button_bar = QtWidgets.QHBoxLayout()
        layout.addLayout(button_bar)

        self.generate_button = QtWidgets.QPushButton("Сформировать конфиг")
        self.generate_button.clicked.connect(self.handle_generate)
        button_bar.addWidget(self.generate_button)

        self.start_button = QtWidgets.QPushButton("Запустить сервер")
        self.start_button.clicked.connect(self.handle_start_server)
        button_bar.addWidget(self.start_button)

        self.stop_button = QtWidgets.QPushButton("Остановить сервер")
        self.stop_button.clicked.connect(self.handle_stop_server)
        button_bar.addWidget(self.stop_button)

        self.clear_button = QtWidgets.QPushButton("Очистить окна")
        self.clear_button.clicked.connect(self.handle_clear_outputs)
        button_bar.addWidget(self.clear_button)

        button_bar.addStretch()

        self.status_label = QtWidgets.QLabel("IP: 0 | Ссылок: 0 | Активных портов: 0")
        layout.addWidget(self.status_label)

        self.update_process_controls()

        self.settings_store = QtCore.QSettings()
        self._loading_settings = False
        self._initialize_persistence()

    # region UI builders
    def _build_file_group(self) -> QtWidgets.QGroupBox:
        group = QtWidgets.QGroupBox("Источник данных")
        layout = QtWidgets.QGridLayout(group)

        self.file_path_edit = QtWidgets.QLineEdit()
        self.file_path_edit.setPlaceholderText("Выберите документ со ссылками V2Ray/VLESS/VMess")
        self.file_path_edit.textChanged.connect(self.on_file_path_changed)
        browse_button = QtWidgets.QPushButton("Обзор…")
        browse_button.clicked.connect(self.browse_for_file)

        layout.addWidget(QtWidgets.QLabel("Документ:"), 0, 0)
        layout.addWidget(self.file_path_edit, 0, 1)
        layout.addWidget(browse_button, 0, 2)

        self.file_summary = QtWidgets.QLabel("Файл не выбран")
        layout.addWidget(self.file_summary, 1, 0, 1, 3)

        return group

    def _guess_geoip_path(self, core_path: str) -> str:
        candidates: List[Path] = []
        path_text = (core_path or "").strip()
        if path_text:
            candidate = Path(path_text).expanduser()
            if candidate.is_file():
                base_dir = candidate.parent
            elif candidate.is_dir():
                base_dir = candidate
            else:
                base_dir = None
            if base_dir:
                candidates.append(base_dir / "geoip.dat")
                candidates.append(base_dir / "geoip" / "geoip.dat")

        asset_env = os.environ.get("XRAY_LOCATION_ASSET")
        if asset_env:
            env_path = Path(asset_env).expanduser()
            if env_path.is_file():
                candidates.append(env_path)
            elif env_path.is_dir():
                candidates.append(env_path / "geoip.dat")

        candidates.append(Path.cwd() / "geoip.dat")

        for candidate in candidates:
            try:
                resolved = candidate if isinstance(candidate, Path) else Path(candidate)
            except (TypeError, ValueError):
                continue
            if resolved.is_file():
                return str(resolved)

        return ""

    def _collect_settings_from_ui(self) -> HubSettings:
        core_path = self.core_path_edit.text().strip()
        settings = HubSettings(
            inbound_protocol=self.protocol_combo.currentText().lower(),
            username=self.username_edit.text().strip(),
            password=self.password_edit.text(),
            start_port=self.start_port_spin.value(),
            proxy_count=self.count_spin.value(),
            max_latency_ms=self.latency_spin.value(),
            listen_ip=self.listen_ip_edit.text().strip() or "0.0.0.0",
            core_path=core_path,
            geoip_path=self._guess_geoip_path(core_path),
            db_enabled=self.db_enable_checkbox.isChecked(),
            db_host=self.db_host_edit.text().strip(),
            db_port=self.db_port_spin.value(),
            db_user=self.db_user_edit.text().strip(),
            db_password=self.db_password_edit.text(),
            db_name=self.db_name_edit.text().strip(),
            db_table=self.db_table_edit.text().strip(),
            db_proxy_ip=self.db_proxy_ip_edit.text().strip(),
        )
        return settings

    def _build_settings_group(self) -> QtWidgets.QGroupBox:
        group = QtWidgets.QGroupBox("Параметры хаба")
        layout = QtWidgets.QGridLayout(group)
        layout.setHorizontalSpacing(16)
        layout.setVerticalSpacing(12)

        self.protocol_combo = QtWidgets.QComboBox()
        self.protocol_combo.addItems(["SOCKS5", "HTTP"])

        self.listen_ip_edit = QtWidgets.QLineEdit("0.0.0.0")
        self.listen_ip_edit.setPlaceholderText("Например 0.0.0.0 или 127.0.0.1")

        self.username_edit = QtWidgets.QLineEdit()
        self.username_edit.setPlaceholderText("Необязательно")

        self.password_edit = QtWidgets.QLineEdit()
        self.password_edit.setEchoMode(QtWidgets.QLineEdit.Password)
        self.password_edit.setPlaceholderText("Необязательно")

        self.start_port_spin = QtWidgets.QSpinBox()
        self.start_port_spin.setRange(1, 65535)
        self.start_port_spin.setValue(10000)

        self.count_spin = QtWidgets.QSpinBox()
        self.count_spin.setRange(1, 60000)
        self.count_spin.setValue(10)

        self.latency_spin = QtWidgets.QSpinBox()
        self.latency_spin.setRange(1, 60000)
        self.latency_spin.setSuffix(" мс")
        self.latency_spin.setValue(1000)

        layout.addWidget(QtWidgets.QLabel("Тип локального прокси:"), 0, 0)
        layout.addWidget(self.protocol_combo, 0, 1)
        layout.addWidget(QtWidgets.QLabel("IP для прослушивания:"), 0, 2)
        layout.addWidget(self.listen_ip_edit, 0, 3)

        layout.addWidget(QtWidgets.QLabel("Логин:"), 1, 0)
        layout.addWidget(self.username_edit, 1, 1)
        layout.addWidget(QtWidgets.QLabel("Пароль:"), 1, 2)
        layout.addWidget(self.password_edit, 1, 3)

        layout.addWidget(QtWidgets.QLabel("Стартовый порт:"), 2, 0)
        layout.addWidget(self.start_port_spin, 2, 1)
        layout.addWidget(QtWidgets.QLabel("Количество портов:"), 2, 2)
        layout.addWidget(self.count_spin, 2, 3)

        layout.addWidget(QtWidgets.QLabel("Максимальная задержка:"), 3, 0)
        layout.addWidget(self.latency_spin, 3, 1)

        return group

    def _build_database_group(self) -> QtWidgets.QGroupBox:
        group = QtWidgets.QGroupBox("База данных")
        layout = QtWidgets.QGridLayout(group)
        layout.setHorizontalSpacing(16)
        layout.setVerticalSpacing(12)

        self.db_enable_checkbox = QtWidgets.QCheckBox("Обновлять таблицу после запуска")
        self.db_enable_checkbox.setChecked(True)

        self.db_host_edit = QtWidgets.QLineEdit("server54.hosting.reg.ru")
        self.db_host_edit.setPlaceholderText("Адрес сервера БД")

        self.db_port_spin = QtWidgets.QSpinBox()
        self.db_port_spin.setRange(1, 65535)
        self.db_port_spin.setValue(3306)

        self.db_user_edit = QtWidgets.QLineEdit("u2364068_Lives")
        self.db_user_edit.setPlaceholderText("Логин базы данных")

        self.db_password_edit = QtWidgets.QLineEdit("SNc702982@RNm86c19@")
        self.db_password_edit.setEchoMode(QtWidgets.QLineEdit.Password)

        self.db_name_edit = QtWidgets.QLineEdit("u2364068_base")
        self.db_name_edit.setPlaceholderText("Имя базы данных")

        self.db_table_edit = QtWidgets.QLineEdit("proxy_al")
        self.db_table_edit.setPlaceholderText("Имя таблицы (например proxy_al)")

        self.db_proxy_ip_edit = QtWidgets.QLineEdit()
        self.db_proxy_ip_edit.setPlaceholderText(
            "IP, который будет записан в proxy://… и колонку ip"
        )

        layout.addWidget(self.db_enable_checkbox, 0, 0, 1, 4)
        layout.addWidget(QtWidgets.QLabel("Сервер:"), 1, 0)
        layout.addWidget(self.db_host_edit, 1, 1)
        layout.addWidget(QtWidgets.QLabel("Порт:"), 1, 2)
        layout.addWidget(self.db_port_spin, 1, 3)

        layout.addWidget(QtWidgets.QLabel("Пользователь:"), 2, 0)
        layout.addWidget(self.db_user_edit, 2, 1)
        layout.addWidget(QtWidgets.QLabel("Пароль:"), 2, 2)
        layout.addWidget(self.db_password_edit, 2, 3)

        layout.addWidget(QtWidgets.QLabel("База данных:"), 3, 0)
        layout.addWidget(self.db_name_edit, 3, 1)
        layout.addWidget(QtWidgets.QLabel("Таблица:"), 3, 2)
        layout.addWidget(self.db_table_edit, 3, 3)

        layout.addWidget(QtWidgets.QLabel("IP для таблицы:"), 4, 0)
        layout.addWidget(self.db_proxy_ip_edit, 4, 1, 1, 3)

        hint = QtWidgets.QLabel(
            "После успешного запуска сервера данные из таблицы будут удалены и заменены"
            " актуальными прокси."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint, 5, 0, 1, 4)

        return group

    def _build_output_group(self) -> QtWidgets.QGroupBox:
        group = QtWidgets.QGroupBox("Сохранение и запуск")
        layout = QtWidgets.QGridLayout(group)

        self.output_path_edit = QtWidgets.QLineEdit(str(Path.cwd() / "config.json"))
        browse_button = QtWidgets.QPushButton("Сохранить как…")
        browse_button.clicked.connect(self.browse_for_output)

        layout.addWidget(QtWidgets.QLabel("Файл конфигурации:"), 0, 0)
        layout.addWidget(self.output_path_edit, 0, 1)
        layout.addWidget(browse_button, 0, 2)

        self.core_path_edit = QtWidgets.QLineEdit()
        self.core_path_edit.setPlaceholderText(
            "Укажите путь к xray/v2ray или оставьте пустым, если бинарник доступен в PATH"
        )
        self.core_browse_button = QtWidgets.QPushButton("…")
        self.core_browse_button.setFixedWidth(36)
        self.core_browse_button.clicked.connect(self.browse_for_core_binary)

        layout.addWidget(QtWidgets.QLabel("Исполняемый файл ядра:"), 1, 0)
        layout.addWidget(self.core_path_edit, 1, 1)
        layout.addWidget(self.core_browse_button, 1, 2)

        info_label = QtWidgets.QLabel(
            "Программа сохранит JSON и запустит выбранный исполняемый файл Xray/V2Ray. "
            "Оставьте поле пустым, если бинарник доступен в переменной PATH."
        )
        info_label.setWordWrap(True)
        layout.addWidget(info_label, 2, 0, 1, 3)

        options_layout = QtWidgets.QHBoxLayout()
        self.auto_launch_checkbox = QtWidgets.QCheckBox("Добавить в автозагрузку Windows")
        self.auto_start_checkbox = QtWidgets.QCheckBox("Автостарт сервера при запуске программы")
        options_layout.addWidget(self.auto_launch_checkbox)
        options_layout.addWidget(self.auto_start_checkbox)
        options_layout.addStretch()
        layout.addLayout(options_layout, 3, 0, 1, 3)

        return group

    # endregion

    # region Persistence helpers
    def _initialize_persistence(self) -> None:
        fallback_autoload = bool(
            self.settings_store.value("startup/windows_autoload", False, type=bool)
        )

        self._loading_settings = True
        self._load_settings(fallback_autoload)
        self._loading_settings = False

        signal_map = [
            (self.file_path_edit.textChanged, self._settings_changed),
            (self.output_path_edit.textChanged, self._settings_changed),
            (self.core_path_edit.textChanged, self._settings_changed),
            (self.protocol_combo.currentTextChanged, self._settings_changed),
            (self.listen_ip_edit.textChanged, self._settings_changed),
            (self.username_edit.textChanged, self._settings_changed),
            (self.password_edit.textChanged, self._settings_changed),
            (self.start_port_spin.valueChanged, self._settings_changed),
            (self.count_spin.valueChanged, self._settings_changed),
            (self.latency_spin.valueChanged, self._settings_changed),
            (self.db_enable_checkbox.toggled, self._settings_changed),
            (self.db_host_edit.textChanged, self._settings_changed),
            (self.db_port_spin.valueChanged, self._settings_changed),
            (self.db_user_edit.textChanged, self._settings_changed),
            (self.db_password_edit.textChanged, self._settings_changed),
            (self.db_name_edit.textChanged, self._settings_changed),
            (self.db_table_edit.textChanged, self._settings_changed),
            (self.db_proxy_ip_edit.textChanged, self._settings_changed),
            (self.auto_start_checkbox.toggled, self._settings_changed),
        ]
        for signal, slot in signal_map:
            signal.connect(slot)

        self.auto_launch_checkbox.toggled.connect(self.handle_autoload_toggled)

        QtCore.QTimer.singleShot(500, self._auto_start_if_needed)

    def _load_settings(self, autoload_fallback: bool = False) -> None:
        settings = self.settings_store

        document_path = settings.value("paths/document", "", type=str) or ""
        if document_path:
            self.file_path_edit.setText(document_path)

        output_path = settings.value("paths/output", "", type=str) or ""
        if output_path:
            self.output_path_edit.setText(output_path)

        core_path = settings.value("paths/core", "", type=str) or ""
        if core_path:
            self.core_path_edit.setText(core_path)

        protocol = settings.value("hub/protocol", "SOCKS5", type=str) or "SOCKS5"
        index = self.protocol_combo.findText(protocol, QtCore.Qt.MatchFixedString)
        if index >= 0:
            self.protocol_combo.setCurrentIndex(index)

        listen_ip = settings.value("hub/listen_ip", "0.0.0.0", type=str) or "0.0.0.0"
        self.listen_ip_edit.setText(listen_ip)

        username = settings.value("credentials/username", "", type=str) or ""
        password = settings.value("credentials/password", "", type=str) or ""
        self.username_edit.setText(username)
        self.password_edit.setText(password)

        start_port = settings.value("hub/start_port", 10000, type=int)
        if isinstance(start_port, int):
            self.start_port_spin.setValue(start_port)

        proxy_count = settings.value("hub/proxy_count", 10, type=int)
        if isinstance(proxy_count, int):
            self.count_spin.setValue(proxy_count)

        latency_limit = settings.value("hub/latency", 1000, type=int)
        if isinstance(latency_limit, int):
            self.latency_spin.setValue(latency_limit)

        db_enabled = settings.value("db/enabled", True, type=bool)
        self.db_enable_checkbox.setChecked(bool(db_enabled))

        db_host = settings.value("db/host", "server54.hosting.reg.ru", type=str) or "server54.hosting.reg.ru"
        self.db_host_edit.setText(db_host)

        db_port = settings.value("db/port", 3306, type=int)
        if isinstance(db_port, int):
            self.db_port_spin.setValue(db_port)

        db_user = settings.value("db/user", "u2364068_Lives", type=str) or "u2364068_Lives"
        self.db_user_edit.setText(db_user)

        db_password = settings.value("db/password", "SNc702982@RNm86c19@", type=str) or "SNc702982@RNm86c19@"
        self.db_password_edit.setText(db_password)

        db_name = settings.value("db/name", "u2364068_base", type=str) or "u2364068_base"
        self.db_name_edit.setText(db_name)

        db_table = settings.value("db/table", "proxy_al", type=str) or "proxy_al"
        self.db_table_edit.setText(db_table)

        db_ip = settings.value("db/proxy_ip", "", type=str) or ""
        self.db_proxy_ip_edit.setText(db_ip)

        auto_start = settings.value("startup/auto_start_server", False, type=bool)
        self.auto_start_checkbox.setChecked(bool(auto_start))

        self._update_autoload_checkbox(autoload_fallback)

    def _save_settings(self) -> None:
        if self._loading_settings:
            return

        settings = self.settings_store
        settings.setValue("paths/document", self.file_path_edit.text().strip())
        settings.setValue("paths/output", self.output_path_edit.text().strip())
        settings.setValue("paths/core", self.core_path_edit.text().strip())
        settings.setValue("hub/protocol", self.protocol_combo.currentText())
        settings.setValue("hub/listen_ip", self.listen_ip_edit.text().strip())
        settings.setValue("credentials/username", self.username_edit.text().strip())
        settings.setValue("credentials/password", self.password_edit.text())
        settings.setValue("hub/start_port", self.start_port_spin.value())
        settings.setValue("hub/proxy_count", self.count_spin.value())
        settings.setValue("hub/latency", self.latency_spin.value())
        settings.setValue("db/enabled", self.db_enable_checkbox.isChecked())
        settings.setValue("db/host", self.db_host_edit.text().strip())
        settings.setValue("db/port", self.db_port_spin.value())
        settings.setValue("db/user", self.db_user_edit.text().strip())
        settings.setValue("db/password", self.db_password_edit.text())
        settings.setValue("db/name", self.db_name_edit.text().strip())
        settings.setValue("db/table", self.db_table_edit.text().strip())
        settings.setValue("db/proxy_ip", self.db_proxy_ip_edit.text().strip())
        settings.setValue("startup/auto_start_server", self.auto_start_checkbox.isChecked())
        settings.setValue("startup/windows_autoload", self.auto_launch_checkbox.isChecked())
        settings.sync()

    def _settings_changed(self) -> None:
        if self._loading_settings:
            return
        self._save_settings()

    def _update_autoload_checkbox(self, fallback: bool = False) -> None:
        tooltip = "Добавляет ярлык в автозагрузку текущего пользователя."
        if not _is_windows():
            tooltip = "Автозагрузка доступна только в Windows."
            checked = False
            self.auto_launch_checkbox.setEnabled(False)
        else:
            self.auto_launch_checkbox.setEnabled(True)
            try:
                checked = _windows_autostart_enabled()
            except Exception as exc:  # pragma: no cover - depends on OS registry
                checked = fallback
                tooltip = f"Не удалось проверить автозагрузку: {exc}"
            else:
                tooltip = "Добавляет ярлык в автозагрузку текущего пользователя."

        self.auto_launch_checkbox.blockSignals(True)
        self.auto_launch_checkbox.setChecked(bool(checked))
        self.auto_launch_checkbox.blockSignals(False)
        self.auto_launch_checkbox.setToolTip(tooltip)

    def _auto_start_if_needed(self) -> None:
        if not self.auto_start_checkbox.isChecked():
            return

        if self.server_thread is not None:
            return

        document_path = Path(self.file_path_edit.text().strip())
        if not document_path.exists():
            self.log_view.appendPlainText("Автостарт отменён: документ с ссылками не найден.")
            return

        self.log_view.appendPlainText("Автостарт: запускаем сервер с сохранёнными параметрами…")
        self.handle_start_server()

    # endregion

    def browse_for_file(self) -> None:
        file_path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Выбор документа", str(Path.cwd()))
        if file_path:
            self.file_path_edit.setText(file_path)

    def handle_autoload_toggled(self, checked: bool) -> None:
        if self._loading_settings:
            return

        if not _is_windows():
            QtWidgets.QMessageBox.information(
                self,
                "Автозагрузка недоступна",
                "Добавление в автозапуск поддерживается только в Windows.",
            )
            self._loading_settings = True
            self.auto_launch_checkbox.setChecked(False)
            self._loading_settings = False
            return

        try:
            if checked:
                _enable_windows_autostart()
            else:
                _disable_windows_autostart()
        except Exception as exc:  # pragma: no cover - зависит от окружения пользователя
            self._loading_settings = True
            self.auto_launch_checkbox.setChecked(not checked)
            self._loading_settings = False
            self.show_error(f"Не удалось обновить автозагрузку: {exc}")
            return

        self._update_autoload_checkbox(self.auto_launch_checkbox.isChecked())
        self._save_settings()

    def browse_for_output(self) -> None:
        file_path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self,
            "Сохранить конфигурацию",
            self.output_path_edit.text() or str(Path.cwd() / "config.json"),
            "JSON files (*.json);;All files (*.*)",
        )
        if file_path:
            self.output_path_edit.setText(file_path)

    def browse_for_core_binary(self) -> None:
        file_path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self,
            "Выбор исполняемого файла Xray/V2Ray",
            self.core_path_edit.text() or str(Path.cwd()),
            "Executable files (*.exe *.bin *.run);;All files (*.*)",
        )
        if file_path:
            self.core_path_edit.setText(file_path)

    def on_file_path_changed(self, path: str) -> None:
        if not path:
            self.ip_addresses = []
            self.share_links = []
            self.last_result = None
            self.last_settings = None
            self.current_config_path = None
            self.file_summary.setText("Файл не выбран")
            self.update_status()
            return

        file_path = Path(path)
        if not file_path.exists():
            self.file_summary.setText("Файл не найден")
            self.ip_addresses = []
            self.share_links = []
            self.last_result = None
            self.last_settings = None
            self.current_config_path = None
            self.update_status()
            return

        try:
            document = read_document(file_path)
        except Exception as exc:  # pylint: disable=broad-except
            self.file_summary.setText(f"Не удалось прочитать файл: {exc}")
            self.ip_addresses = []
            self.share_links = []
            self.last_result = None
            self.current_config_path = None
            self.update_status()
            return

        self.ip_addresses = document.ips
        self.share_links = document.share_links
        self.last_result = None
        self.last_settings = None
        self.current_config_path = None

        ip_count = len(self.ip_addresses)
        share_count = len(self.share_links)
        ip_sample = ", ".join(self.ip_addresses[:3]) if ip_count else "—"
        share_sample = (
            ", ".join(f"{link.scheme}://{link.host}:{link.port}" for link in self.share_links[:3])
            if share_count
            else "—"
        )

        parts = []
        if share_count:
            parts.append(f"Найдено ссылок: {share_count}. Пример: {share_sample}")
        else:
            parts.append("Ссылки V2Ray не обнаружены")

        if ip_count:
            parts.append(f"Выделено IPv4: {ip_count}. Пример: {ip_sample}")

        self.file_summary.setText(" | ".join(parts))
        self.update_status()

    def update_status(self) -> None:
        share_count = len(self.share_links)
        selected = len(self.last_result.selected) if self.last_result else 0
        tested = self.last_result.tested if self.last_result else 0
        reachable = self.last_result.reachable if self.last_result else 0

        link_part = f"Ссылок: {share_count}"
        if self.document_line_count:
            link_part += f" из {self.document_line_count}"

        status_text = (
            f"IP: {len(self.ip_addresses)} | {link_part} | "
            f"Проверено: {tested} | Ответили: {reachable} | Активных портов: {selected}"
        )
        self.status_label.setText(status_text)

        self.update_process_controls()

    def handle_generate(self) -> None:
        file_path_text = self.file_path_edit.text().strip()
        if not file_path_text:
            self.show_error("Сначала выберите документ со ссылками.")
            return

        self.document_line_count = 0
        try:
            document = read_document(Path(file_path_text))
        except Exception as exc:  # pylint: disable=broad-except
            self.show_error(str(exc))
            return

        self.ip_addresses = document.ips
        self.share_links = document.share_links
        self.document_line_count = document.line_count
        self.last_result = None
        self.last_settings = None
        self.preview.clear()

        settings = self._collect_settings_from_ui()

        try:
            result = build_v2ray_config(self.share_links, settings)
        except Exception as exc:  # pylint: disable=broad-except
            self.show_error(str(exc))
            self.update_status()
            return

        output_path = Path(self.output_path_edit.text().strip() or (Path.cwd() / "config.json"))

        try:
            output_path.write_text(json.dumps(result.config, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            self.show_error(f"Не удалось сохранить файл: {exc}")
            return

        self.current_config_path = output_path
        self.last_result = result
        self.last_settings = settings
        self.preview.setPlainText(self._build_preview_text(result, settings))

        if settings.geoip_path:
            self.log_view.appendPlainText(f"Используется geoip.dat: {settings.geoip_path}")

        summary = (
            f"Конфигурация сохранена в {output_path}. Выбрано портов: {len(result.selected)} из {settings.proxy_count}."
        )
        summary += " Файл proxy.txt будет обновлён после запуска ядра."
        self.statusBar().showMessage(summary, 7000)
        self.update_status()
        self._save_settings()

    def _write_proxy_catalog(self, result: HubBuildResult, settings: HubSettings) -> Optional[Path]:
        """Generate proxy.txt with country metadata for each local port."""

        output_dir = Path(__file__).resolve().parent
        file_path = output_dir / "proxy.txt"

        protocol = "socks5" if settings.inbound_protocol == "socks" else "http"
        meta = result.meta or {}
        requested_host = (settings.listen_ip or "").strip()
        listen_host = (meta.get("listen_effective") or requested_host or "").strip()
        if not listen_host:
            listen_host = "127.0.0.1"
        fallback_hosts = {"0.0.0.0", "::", "[::]", "*"}
        original_host = meta.get("listen_original")
        if listen_host in fallback_hosts:
            listen_host = "127.0.0.1"
            self.log_view.appendPlainText(
                "IP для прослушивания заменён на 127.0.0.1 при записи proxy.txt."
            )
        elif original_host and original_host != listen_host:
            self.log_view.appendPlainText(
                f"Адрес прослушивания {original_host} заменён на {listen_host} при записи proxy.txt."
            )
        formatted_host = listen_host
        if ":" in formatted_host and not formatted_host.startswith("["):
            formatted_host = f"[{formatted_host}]"

        username = settings.username or ""
        password = settings.password or ""

        lines: List[str] = []
        for item in result.selected:
            uri = build_proxy_entry(protocol, formatted_host, item.local_port, username, password)
            country = item.country or "UNKNOWN"
            lines.append(f"{uri}:{country}")

        try:
            if lines:
                content = "\n".join(lines) + "\n"
            else:
                content = ""
            file_path.write_text(content, encoding="utf-8")
        except OSError as exc:
            self.log_view.appendPlainText(f"[ОШИБКА] Не удалось сохранить proxy.txt: {exc}")
            return None

        self.log_view.appendPlainText(f"proxy.txt сохранён: {file_path}")
        return file_path

    def _prepare_database_job(
        self, result: HubBuildResult, settings: HubSettings
    ) -> Tuple[Optional[_DatabaseJob], Sequence[str]]:
        if not settings.db_enabled:
            return None, ()

        table = (settings.db_table or "").strip()
        if not table:
            return None, ("Имя таблицы не указано — пропускаем обновление базы данных.",)
        if not TABLE_NAME_RE.match(table):
            return None, (f"[ОШИБКА] Некорректное имя таблицы: {table}",)

        host = (settings.db_host or "").strip()
        user = (settings.db_user or "").strip()
        database_name = (settings.db_name or "").strip()
        if not host or not user or not database_name:
            return None, ("[ОШИБКА] Не заполнены параметры подключения к базе данных.",)

        meta = result.meta or {}
        chosen_ip = (settings.db_proxy_ip or "").strip()
        messages: List[str] = []

        if chosen_ip.startswith("[") and chosen_ip.endswith("]"):
            chosen_ip = chosen_ip[1:-1]

        if not chosen_ip:
            auto_ip = (meta.get("listen_effective") or settings.listen_ip or "").strip()
            if auto_ip:
                chosen_ip = auto_ip
                messages.append(
                    f"IP для таблицы не задан, используется адрес прослушивания {auto_ip}."
                )
        if not chosen_ip:
            chosen_ip = "127.0.0.1"
            messages.append("IP для таблицы не задан, используется 127.0.0.1.")

        if chosen_ip in FALLBACK_HOSTS:
            messages.append(
                f"IP {chosen_ip} нельзя использовать для публикации. Заменён на 127.0.0.1."
            )
            chosen_ip = "127.0.0.1"

        plain_host = chosen_ip
        formatted_host = plain_host
        if ":" in formatted_host and not formatted_host.startswith("["):
            formatted_host = f"[{formatted_host}]"

        protocol = "socks5" if settings.inbound_protocol == "socks" else "http"
        username = settings.username or ""
        password = settings.password or ""

        rows: List[Tuple[str, str, str]] = []
        for item in result.selected:
            uri = build_proxy_entry(protocol, formatted_host, item.local_port, username, password)
            rows.append((uri, plain_host, item.country or "UNKNOWN"))

        if not rows:
            return None, ("Нет прокси для записи в базу данных.",)

        job = _DatabaseJob(
            rows=rows,
            host=host,
            port=int(settings.db_port),
            user=user,
            password=settings.db_password or "",
            database=database_name,
            table=table,
            proxy_host=plain_host,
        )
        return job, messages

    def _schedule_database_sync(self, result: HubBuildResult, settings: HubSettings) -> None:
        job, messages = self._prepare_database_job(result, settings)
        for message in messages:
            if message:
                self.append_log(message)
        if not job:
            return

        self.append_log(
            "Обновляем базу данных: удаляем старые записи и добавляем "
            f"{len(job.rows)} прокси в `{job.table}` (IP {job.proxy_host})."
        )
        thread = threading.Thread(target=self._sync_database_worker, args=(job,), daemon=True)
        thread.start()

    def _sync_database_worker(self, job: _DatabaseJob) -> None:
        try:
            import pymysql
        except ImportError as exc:  # pragma: no cover - depends on environment
            self.log_from_thread.emit(
                f"[ОШИБКА] Библиотека PyMySQL не установлена: {exc}."
            )
            return

        try:
            connection = pymysql.connect(
                host=job.host,
                port=int(job.port),
                user=job.user,
                password=job.password,
                database=job.database,
                charset="utf8mb4",
                autocommit=False,
            )
        except Exception as exc:  # pragma: no cover - network dependent
            self.log_from_thread.emit(
                f"[ОШИБКА] Не удалось подключиться к базе данных {job.host}:{job.port}: {exc}"
            )
            return

        try:
            with connection.cursor() as cursor:
                cursor.execute(f"DELETE FROM `{job.table}`")
                if job.rows:
                    cursor.executemany(
                        f"INSERT INTO `{job.table}` (proxy, ip, country) VALUES (%s, %s, %s)",
                        job.rows,
                    )
            connection.commit()
            self.log_from_thread.emit(
                f"Таблица `{job.table}` обновлена: {len(job.rows)} записей (IP {job.proxy_host})."
            )
            self.status_from_thread.emit(
                f"База данных обновлена: {len(job.rows)} прокси."
            )
        except Exception as exc:  # pragma: no cover - network dependent
            try:
                connection.rollback()
            except Exception:  # pragma: no cover - best effort
                pass
            self.log_from_thread.emit(
                f"[ОШИБКА] Не удалось обновить таблицу `{job.table}`: {exc}"
            )
        finally:
            try:
                connection.close()
            except Exception:  # pragma: no cover - best effort
                pass

    def _build_preview_text(self, result: HubBuildResult, settings: HubSettings) -> str:
        protocol_label = "SOCKS5" if settings.inbound_protocol == "socks" else "HTTP"
        meta = result.meta or {}
        total_links = meta.get("total_links")
        lines: List[str] = [
            (
                f"Проверено ссылок: {result.tested}, ответили: {result.reachable}, "
                f"выбрано портов: {len(result.selected)}."
            )
        ]

        if self.document_line_count:
            lines.append(f"Непустых строк в документе: {self.document_line_count}.")

        if total_links is not None and meta.get("skipped"):
            lines.append(f"Пропущено из-за несовместимости: {meta['skipped']} из {total_links}.")
            examples = meta.get("skipped_examples")
            if examples:
                lines.append("Примеры: " + "; ".join(examples))

        listen_effective = meta.get("listen_effective")
        listen_original = meta.get("listen_original")
        if listen_original and listen_effective and listen_original != listen_effective:
            lines.append(
                f"Адрес прослушивания {listen_original} заменён на {listen_effective}."
            )
        elif listen_effective and listen_effective not in {"0.0.0.0", "::", "[::]", "*"}:
            lines.append(f"Локальные порты слушают адрес {listen_effective}.")

        within_latency = meta.get("within_latency")
        if within_latency is not None and within_latency > len(result.selected):
            lines.append(
                f"Под лимит задержки подошло {within_latency}, но выбрано только {len(result.selected)} лучших."
            )

        reserve = meta.get("reserve")
        if reserve:
            lines.append(f"Резерв ссылок для замены: {reserve}.")

        fallback_available = meta.get("fallback_available")
        fallback_limit = meta.get("fallback_limit")
        if isinstance(fallback_available, int) and fallback_available > 1:
            if isinstance(fallback_limit, int) and fallback_limit < fallback_available:
                lines.append(
                    "При ошибках ядро попробует ограниченный набор замен: "
                    f"{fallback_limit} из {fallback_available}."
                )
            else:
                lines.append(
                    f"Доступно резервных комбинаций для замены: {fallback_available}."
                )

        attempt_no = meta.get("fallback_attempt")
        if isinstance(attempt_no, int):
            attempt_total = None
            if isinstance(fallback_limit, int):
                attempt_total = fallback_limit
            elif isinstance(fallback_available, int):
                attempt_total = fallback_available
            if attempt_total:
                lines.append(
                    f"Текущая попытка запуска ядра: {attempt_no} из {attempt_total}."
                )

        country_source = meta.get("country_source")
        if country_source == "geoip":
            lines.append("Страны определены по локальному файлу geoip.dat.")
        elif country_source == "api":
            lines.append("Страны определены через сервис ip-api.com.")
        elif country_source == "geoip+api":
            lines.append("Страны определены по geoip.dat с дополнением ip-api.com.")

        busy_ports = meta.get("busy_ports") or []
        if busy_ports:
            preview = ", ".join(str(port) for port in busy_ports[:8])
            if len(busy_ports) > 8:
                preview += f", … (ещё {len(busy_ports) - 8})"
            lines.append(f"Пропущены занятые локальные порты: {preview}.")

        allocated_ports = meta.get("allocated_ports") or [item.local_port for item in result.selected]
        if allocated_ports:
            if len(allocated_ports) <= 8:
                port_summary = ", ".join(str(port) for port in allocated_ports)
            else:
                port_summary = f"{allocated_ports[0]}–{allocated_ports[-1]} ({len(allocated_ports)} шт.)"
            lines.append(f"Задействованы локальные порты: {port_summary}.")

        lines.append("")
        lines.append("Назначенные порты:")

        for item in result.selected:
            remark = f" ({item.link.remark})" if item.link.remark else ""
            country = f" [{item.country}]" if item.country else ""
            lines.append(
                f"{protocol_label} порт {item.local_port} → "
                f"{item.link.scheme}://{item.link.host}:{item.link.port} — {item.latency_ms:.0f} мс{country}{remark}"
            )

        if len(result.selected) < settings.proxy_count:
            lines.append(
                f"Доступно только {len(result.selected)} из {settings.proxy_count} запрошенных портов."
            )

        lines.append("\nКонфигурация JSON:")
        lines.append(json.dumps(result.config, indent=2, ensure_ascii=False))
        return "\n".join(lines)

    def handle_start_server(self) -> None:
        if self.server_thread is not None:
            self.show_error("Сервер уже запущен.")
            return

        if not self.last_result or not self.last_settings:
            self.handle_generate()
            if not self.last_result or not self.last_settings:
                return

        if not self.last_result.selected:
            self.show_error("Нет подходящих ссылок для запуска сервера.")
            return

        if self.last_settings:
            self.last_settings.core_path = self.core_path_edit.text().strip()
            self.last_settings.geoip_path = self._guess_geoip_path(self.last_settings.core_path)
            self.last_settings.db_enabled = self.db_enable_checkbox.isChecked()
            self.last_settings.db_host = self.db_host_edit.text().strip()
            self.last_settings.db_port = self.db_port_spin.value()
            self.last_settings.db_user = self.db_user_edit.text().strip()
            self.last_settings.db_password = self.db_password_edit.text()
            self.last_settings.db_name = self.db_name_edit.text().strip()
            self.last_settings.db_table = self.db_table_edit.text().strip()
            self.last_settings.db_proxy_ip = self.db_proxy_ip_edit.text().strip()

        thread = QtCore.QThread(self)
        worker = HubServerWorker(self.last_settings, self.last_result)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.log_message.connect(self.append_log)
        worker.status_changed.connect(self.on_server_status)
        worker.error.connect(self.on_server_error)
        worker.finished.connect(self.on_server_finished)
        worker.plan_updated.connect(self.on_plan_updated)
        worker.runtime_ready.connect(self.on_runtime_ready)

        thread.start()
        self.server_thread = thread
        self.server_worker = worker
        self.log_view.appendPlainText("Запуск ядра Xray/V2Ray…")
        self.update_process_controls()

    def handle_stop_server(self) -> None:
        if not self.server_worker:
            self.log_view.appendPlainText("Сервер не запущен.")
            return

        self.log_view.appendPlainText("Останавливаем сервер…")
        self.server_worker.request_stop()

    def handle_clear_outputs(self) -> None:
        self.preview.clear()
        self.log_view.clear()

    def append_log(self, message: str) -> None:
        if message:
            self.log_view.appendPlainText(message)

    @QtCore.pyqtSlot(str)
    def _show_status_message(self, message: str) -> None:
        if message:
            self.statusBar().showMessage(message, 5000)

    @QtCore.pyqtSlot(object)
    def on_plan_updated(self, result: object) -> None:
        if not isinstance(result, HubBuildResult):
            return

        self.last_result = result
        if self.last_settings:
            self.preview.setPlainText(self._build_preview_text(result, self.last_settings))
        self.update_status()

    @QtCore.pyqtSlot(object)
    def on_runtime_ready(self, result: object) -> None:
        if not isinstance(result, HubBuildResult):
            return

        self.last_result = result
        if self.last_settings:
            proxy_file = self._write_proxy_catalog(result, self.last_settings)
            if proxy_file:
                self.statusBar().showMessage(
                    f"proxy.txt обновлён после запуска: {proxy_file}", 5000
                )
            self._schedule_database_sync(result, self.last_settings)

    def on_server_status(self, running: bool, message: str) -> None:
        if message:
            self.log_view.appendPlainText(message)
            self.statusBar().showMessage(message, 5000)

    def on_server_error(self, message: str) -> None:
        if message:
            self.log_view.appendPlainText(f"[ОШИБКА] {message}")
        QtWidgets.QMessageBox.critical(self, "Ошибка", message)

    def on_server_finished(self) -> None:
        if self.server_worker:
            self.server_worker.deleteLater()
        if self.server_thread:
            self.server_thread.quit()
            self.server_thread.wait()
            self.server_thread.deleteLater()
        self.server_worker = None
        self.server_thread = None
        self.update_process_controls()
        self.statusBar().showMessage("Сервер остановлен.", 4000)

    def update_process_controls(self) -> None:
        running = self.server_thread is not None
        self.start_button.setEnabled(not running)
        self.stop_button.setEnabled(running)

    def show_error(self, message: str) -> None:
        QtWidgets.QMessageBox.critical(self, "Ошибка", message)

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:  # type: ignore[override]
        if self.server_worker:
            try:
                self.server_worker.request_stop()
            except Exception:  # pylint: disable=broad-except
                pass
        if self.server_thread:
            self.server_thread.quit()
            self.server_thread.wait(2000)
        self._save_settings()
        super().closeEvent(event)


def apply_dark_theme(app: QtWidgets.QApplication) -> None:
    """Apply a simple dark theme to the application."""

    palette = QtGui.QPalette()
    palette.setColor(QtGui.QPalette.Window, QtGui.QColor(53, 53, 53))
    palette.setColor(QtGui.QPalette.WindowText, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.Base, QtGui.QColor(35, 35, 35))
    palette.setColor(QtGui.QPalette.AlternateBase, QtGui.QColor(53, 53, 53))
    palette.setColor(QtGui.QPalette.ToolTipBase, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.ToolTipText, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.Text, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.Button, QtGui.QColor(53, 53, 53))
    palette.setColor(QtGui.QPalette.ButtonText, QtCore.Qt.white)
    palette.setColor(QtGui.QPalette.BrightText, QtCore.Qt.red)
    palette.setColor(QtGui.QPalette.Link, QtGui.QColor(42, 130, 218))

    palette.setColor(QtGui.QPalette.Highlight, QtGui.QColor(42, 130, 218))
    palette.setColor(QtGui.QPalette.HighlightedText, QtCore.Qt.black)

    app.setPalette(palette)
    app.setStyle("Fusion")


def _ensure_windows_event_loop_policy() -> None:
    """Force selector event loop policy on Windows for compatibility."""

    if sys.platform.startswith("win"):
        try:
            import asyncio

            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        except Exception:  # pragma: no cover - safety net on exotic Python builds
            pass


def _has_display() -> bool:
    """Check whether a GUI display seems to be available."""

    if sys.platform.startswith("linux"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def main() -> int:
    """Entry point for launching the Qt interface."""

    _ensure_windows_event_loop_policy()

    if not _has_display() and os.environ.get("QT_QPA_PLATFORM", "") not in {"offscreen", "minimal"}:
        print(
            "Не удалось обнаружить графическую среду. Запустите приложение в настольной системе "
            "или задайте переменную QT_QPA_PLATFORM=offscreen для тестов.",
            file=sys.stderr,
        )
        return 1

    try:
        QtCore.QCoreApplication.setOrganizationName("SellWork")
        QtCore.QCoreApplication.setApplicationName("V2Ray Proxy Hub")
        app = QtWidgets.QApplication(list(sys.argv) or ["proxy-hub"])
    except Exception as exc:  # pragma: no cover - Qt initialisation edge cases
        traceback.print_exc()
        print(f"Ошибка инициализации Qt: {exc}", file=sys.stderr)
        return 1

    apply_dark_theme(app)

    window = ProxyGeneratorApp()
    window.show()

    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
