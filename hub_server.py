"""Runtime wrapper that launches an external Xray/V2Ray core."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from PyQt5 import QtCore

from proxy_generator import (
    CandidateProxy,
    HubBuildResult,
    HubSettings,
    assemble_runtime_config,
)


def _print_launch_hint() -> None:
    """Display a hint when the module is executed directly."""

    print(
        "Этот модуль содержит логику сервера и не запускается самостоятельно. "
        "Откройте app.py для графического интерфейса.",
        flush=True,
    )


class HubServerWorker(QtCore.QObject):
    """Qt worker that spawns and monitors an Xray/V2Ray process."""

    log_message = QtCore.pyqtSignal(str)
    status_changed = QtCore.pyqtSignal(bool, str)
    error = QtCore.pyqtSignal(str)
    finished = QtCore.pyqtSignal()
    plan_updated = QtCore.pyqtSignal(object)
    runtime_ready = QtCore.pyqtSignal(object)

    def __init__(self, settings: HubSettings, result: HubBuildResult):
        super().__init__()
        self.settings = settings
        self.result = result
        self._process: Optional[subprocess.Popen] = None
        self._config_path: Optional[Path] = None
        self._stop_requested = False
        self._config_dir: Optional[Path] = None
        self._terminated_by_request = False
        self._runtime_started = False

    @QtCore.pyqtSlot()
    def run(self) -> None:
        """Entry point executed inside a dedicated QThread."""

        try:
            self._run_impl()
        except FileNotFoundError as exc:
            self.error.emit(str(exc))
        except Exception as exc:  # pylint: disable=broad-except
            self.error.emit(f"Ошибка при запуске ядра: {exc}")
        finally:
            self._cleanup()
            self.finished.emit()

    def request_stop(self) -> None:
        """Signal the background process to stop."""

        self._stop_requested = True
        self._terminate_process()

    # Internal helpers -------------------------------------------------
    def _run_impl(self) -> None:
        self.settings.normalize()
        self._terminated_by_request = False
        binary_path = self._resolve_core_binary()
        candidates = list(self.result.candidates)
        windows = self._candidate_windows(candidates)
        if not windows:
            raise ValueError("Нет подходящих ссылок для запуска сервера.")

        meta = getattr(self.result, "meta", {})
        total_windows = meta.get("fallback_available") if isinstance(meta, dict) else None
        limited_windows = meta.get("fallback_limit") if isinstance(meta, dict) else None
        if (
            isinstance(total_windows, int)
            and isinstance(limited_windows, int)
            and limited_windows < total_windows
        ):
            self.log_message.emit(
                "Доступно резервных комбинаций: "
                f"{total_windows}, пробуем только первые {limited_windows}."
            )

        self.log_message.emit(f"Используем исполняемый файл: {binary_path}")
        base_env = os.environ.copy()

        last_error_code: int | None = None
        attempts_made = 0

        for attempt_index, (start_index, subset) in enumerate(windows):
            if self._stop_requested:
                break

            attempts_made = attempt_index + 1
            if attempt_index:
                self.log_message.emit(
                    f"Попытка {attempts_made}: используем резервные серверы (сдвиг {start_index})."
                )

            if isinstance(meta, dict):
                meta["fallback_attempt"] = attempt_index + 1
            config_path = self._prepare_attempt(subset, start_index)
            self._config_path = config_path

            env = base_env.copy()
            env.setdefault("XRAY_LOCATION_CONFDIR", str(config_path.parent))

            self.status_changed.emit(True, "Запуск Xray/V2Ray…")
            return_code = self._launch_and_monitor(binary_path, config_path, env)

            if return_code == 0:
                self.status_changed.emit(False, "Ядро Xray/V2Ray остановлено.")
                return

            if self._stop_requested or self._terminated_by_request:
                self.status_changed.emit(False, "Ядро Xray/V2Ray остановлено пользователем.")
                self.log_message.emit(
                    f"Процесс завершён с кодом {return_code} после запроса остановки."
                )
                return

            last_error_code = return_code
            self.log_message.emit(
                f"Процесс завершился с кодом {return_code}. Пытаемся заменить проблемные серверы…"
            )

        if last_error_code is not None and not self._stop_requested:
            hint = ""
            if (
                isinstance(total_windows, int)
                and isinstance(limited_windows, int)
                and limited_windows < total_windows
            ):
                hint = (
                    f" Ограничение по заменам: проверено {limited_windows} из {total_windows} доступных "
                    "комбинаций."
                )
            self.error.emit(
                f"Не удалось запустить Xray/V2Ray: код {last_error_code} после {attempts_made} попыток.{hint}"
            )

    def _candidate_windows(self, candidates: list[CandidateProxy]) -> list[tuple[int, list[CandidateProxy]]]:
        if not candidates:
            return []

        desired = len(self.result.selected)
        if desired <= 0:
            desired = min(self.settings.proxy_count, len(candidates))
        desired = max(1, min(desired, len(candidates)))

        windows: list[tuple[int, list[CandidateProxy]]] = []
        total_windows = 1
        if desired < len(candidates):
            total_windows = len(candidates) - desired + 1

        max_attempts = getattr(self.settings, "max_restart_attempts", 1) or 1
        try:
            max_attempts = int(max_attempts)
        except (TypeError, ValueError):  # pragma: no cover - defensive
            max_attempts = 1
        max_attempts = max(1, min(max_attempts, total_windows))

        meta = getattr(self.result, "meta", None)
        if isinstance(meta, dict):
            meta["fallback_available"] = total_windows
            meta["fallback_limit"] = max_attempts

        if desired >= len(candidates):
            windows.append((0, list(candidates)))
        else:
            for start in range(max_attempts):
                windows.append((start, list(candidates[start : start + desired])))
        return windows

    def _prepare_attempt(self, subset: Sequence[CandidateProxy], start_index: int) -> Path:
        self._reset_temp_dir()
        self._runtime_started = False
        config, selected, port_meta = assemble_runtime_config(subset, self.settings)
        self.result.config = config
        self.result.selected = selected
        self.result.meta["selected"] = len(selected)
        self.result.meta["active_offset"] = start_index
        if port_meta.get("busy_ports"):
            self.result.meta["busy_ports"] = list(port_meta["busy_ports"])
        else:
            self.result.meta.pop("busy_ports", None)
        if port_meta.get("allocated_ports"):
            self.result.meta["allocated_ports"] = list(port_meta["allocated_ports"])
        else:
            self.result.meta["allocated_ports"] = [item.local_port for item in selected]
        if port_meta.get("listen_effective"):
            self.result.meta["listen_effective"] = port_meta["listen_effective"]
        if port_meta.get("listen_original"):
            self.result.meta["listen_original"] = port_meta["listen_original"]
        else:
            self.result.meta.pop("listen_original", None)
        if port_meta.get("listen_warning"):
            warning = port_meta["listen_warning"]
            self.result.meta["listen_warning"] = warning
            self.log_message.emit(warning)
        else:
            self.result.meta.pop("listen_warning", None)
        self.plan_updated.emit(self.result)
        config_path = self._write_temp_config()
        if port_meta.get("busy_ports"):
            busy = port_meta["busy_ports"]
            preview = ", ".join(str(port) for port in busy[:6])
            if len(busy) > 6:
                preview += f", … (ещё {len(busy) - 6})"
            self.log_message.emit(f"Пропущены занятые локальные порты: {preview}")
        self._log_selected_ports()
        return config_path

    def _reset_temp_dir(self) -> None:
        if self._config_dir and self._config_dir.exists():
            try:
                shutil.rmtree(self._config_dir)
            except OSError:
                pass
        self._config_dir = None
        self._config_path = None

    def _log_selected_ports(self) -> None:
        for proxy in self.result.selected:
            remark = f" ({proxy.link.remark})" if proxy.link.remark else ""
            country = f" [{proxy.country}]" if getattr(proxy, "country", None) else ""
            self.log_message.emit(
                f"Порт {proxy.local_port}: {proxy.link.scheme} → "
                f"{proxy.link.host}:{proxy.link.port} — {proxy.latency_ms:.0f} мс{country}{remark}"
            )

    def _launch_and_monitor(self, binary_path: Path, config_path: Path, env: dict[str, str]) -> int:
        creationflags = 0
        startupinfo = None
        if os.name == "nt":  # pragma: no cover - Windows-specific behaviour
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
            startupinfo.wShowWindow = getattr(subprocess, "SW_HIDE", 0)

        try:
            self._process = subprocess.Popen(
                [str(binary_path), "-config", str(config_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
                creationflags=creationflags,
                startupinfo=startupinfo,
            )
        except OSError as exc:  # pragma: no cover - depends on user environment
            raise FileNotFoundError(f"Не удалось запустить {binary_path}: {exc}") from exc

        assert self._process.stdout is not None
        for raw_line in self._process.stdout:
            line = raw_line.rstrip()
            if line:
                self.log_message.emit(line)
                if not self._runtime_started and "started" in line.lower():
                    self._runtime_started = True
                    self.runtime_ready.emit(self.result)
            if self._stop_requested and self._process and self._process.poll() is None:
                self._terminate_process()
                break

        if self._process:
            return_code = self._process.wait()
        else:
            return_code = 0

        self._process = None
        return return_code

    def _write_temp_config(self) -> Path:
        config_data = self.result.config
        temp_dir = Path(tempfile.mkdtemp(prefix="proxyhub_"))
        self._config_dir = temp_dir
        path = temp_dir / "config.json"
        serialized = json.dumps(config_data, ensure_ascii=False, indent=2)
        path.write_text(serialized, encoding="utf-8")
        self.log_message.emit(f"Конфигурация сохранена во временный файл {path}")
        return path

    def _resolve_core_binary(self) -> Path:
        explicit = self.settings.core_path
        if explicit:
            candidate = Path(explicit).expanduser()
            if candidate.is_file():
                return candidate
            raise FileNotFoundError(
                f"Указанный исполняемый файл не найден: {candidate}"
            )

        search_order = ["xray", "xray.exe", "v2ray", "v2ray.exe"]
        for name in search_order:
            resolved = shutil.which(name)
            if resolved:
                return Path(resolved)

        raise FileNotFoundError(
            "Не удалось найти исполняемый файл Xray/V2Ray. "
            "Укажите путь вручную в настройках приложения."
        )

    def _terminate_process(self) -> None:
        process = self._process
        if not process or process.poll() is not None:
            return

        self.status_changed.emit(True, "Останавливаем Xray/V2Ray…")
        self._terminated_by_request = True
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover - depends on environment
            process.kill()

    def _cleanup(self) -> None:
        if self._process and self._process.poll() is None:
            self._process.kill()
        self._process = None

        self._reset_temp_dir()
        self._stop_requested = False
        self._terminated_by_request = False
        self._runtime_started = False


if __name__ == "__main__":
    _print_launch_hint()
