# SPDX-License-Identifier: Apache-2.0

"""Run the two trusted README modules in fresh, resource-limited WASI instances."""

import atexit
import errno
import os
import threading

from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from importlib import import_module
from time import monotonic

_ROOT = "/opt/warehouse/readme"
_MEMORY_LIMIT = 256 * 1024 * 1024  # Guest linear memory, not native RSS.
_render_lock = threading.Lock()

# Both guests return HTML or a lone rejection byte. Only Python reports errors.
HTML = b"H"
REJECTED = b"R"
ERROR = b"E"


class RenderError(Exception):
    """The renderer failed. This is distinct from rejected markup."""

    def __init__(self, message: str, *, reason: str = "internal"):
        super().__init__(message)
        # Used in logs and metric tags. Only assign fixed, host-defined reasons.
        self.reason = reason


class RenderLimitError(RenderError):
    """A rendering limit was exceeded. Only use fixed, publisher-safe messages."""

    @classmethod
    def input_limit(cls):
        return cls(
            "Description exceeds the rendering size limit.", reason="input-limit"
        )

    @classmethod
    def output_limit(cls):
        return cls(
            "Rendered description exceeds the size limit.", reason="output-limit"
        )

    @classmethod
    def timeout(cls):
        return cls("Description exceeds the rendering time limit.", reason="timeout")


class _Runtime:
    """Process-local Wasmtime state. Never cache a store or guest instance."""

    def __init__(self):
        # Gunicorn and Celery fork. Load the native library on first use.
        self.pid = os.getpid()
        wt = import_module("wasmtime")
        self.wt = wt
        config = wt.Config()
        config.epoch_interruption = True
        config.max_wasm_stack = 2 * 1024 * 1024
        self.engine = wt.Engine(config)
        self.linker = wt.Linker(self.engine)
        self.linker.define_wasi()
        # Only deserialize the image's fixed, trusted AOT artifacts.
        self.modules = {
            "python": wt.Module.deserialize_file(
                self.engine, f"{_ROOT}/initialized.cwasm"
            ),
            "comrak": wt.Module.deserialize_file(self.engine, f"{_ROOT}/comrak.cwasm"),
        }


_runtime = cache(_Runtime)
# Release the FFI objects before interpreter teardown clears the C bindings.
atexit.register(_runtime.cache_clear)


@contextmanager
def session(*, timeout):
    """Serialize renders on the shared engine and give all stages one deadline."""
    # Epoch increments interrupt every guest on this engine. Start the clock
    # only once the previous render has joined its timer and released the lock.
    with _render_lock:
        deadline = monotonic() + timeout
        runtime = _runtime()
        if runtime.pid != os.getpid():
            raise RenderError("Cannot reuse a Wasmtime engine after fork")
        yield _Session(runtime, deadline)


@dataclass(frozen=True)
class _Session:
    runtime: _Runtime
    deadline: float

    def run(self, module, data, *, output_limit, error_limit):
        """Check the output budget before buffering each write from the guest."""
        output = bytearray()
        overflow: RenderError | None = None

        def capture(chunk):
            nonlocal overflow
            # The tag can arrive separately. Neither budget counts that byte.
            size = len(output) + len(chunk)
            if (output or chunk).startswith(ERROR) and size > error_limit + 1:
                overflow = RenderError(
                    "Invalid README error response", reason="invalid-response"
                )
                return -errno.EFBIG
            if size > output_limit + 1:
                overflow = RenderLimitError.output_limit()
                return -errno.EFBIG
            output.extend(chunk)
            return len(chunk)

        wt = self.runtime.wt
        with wt.Store(self.runtime.engine) as store:
            store.set_limits(memory_size=_MEMORY_LIMIT, instances=1, memories=1)
            store.set_epoch_deadline(1)
            # No preopens, inherited environment, service descriptors or sockets.
            # Wasmtime opens its own handle before the host closes the memfd.
            wasi = wt.WasiConfig()
            with os.fdopen(os.memfd_create("readme-input"), "wb") as source:
                source.write(data)
                source.flush()
                wasi.stdin_file = f"/proc/self/fd/{source.fileno()}"
            wasi.stdout_custom = capture
            store.set_wasi(wasi)
            try:
                self._start(store, self.runtime.modules[module])
            finally:
                if overflow is not None:
                    raise overflow
        return output

    def _start(self, store, module):
        wt = self.runtime.wt
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise RenderLimitError.timeout()
        timer = threading.Timer(remaining, self.runtime.engine.increment_epoch)
        timer.start()
        try:
            instance = self.runtime.linker.instantiate(store, module)
            instance.exports(store)["_start"](store)
        except wt.ExitTrap as exc:
            # A WASI command may call proc_exit(0) on success.
            if exc.code:
                raise RenderError("README renderer failed", reason="exit") from exc
        except wt.Trap as exc:
            if exc.trap_code == wt.TrapCode.INTERRUPT:
                raise RenderLimitError.timeout() from exc
            raise RenderError("README renderer failed", reason="trap") from exc
        finally:
            timer.cancel()
            timer.join()
